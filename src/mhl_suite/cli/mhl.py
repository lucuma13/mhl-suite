#!/usr/bin/env python3
"""
mhl - one tool for classic MHL and ASC MHL (CLI).

The engines never print or exit: they return results or raise MhlError, and
this module renders them and maps them to exit codes.

    mhl generate [asc]|classic <directory>- generate a classic MHL manifest or an ASC MHL history
    mhl verify <path> [-r]                - verify MHLs, both dialects, read-only
    mhl diff <path> [-r]                  - unknown/missing files and size differences, no hashing
    mhl flatten <directory> <dest>        - consolidate an ASC MHL history into a packing list
    mhl refactor [asc]|classic <src...>   - write an MHL from transfer reports or from a different version MHL
    mhl rename <old> <new>                - rename and update every MHL recording it
    mhl xsd <path> [-r]                   - validate against the XML Schema Definitions

A named file is that file (a generation stands for its History), a directory the
manifests whose scope it is - its ascmhl/ History and the .mhl files directly in
it - and with -r/--recursive every manifest under it.

verify writes nothing. For an ASC MHL history it is a flatten (5.6.7) plus a
Manifest Verify (5.6.4) done in memory; the History Verify with its appended
generation is `generate` (the 5.6 operations are conceptual, 5.6.1.1). Its exit
code is the first non-zero one across the manifests verified; diff's likewise.
"""

import argparse
import contextlib
import os
import shlex
import sys
from datetime import datetime
from importlib.metadata import metadata
from itertools import groupby
from operator import attrgetter
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple, cast

from mhl_suite import __version__
from mhl_suite._exit_codes import WARNINGS, ExitCode
from mhl_suite.algorithms import (
    ASC_NAMES,
    CLASSIC_NAMES,
    NULL_TAG,
    asc_canonical_name,
    classic_canonical_name,
)
from mhl_suite.ascmhl_generate import DEFAULT_ALGORITHM, GenerateOptions, generate_ascmhl
from mhl_suite.ascmhl_history import ASCMHL_FOLDER
from mhl_suite.ascmhl_ops import enclosing_history_root, flatten_ascmhl
from mhl_suite.bucket import (
    MD5,
    diff_bucket,
    flatten_bucket,
    flatten_bucket_subset,
    generate_bucket,
    generate_bucket_subset,
    schema_check_bucket,
    seal_bucket,
    verify_bucket,
    verify_bucket_subset,
)
from mhl_suite.classic_seal import DEFAULT_ALGORITHM as CLASSIC_DEFAULT_ALGORITHM
from mhl_suite.classic_seal import seal_classic
from mhl_suite.cli.toolkit import (
    ORANGE,
    RED,
    add_exclude_arguments,
    existing,
    fail,
    install_signal_handlers,
    interrupted,
    live_bar,
    log,
    log_error,
    log_lines,
    log_success,
    log_warning,
    make_parser,
    quiet_broken_pipe,
    start_up,
)
from mhl_suite.discovery import (
    AscmhlHistory,
    ClassicManifest,
    DiscoveredItem,
    Found,
    StandaloneManifest,
    StatusLine,
    UnreadableDirectory,
    all_readable,
    classic_mhls_in,
    classify,
    diff_item,
    diff_status_line,
    discover,
    hashlist_dialect,
    infer_subset_targets,
    is_chain_file,
    item_root,
    report_unreadable,
    schema_check_file,
    schema_targets,
    subset_groups_at,
    verify_item,
    verify_status_line,
)
from mhl_suite.errors import MhlError
from mhl_suite.gcloud import BucketUrl, GcloudStore, is_bucket_url
from mhl_suite.osutils import not_found_message, to_terminal_sep
from mhl_suite.refactor_mhl import (
    REPORT,
    ResolvedSources,
    load_asc_sources,
    load_classic_source,
    resolve_sources,
    source_kind,
    write_ascmhl_from_sources,
    write_classic_from_source,
)
from mhl_suite.refactor_report import (
    ResolvedRoot,
    TransferReport,
    group_jobs,
    load_job,
    locate_root,
    resolve_root,
    retarget,
    write_ascmhl_history,
    write_classic_mhl,
)
from mhl_suite.rename import rename as rename_item
from mhl_suite.report import ManifestResult, open_report, render_report
from mhl_suite.subset import Subset, SubsetError, scope_relative
from mhl_suite.update_checker import run_with_update_check
from mhl_suite.verify import (
    VERIFY_ALL,
    OnLine,
    VerifyReport,
    failure_paren,
    render_generate_lines,
    render_verify_lines,
    status_line,
    verify_exit_code,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Generator, Iterable, Sequence

    from mhl_suite.ascmhl_ops import FlattenResult
    from mhl_suite.bucket import BucketGeneration, BucketVerification
    from mhl_suite.cli.toolkit import Bar, ConsoleLike, NullBar

# -----------------------------------------------------------------------------
# Report lines
# -----------------------------------------------------------------------------


class _Run:
    """What the sinks below know of the run in hand; set by parse_and_run."""

    bucket = False


def _terminal(line: str) -> str:
    """
    `line` as the terminal shows it: paths are stored forward-slash and a local
    one is shown with the native separator. A bucket's object names keep their
    slashes on every platform.
    """
    return line if _Run.bucket else to_terminal_sep(line)


def print_lines(lines: "Iterable[str]") -> None:
    """Print rendered report lines."""
    for line in lines:
        _stdout_line(line)


def _stdout_line(line: str) -> None:
    log(_terminal(line), colour="", stream=sys.stdout)


def _stderr_line(line: str) -> None:
    log(_terminal(line), colour="", stream=sys.stderr)


def _usage(message: str, *, subject: "object | None" = None, hint: "str | None" = None) -> str:
    """
    The text of a usage error argparse prints, worded and escaped as an
    MhlError's.
    """
    return str(MhlError(message, subject=subject, hint=hint))


def line_sink(verbose: bool, console: "ConsoleLike | None" = None) -> "OnLine | None":
    """
    Where an engine that streams sends each entry's line as it happens: stdout
    under -v - through `console` while a progress bar is live - else None.
    """
    if not verbose:
        return None
    return lambda line: log(_terminal(line), colour="", stream=sys.stdout, console=console)


# -----------------------------------------------------------------------------
# Per-manifest status
# -----------------------------------------------------------------------------
# verify gives a single short status line per manifest - the orchestrator's
# dispatch table maps the exit code to (template, severity), and the severity
# picks the logger - followed by the per-file detail (which file mismatched,
# which manifest is missing) from the structured VerifyReport, rendered by
# mhl_suite.verify's renderer.

_LOGGERS = {"success": log_success, "warning": log_warning}  # anything else is an error


def _render_status(sl: StatusLine, console: "ConsoleLike | None" = None) -> None:
    """
    Render one orchestrator StatusLine to the terminal. The lines under it go by
    their own kind, not by the manifest's outcome: findings to stderr - in the
    status line's colour when the manifest did not pass, plain for a passing
    one's notice - and progress ([SKIP], [OK]) to stdout, plain.
    """
    template, severity = sl.table[sl.code]
    _LOGGERS.get(severity, log_error)(template.format(target=sl.label), console=console)
    colour = "" if not sl.code else ORANGE if severity == "warning" else RED
    for finding, run in groupby(sl.lines, key=attrgetter("finding")):
        lines = [line.text if line.verbatim else _terminal(line.text) for line in run]
        if finding:
            log_lines(lines, colour=colour, stream=sys.stderr, console=console)
        else:
            log_lines(lines, colour="", stream=sys.stdout, console=console)


# -----------------------------------------------------------------------------
# Progress bar hooks
# -----------------------------------------------------------------------------
# One byte-paced bar per run, named by the verb.


_VERIFY_HEADING = "🔎 Verifying… "
_GENERATE_ASC_HEADING = "📝 Generating… "
_GENERATE_CLASSIC_HEADING = "🔏 Generating… "
# diff, xsd and flatten pace no bar on a drive; on a bucket their phase labels
# (listing, reading the manifests) ride the same live line, cleared at the end.
_DIFF_HEADING = "🔎 Diffing… "
_XSD_HEADING = "📝 Validating… "
_FLATTEN_HEADING = "📦 Flattening… "


class _HashingHooks(NamedTuple):
    """The callbacks a writing engine is run with, and `finish` for its verdict."""

    on_line: "OnLine | None"
    on_total: "Callable[[int], None]"
    on_progress: "Callable[[int], None]"
    finish: "Callable[[int], None]"


@contextlib.contextmanager
def _hashing_progress(heading: str, path: str, verbose: bool) -> "Generator[_HashingHooks]":
    """
    The hooks for one generate run under a live_bar: pulsing while the engine
    walks the tree, then named after the root and byte-paced from the moment it
    reports the volume it is about to hash (on_total). -v lines go through the
    bar's console, so they print above it.
    """
    name = os.path.basename(os.path.abspath(path))
    with live_bar(heading) as bar:

        def on_total(n: int) -> None:
            bar.total(n)
            bar.show(name)

        yield _HashingHooks(line_sink(verbose, bar.console), on_total, bar.advance, bar.finish)


# -----------------------------------------------------------------------------
# Argument types
# -----------------------------------------------------------------------------


def walk_path(*, schema: bool = False, subset_hint: bool = False) -> "Callable[[str], Path]":
    """
    argparse type= for the local path verify, diff and xsd walk, resolved
    absolute. A usage error when it does not exist or when it is a file that is
    not one of the accepted types - with `subset_hint` (verify), pointing at
    --subset when that file lies inside an ASC MHL history.
    """
    accepted = (".mhl", ".xml") if schema else (".mhl",)
    what = "a .mhl or .xml file" if schema else "a .mhl file"

    def vet(value: str) -> Path:
        src = existing(value)
        if src.is_file() and src.suffix.lower() not in accepted and not is_chain_file(src):
            hint = _subset_hint(src) if subset_hint else None
            raise argparse.ArgumentTypeError(_usage(f"is not {what}", subject=src, hint=hint))
        return src

    return vet


def _subset_hint(path: Path) -> "str | None":
    """
    The pointer at --subset for a path inside an ASC MHL history that verify
    does not take by name - a media file, or a folder holding no MHL of its own.
    """
    root = enclosing_history_root(path)
    if root is None:
        return None
    return f"To verify it against the ASC MHL history at '{root}': mhl verify --subset {shlex.quote(str(path))}"


def root_path(value: str) -> Path:
    """
    argparse type= for --root (verify, diff): an existing directory, resolved
    absolute - the media a standalone ASC MHL manifest describes. A bucket URL
    is refused here.
    """
    _no_bucket(value, "--root takes a directory")
    src = existing(value)
    if not src.is_dir():
        raise argparse.ArgumentTypeError(_usage("is not a directory", subject=src))
    return src


def history_path(verb: str) -> "Callable[[str], str]":
    """
    argparse type= for the local `path` of generate asc/flatten: the media
    directory carrying an ASC MHL history - given directly, or by any of its
    generation files. A directory is left to the engine, except that flatten
    refuses one holding classic MHLs and no history; a classic manifest is
    refused by name. generate asc takes a directory, so a file that is no
    manifest is reported as not one.
    """
    only_asc = f"{verb} works on ASC MHL histories only"

    def vet(value: str) -> str:
        if not os.path.exists(value):
            raise argparse.ArgumentTypeError(not_found_message(value))
        if not os.path.isfile(value):
            if (
                verb != "generate asc"
                and not os.path.isdir(os.path.join(value, ASCMHL_FOLDER))
                and classic_mhls_in(value)
            ):
                raise argparse.ArgumentTypeError(
                    _usage("holds classic MHL files but no ASC MHL history", subject=value, hint=only_asc)
                )
            return value
        item = classify(Path(value))
        if isinstance(item, AscmhlHistory):
            return str(item.root)
        dialect = hashlist_dialect(value)
        if dialect == "asc":
            hint = "Use: mhl verify <file> --root <root_directory>"
            raise argparse.ArgumentTypeError(
                _usage("is not a generation of an ASC MHL history", subject=value, hint=hint)
            )
        if dialect == "classic":
            raise argparse.ArgumentTypeError(_usage("is a classic MHL manifest", subject=value, hint=only_asc))
        what = "a directory" if verb == "generate asc" else "an ASC MHL manifest"
        raise argparse.ArgumentTypeError(_usage(f"is not {what}", subject=value))

    return vet


# -----------------------------------------------------------------------------
# GCS bucket targets
# -----------------------------------------------------------------------------
# verify, diff, xsd, flatten and generate take a bucket prefix as their path;
# every other argument that names a place refuses one, saying what it takes.


def _bucket_refusal(value: str, clause: str) -> str:
    return _usage(f"is a bucket URL; {clause}", subject=value)


def _no_bucket(value: str, clause: str) -> None:
    """The usage error of an argparse type= that does not take a bucket URL."""
    if is_bucket_url(value):
        raise argparse.ArgumentTypeError(_bucket_refusal(value, clause))


def _refuse_buckets(parser: argparse.ArgumentParser, clause: str, *values: "str | None") -> None:
    """The usage error of a verb whose plain-string arguments do not take a bucket URL."""
    for value in values:
        if value is not None and is_bucket_url(value):
            parser.error(_bucket_refusal(value, clause))


def bucket_url(value: str) -> BucketUrl:
    """argparse type= core for a bucket URL: the parsed URL, or the usage error for a malformed one."""
    try:
        return BucketUrl.parse(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(_usage(str(exc))) from exc


def verify_target(value: str) -> "Path | BucketUrl":
    """argparse type= for verify's path: a bucket prefix, else walk_path's local path."""
    return bucket_url(value) if is_bucket_url(value) else walk_path(subset_hint=True)(value)


def diff_target(value: str) -> "Path | BucketUrl":
    """argparse type= for diff's path: a bucket prefix, else walk_path's local path."""
    return bucket_url(value) if is_bucket_url(value) else walk_path()(value)


def xsd_target(value: str) -> "Path | BucketUrl":
    """argparse type= for xsd's path: a bucket prefix, else walk_path's local path."""
    return bucket_url(value) if is_bucket_url(value) else walk_path(schema=True)(value)


def generate_target(value: str) -> "str | BucketUrl":
    """argparse type= for generate asc's path: a bucket prefix, else history_path's local one."""
    return bucket_url(value) if is_bucket_url(value) else history_path("generate asc")(value)


def flatten_target(value: str) -> "str | BucketUrl":
    """argparse type= for flatten's path: a bucket prefix, else history_path's local one."""
    return bucket_url(value) if is_bucket_url(value) else history_path("flatten")(value)


def classic_target(value: str) -> "str | BucketUrl":
    """argparse type= for generate classic's path: a bucket prefix, else the directory as given (the engine vets it)."""
    return bucket_url(value) if is_bucket_url(value) else value


# -----------------------------------------------------------------------------
# -a / --algorithm
# -----------------------------------------------------------------------------


def parse_algorithm_list(value: str, *, resolve: "Callable[[str], str | None]", choices: "Iterable[str]") -> list[str]:
    """
    argparse type= core of every `-a` (generate asc|classic, verify): a
    comma-separated list of names, case-insensitive, each put through the
    dialect's `resolve` and de-duplicated in order; empty is "no algorithm
    given"; an unknown name is a usage error listing `choices`.
    """
    names = [raw.strip().lower() for raw in value.split(",") if raw.strip()]
    if not names:
        raise argparse.ArgumentTypeError("no algorithm given")
    resolved: list[str] = []
    for name in names:
        canonical = resolve(name)
        if canonical is None:
            raise argparse.ArgumentTypeError(
                _usage(f"is not a supported algorithm (choose from {', '.join(choices)})", subject=name)
            )
        resolved.append(canonical)
    return list(dict.fromkeys(resolved))


def _classic_name(name: str) -> "str | None":
    """
    `null`, or the canonical classic name - so `xxhash` and `xxh64` collapse to
    <xxhash64be>.
    """
    return NULL_TAG if name == NULL_TAG else classic_canonical_name(name)


def parse_classic_algorithms(value: str) -> list[str]:
    """
    argparse type= for `generate classic -a`: canonical classic names (or
    `null`, whose exclusivity the engine enforces).
    """
    return parse_algorithm_list(value, resolve=_classic_name, choices=[*CLASSIC_NAMES, NULL_TAG])


def combine_classic_algorithms(parsed: "list[list[str]] | None") -> list[str]:
    """
    Merge repeated `generate classic -a` occurrences in order; no `-a` at all
    means the engine's default.
    """
    if not parsed:
        return [CLASSIC_DEFAULT_ALGORITHM]
    return list(dict.fromkeys(name for group in parsed for name in group))


def parse_asc_algorithms(value: str) -> list[str]:
    """argparse type= for `generate asc -a`: canonical ASC MHL format names."""
    return parse_algorithm_list(value, resolve=asc_canonical_name, choices=ASC_NAMES)


def combine_asc_algorithms(parsed: "list[list[str]] | None") -> tuple[str, ...]:
    """
    Merge repeated `generate asc -a` occurrences into one ordered tuple. Empty when
    none was given: the engine then continues in the history's own format(s), or
    starts a fresh history in its default.
    """
    if not parsed:
        return ()
    return tuple(dict.fromkeys(name for group in parsed for name in group))


def _verify_name(name: str) -> "str | None":
    """
    The suite's canonical name for a verify `-a` spelling in either dialect
    (xxh128, c4, … or classic's legacy `xxhash`), or None.
    """
    return asc_canonical_name(name) or classic_canonical_name(name)


def parse_verify_selection(value: str) -> "str | list[str]":
    """
    argparse type= for `verify -a`: every format name of both dialects, or the
    keyword `all` - anywhere in the list it returns the VERIFY_ALL sentinel,
    every recorded format, superseding any names. Applied per manifest: a file
    recording none of the requested formats fails, whichever dialect.
    """
    if VERIFY_ALL in (raw.strip().lower() for raw in value.split(",")):
        return VERIFY_ALL
    return parse_algorithm_list(value, resolve=_verify_name, choices=[*ASC_NAMES, VERIFY_ALL])


def combine_selection(parsed: "list[str | list[str]] | None") -> "str | list[str] | None":
    """
    Merge repeated `verify -a` occurrences (action="append", one parsed value
    each) into one selection: None when none was given, VERIFY_ALL if given
    anywhere, else the names flattened and de-duplicated in order.
    """
    if not parsed:
        return None
    if VERIFY_ALL in parsed:
        return VERIFY_ALL
    return list(dict.fromkeys(name for group in parsed for name in group))


# -----------------------------------------------------------------------------
# generate asc|classic
# -----------------------------------------------------------------------------


def _notice(message: str) -> None:
    _stderr_line(f"[NOTICE] {message}")


def generate_classic(
    path: str,
    algorithms: "list[str]",
    verbose: bool,
    output_dir: "str | None",
    patterns: tuple[str, ...] = (),
) -> None:
    """
    Seal a directory with a classic MHL.
    """
    if os.path.isdir(os.path.join(path, ASCMHL_FOLDER)):
        _notice(f"'{path}' also holds an ASC MHL history")
    try:
        with _hashing_progress(_GENERATE_CLASSIC_HEADING, path, verbose) as hooks:
            result = seal_classic(
                path,
                algorithms,
                output_dir,
                exclude_patterns=patterns,
                on_line=hooks.on_line,
                on_total=hooks.on_total,
                on_progress=hooks.on_progress,
            )
            hooks.finish(int(result.code))
    except MhlError as e:
        sys.exit(fail(e))
    for line in result.findings():
        _stderr_line(line)
    sys.exit(int(result.code))


def generate_asc(
    path: str,
    algorithms: tuple[str, ...],
    directory_hashes: bool,
    patterns: tuple[str, ...],
    verbose: bool,
    subset: "Subset | None" = None,
) -> int:
    """
    Generate a new generation: initiate or append one per history level, and
    return the exit code. `subset` narrows the run to a select subset of the
    existing history at `path` (spec 5.6.5).
    """
    classic = classic_mhls_in(path)
    if classic:
        _notice(f"'{path}' also holds classic MHL files: {', '.join(classic)}")
    options = GenerateOptions(algorithms=algorithms, directory_hashes=directory_hashes, ignore_patterns=patterns)
    try:
        with _hashing_progress(_GENERATE_ASC_HEADING, path, verbose) as hooks:
            result = generate_ascmhl(
                path,
                options,
                on_line=hooks.on_line,
                on_total=hooks.on_total,
                on_progress=hooks.on_progress,
                subset=subset,
            )
            hooks.finish(int(result.generate_code))
    except MhlError as e:
        return fail(e)
    print_lines(result.lines(verbose))
    return int(result.generate_code)


def generate_asc_subset(
    subset_paths: "tuple[str, ...]",
    algorithms: tuple[str, ...],
    directory_hashes: bool,
    patterns: tuple[str, ...],
    verbose: bool,
) -> None:
    """
    `generate --subset`: each path's History is the closest one holding it
    (discovery.infer_subset_targets), nested ones folded into the outermost
    named, and every History gets one run over its paths. Exits with the first
    non-zero code, as a verify of several MHLs does.
    """
    try:
        targets = infer_subset_targets(subset_paths, histories_only=True)
    except MhlError as e:
        sys.exit(fail(e))
    exit_status = 0
    for target in targets:
        code = generate_asc(str(item_root(target.item)), algorithms, directory_hashes, patterns, verbose, target.subset)
        exit_status = _pass_code(exit_status, code)
    sys.exit(exit_status)


def generate_asc_at(
    path: str,
    subset_paths: "tuple[str, ...]",
    algorithms: tuple[str, ...],
    directory_hashes: bool,
    patterns: tuple[str, ...],
    verbose: bool,
) -> None:
    """
    `generate PATH --subset`: the History at `path` is the one updated - the
    paths' closest Histories beneath it get their records, and every History
    between them and `path` a fresh reference (spec 5.3.2) - so there is no
    inference; each path must lie inside `path`.
    """
    sys.exit(generate_asc(path, algorithms, directory_hashes, patterns, verbose, _parsed_subset(subset_paths, path)))


def _parsed_subset(subset_paths: "tuple[str, ...]", root: str) -> "Subset | None":
    """
    The subset `subset_paths` make of the data set at `root`; a path outside it
    fails the run (2).
    """
    try:
        return Subset.parse(subset_paths, root)
    except MhlError as e:
        sys.exit(fail(e))


# -----------------------------------------------------------------------------
# gs:// runs
# -----------------------------------------------------------------------------
# A bucket run reads metadata, not media, so there is nothing to pace a bar
# with: on a terminal the live bar's status line names the phase (listing,
# reading the History, comparing, appending) and the frame is cleared at the
# end; off one, nothing. The outcome prints as a local run's.


def _phase_label(bar: "Bar | NullBar") -> "Callable[[str], None]":
    return lambda text: bar.show(text, "dim")


def generate_asc_bucket(
    url: BucketUrl,
    algorithms: tuple[str, ...],
    patterns: tuple[str, ...],
    verbose: bool,
    subset_urls: "tuple[str, ...]" = (),
) -> None:
    """
    generate asc on a bucket prefix: the History there verified from the
    objects' md5 metadata and a generation appended per History folder;
    `subset_urls` (PATH with --subset) narrow it to the objects they select.
    """
    options = GenerateOptions(algorithms=algorithms, ignore_patterns=patterns)
    try:
        store = GcloudStore.resolve(url)
        with live_bar(_GENERATE_ASC_HEADING) as bar:
            outcome = generate_bucket(
                store,
                url,
                options,
                subset_urls=subset_urls or None,
                on_phase=_phase_label(bar),
                on_line=line_sink(verbose, bar.console),
            )
            bar.finish(int(outcome.result.generate_code))
    except MhlError as e:
        sys.exit(fail(e))
    sys.exit(_print_bucket_generation(outcome, verbose))


def generate_asc_bucket_urls(
    urls: "tuple[str, ...]", algorithms: tuple[str, ...], patterns: tuple[str, ...], verbose: bool
) -> None:
    """
    `generate --subset gs://…`: each URL's History is the closest one above it
    in the bucket, and every History gets one generate over its URLs; exits with
    the first non-zero code.
    """
    options = GenerateOptions(algorithms=algorithms, ignore_patterns=patterns)
    exit_status = 0
    try:
        store = GcloudStore.resolve(BucketUrl.parse(urls[0]))
        with live_bar(_GENERATE_ASC_HEADING) as bar:
            outcomes = generate_bucket_subset(
                store, urls, options, on_phase=_phase_label(bar), on_line=line_sink(verbose, bar.console)
            )
            for outcome in outcomes:
                exit_status = _pass_code(exit_status, int(outcome.result.generate_code))
            bar.finish(exit_status)
    except MhlError as e:
        sys.exit(fail(e))
    for outcome in outcomes:
        _print_bucket_generation(outcome, verbose)
    sys.exit(exit_status)


def _print_bucket_generation(outcome: "BucketGeneration", verbose: bool) -> int:
    """
    A bucket generate's lines as a local one's, plus the generations' URLs under
    -v; its exit code.
    """
    print_lines(render_generate_lines(outcome.result.report, verbose, streamed=outcome.result.streamed))
    if verbose:
        for generation in outcome.generations:
            _stdout_line(f"Created new generation: {generation}")
    return int(outcome.result.generate_code)


def generate_classic_bucket(
    url: BucketUrl, output: "BucketUrl | None", patterns: tuple[str, ...], verbose: bool
) -> None:
    """
    generate classic on a bucket prefix: a classic MHL of the objects under it
    written from their md5 metadata and put at the prefix - or at `output`, a
    parent prefix, as -o places one on a drive.
    """
    try:
        store = GcloudStore.resolve(url)
        with live_bar(_GENERATE_CLASSIC_HEADING) as bar:
            outcome = seal_bucket(
                store,
                url,
                output=output,
                exclude_patterns=patterns,
                on_phase=_phase_label(bar),
                on_line=line_sink(verbose, bar.console),
            )
            bar.finish(int(outcome.result.code))
    except MhlError as e:
        sys.exit(fail(e))
    for line in outcome.result.findings():
        log(line, colour="", stream=sys.stderr)
    sys.exit(int(outcome.result.code))


def verify_bucket_prefix(url: BucketUrl, verbose: bool, recursive: bool) -> None:
    """
    verify on a bucket prefix: the manifests there - the History and the
    classic manifests directly under it; every one beneath it with `recursive`
    - verified from the objects' md5 metadata (mhl_suite.bucket.verify_bucket),
    each rendered as a local one is, the pass closed by the same summary line
    and exit-code rule. A prefix holding none gets a directory's warning, exit 0.
    """
    below: list[int] = []  # told only when nothing was found: what -r would reach
    try:
        store = GcloudStore.resolve(url)
        exit_status = _verify_bucket_pass(
            lambda on_phase: verify_bucket(
                store, url, recursive=recursive, on_phase=on_phase, on_nothing_found=below.append
            ),
            verbose,
        )
    except MhlError as e:
        sys.exit(fail(e))
    if below:
        _warn_nothing_found(url, below[0])
    else:
        _log_summary(exit_status, [], verbose=verbose, diff_cmd=_diff_command(url, None, recursive))
    sys.exit(exit_status)


def verify_bucket_urls(urls: "tuple[str, ...]", verbose: bool, at: "BucketUrl | None" = None) -> None:
    """
    `verify --subset gs://…`: the MHLs recording the URLs are inferred over the
    bucket's prefixes - or, with `at` (PATH), taken from that prefix - and each
    is verified over its URLs, rendered as a prefix is, the closing line a
    subset's.
    """
    try:
        store = GcloudStore.resolve(at or BucketUrl.parse(urls[0]))
        exit_status = _verify_bucket_pass(
            lambda on_phase: verify_bucket_subset(store, urls, at=at, on_phase=on_phase), verbose
        )
    except MhlError as e:
        sys.exit(fail(e))
    _log_summary(exit_status, [], verbose=verbose, subset=True)
    sys.exit(exit_status)


def _verify_bucket_pass(run: "Callable[[Callable[[str], None]], Iterable[BucketVerification]]", verbose: bool) -> int:
    """
    One verify pass over the BucketVerifications `run` yields, given the live
    bar's phase label: each status line rendered through the bar's console, the
    pass's exit code returned.
    """
    exit_status = 0
    with live_bar(_VERIFY_HEADING) as bar:
        for label, kind, report in run(_phase_label(bar)):
            _render_status(verify_status_line(report, label, verbose, kind), bar.console)
            exit_status = _pass_code(exit_status, report.code)
        bar.finish(exit_status)
    return exit_status


def diff_bucket_prefix(url: BucketUrl, verbose: bool, recursive: bool, patterns: tuple[str, ...]) -> None:
    """
    diff on a bucket prefix: the manifests verify takes there, each diffed
    against the object listing (mhl_suite.bucket.diff_bucket) and rendered as a
    local one is, the pass closed by diff's summary line and exit-code rule. A
    prefix holding none gets a directory's warning, exit 0.
    """
    below: list[int] = []
    codes: list[int] = []
    try:
        store = GcloudStore.resolve(url)
        with live_bar(_DIFF_HEADING) as bar:
            passes = diff_bucket(
                store,
                url,
                recursive=recursive,
                exclude_patterns=patterns,
                on_phase=_phase_label(bar),
                on_nothing_found=below.append,
            )
            for label, kind, report in passes:
                _render_status(diff_status_line(report, label, verbose, kind), bar.console)
                codes.append(report.code)
            bar.finish(_pass_exit_status(codes))
    except MhlError as e:
        sys.exit(fail(e))
    if below:
        _warn_nothing_found(url, below[0])
        sys.exit(0)
    sys.exit(_close_diff(codes))


def schema_check_bucket_prefix(url: BucketUrl, recursive: bool) -> int:
    """
    xsd on a bucket prefix: the MHL files there validated each on its own and
    rendered as a local one is; the closing line and exit code are the schema
    check's. A prefix holding none gets a directory's warning, exit 0.
    """
    below: list[int] = []
    try:
        store = GcloudStore.resolve(url)
        with live_bar(_XSD_HEADING) as bar:
            codes = schema_check_bucket(
                store,
                url,
                recursive=recursive,
                emit=lambda sl: _render_status(sl, bar.console),
                on_phase=_phase_label(bar),
                on_nothing_found=below.append,
            )
            bar.finish(next((code for code in codes if code), 0))
    except MhlError as e:
        sys.exit(fail(e))
    if below:
        _warn_nothing_found(url, below[0])
        return 0
    return _close_schema_check(codes)


def flatten_bucket_prefix(url: BucketUrl, destination: str, verbose: bool, subset_urls: "tuple[str, ...]" = ()) -> None:
    """
    flatten on a bucket prefix: the History there consolidated into a packing
    list in the local directory `destination` (mhl_suite.bucket.flatten_bucket),
    reported as a local flatten is; `subset_urls` narrow the packing list to the
    records they select.
    """
    try:
        store = GcloudStore.resolve(url)
        with live_bar(_FLATTEN_HEADING) as bar:
            result = flatten_bucket(
                store, url, destination, subset_urls=subset_urls or None, on_phase=_phase_label(bar)
            )
    except MhlError as e:
        sys.exit(fail(e))
    _print_flatten(result, verbose)


def flatten_bucket_urls(urls: "tuple[str, ...]", destination: str, verbose: bool) -> None:
    """
    `flatten --subset gs://…`: the History is the closest one above the URLs,
    the packing list covers the records they select.
    """
    try:
        store = GcloudStore.resolve(BucketUrl.parse(urls[0]))
        with live_bar(_FLATTEN_HEADING) as bar:
            result = flatten_bucket_subset(store, urls, destination, on_phase=_phase_label(bar))
    except MhlError as e:
        sys.exit(fail(e))
    _print_flatten(result, verbose)


# -----------------------------------------------------------------------------
# verify / xsd
# -----------------------------------------------------------------------------


def _item_display_name(item: Found) -> str:
    """The short name shown on the progress label: the manifest's filename."""
    return item.latest.name if isinstance(item, AscmhlHistory) else item.path.name


def _warn_nothing_found(src: "Path | BucketUrl", below: int, hint: "str | None" = None) -> None:
    """
    The warning for a directory holding no MHL file where it was looked for;
    `below` counts what a recursive search would find, which -r then reaches.
    `hint` goes on the line under it.
    """
    if below:
        message = f"No MHL files directly under '{src}' ({below} found below; use -r for recursive search)"
    else:
        message = f"No MHL files found under '{src}'"
    log_lines([message, f"  {hint}"] if hint else [message], colour=ORANGE, stream=sys.stderr)


def _mhls_among(found: "Iterable[object]") -> int:
    """How many MHLs a search found, the directories it could not list aside."""
    return sum(not isinstance(item, UnreadableDirectory) for item in found)


def _pass_items(
    src: Path, recursive: bool, manifest: "Path | None" = None, *, subset_hint: bool = False
) -> "list[Found]":
    """
    The items of a verify or diff pass: `src` paired with `manifest`, the one
    item, else what discovery finds at `src`, the directories it could not list
    among them. With `subset_hint` (verify), the warning for a directory holding
    none points at --subset when it lies inside an ASC MHL history.
    """
    if manifest is not None:
        return [StandaloneManifest(path=manifest, root=src)]
    items = discover(src, recursive=recursive)
    if src.is_dir() and not items:
        hint = _subset_hint(src) if subset_hint else None
        _warn_nothing_found(src, 0 if recursive else _mhls_among(discover(src, recursive=True)), hint)
    return items


class _Pacing:
    """
    What paces the bar of one pass: the parsed weights of the items verified
    whole, plus - as each subset item's engine reports it (on_total) - the
    volume that item is about to hash.
    """

    def __init__(self, bar: "Bar | NullBar", weights: "list[int]") -> None:
        self.bar = bar
        self.expected = sum(weights)
        self.reported: list[int] = []
        if self.expected:
            bar.total(self.expected)

    def on_total(self, total: int) -> None:
        self.reported.append(total)
        self.expected += total
        self.bar.total(self.expected)


def _run(
    src: Path,
    verbose: bool,
    manifest: "Path | None" = None,
    selection: "str | list[str] | None" = None,
    recursive: bool = False,
    directory_hashes: bool = False,
) -> "tuple[int, list[ManifestResult], bool]":
    """
    Execute the verification pass on `src` - or, with `manifest`, verify the
    directory `src` against that standalone ASC MHL manifest: what discovery
    finds, each whole (see _run_targets).

    Returns (exit_status, manifest_results, found). `found` is True if at least
    one manifest was located to verify, False only when a directory scan turns
    up no MHL files (or src is neither file nor directory). manifest_results
    can't stand in for this: a file that cannot be verified as a manifest at all
    produces no per-manifest result, so the report decision needs an explicit
    signal.
    """
    # Discovery finds and classifies every manifest once; each item parses/loads
    # itself lazily and caches the result, so the weights below and the verify
    # pass share one parse.
    items = _pass_items(src, recursive, manifest, subset_hint=True)
    if not items:
        return 0, [], False
    targets: list[tuple[Found, Subset | None]] = [(item, None) for item in items]
    code, results = _run_targets(targets, verbose, selection, directory_hashes, _diff_command(src, manifest, recursive))
    return code, results, True


def _run_targets(
    targets: "Sequence[tuple[Found, Subset | None]]",
    verbose: bool,
    selection: "str | list[str] | None" = None,
    directory_hashes: bool = False,
    diff_cmd: "str | None" = None,
) -> "tuple[int, list[ManifestResult]]":
    """
    Execute the verification pass over `targets`: each discovered item with the
    select subset its run is narrowed to. A directory discovery could not list
    is reported in its place and the pass goes on.

    Returns (exit_status, manifest_results).

    exit_status: 0 if every MHL verified, otherwise the first non-zero code
    encountered in walk order. The first-non-zero rule gives automation a
    stable, non-zero signal on any failure without attempting to rank severity
    across independent manifests. The one exception is unknown files (21), a
    warning rather than a failure.

    manifest_results: collected per-manifest outcomes used to render the
    structured report when --report is active. Always populated regardless of
    whether --report was requested. A file that cannot be verified as a manifest
    at all (not one, malformed XML, a standalone ASC MHL manifest met in a walk)
    produces no per-manifest result.

    Note: because the exit code is the first failure rather than the worst, a
    later more-severe failure (e.g. exit 11 hash mismatch) can be masked by an
    earlier milder one (e.g. exit 10 missing file). The per-manifest status
    lines printed to the terminal always show the full picture; the exit code is
    intentionally coarse.

    On a terminal the pass runs under a live bar and all output produced during
    it - per-manifest status lines, backend ERROR: lines, verbose OK: lines - is
    routed through the bar's console so the display is not disrupted. The bar
    stays when the pass ends; the summary line prints after it. Otherwise each
    line goes to the stream of its kind (see _render_status).
    """
    if directory_hashes and any(isinstance(item, ClassicManifest) for item, _ in targets):
        _notice("directory hashes apply to ASC MHLs only; classic MHLs record none")

    exit_status = 0
    mhl_status = 0  # the pass's code over its MHLs alone
    manifest_results: list[ManifestResult] = []
    with live_bar(_VERIFY_HEADING) as bar:
        # Byte weights pace the bar; they come from the items' own parsed
        # manifests (XML parse only, no hashing). Classic MHL requires a <size>
        # on every entry, so a zero weight there means a malformed manifest. ASC
        # MHL's size is optional. Verify is the source of truth, the weight only
        # paces the bar. Without a bar nothing is parsed ahead. A subset item's
        # engine paces the bar itself (on_total), once the subset has passed its
        # checks - a subset refused before any byte is read leaves no bar.
        weights = [item.weight() if bar.console is not None and subset is None else 0 for item, subset in targets]
        pacing = _Pacing(bar, weights)
        done = 0
        for (item, subset), weight in zip(targets, weights, strict=True):
            bar.show(_item_display_name(item))
            # The bar advances per chunk as files hash (from worker threads
            # under the adaptive controller; rich locks); after each manifest it
            # is set to the running weight, which covers entries that read no
            # media bytes (directory/<null>) and corrects any over-read.
            before = len(pacing.reported)
            code, mr = verify_item(
                item,
                verbose,
                selection,
                emit=lambda sl: _render_status(sl, bar.console),
                on_bytes=bar.advance,
                directory_hashes=directory_hashes,
                subset=subset,
                on_total=pacing.on_total if subset is not None else None,
            )
            done += sum(pacing.reported[before:]) or weight
            bar.reach(done)
            if mr is not None:
                manifest_results.append(mr)
            exit_status = _pass_code(exit_status, code)
            if not isinstance(item, UnreadableDirectory):
                mhl_status = _pass_code(mhl_status, code)
        bar.finish(exit_status)

    unreadable = any(isinstance(item, UnreadableDirectory) for item, _ in targets)
    _log_summary(mhl_status, manifest_results, verbose=verbose, diff_cmd=diff_cmd, unreadable=unreadable)
    return exit_status, manifest_results


def _diff_command(src: "Path | BucketUrl", manifest: "Path | None", recursive: bool) -> str:
    """The `mhl diff` invocation matching a verify pass's target."""
    if manifest is not None:
        return f"mhl diff {shlex.quote(str(manifest))} --root {shlex.quote(str(src))}"
    flag = "-r " if recursive else ""
    return f"mhl diff {flag}{shlex.quote(str(src))}"


def _pass_code(exit_status: int, code: int) -> int:
    """
    A pass's exit code after one more item: the first non-zero code, except that
    a warning is replaced by a later failure.
    """
    if exit_status == 0 or (exit_status in WARNINGS and code != 0 and code not in WARNINGS):
        return code
    return exit_status


def _pass_exit_status(codes: "Iterable[int]") -> int:
    """A pass's exit code over its items' codes, in order."""
    exit_status = 0
    for code in codes:
        exit_status = _pass_code(exit_status, code)
    return exit_status


def _unreadable_closing(failure: "str | None") -> str:
    """
    The closing line of a pass that met an unreadable directory: that alone, or
    after what else failed.
    """
    said = f"{failure}, and some directories" if failure else "Some directories"
    return f"❌ {said} are unreadable. See details above."


def _log_summary(
    exit_status: int,
    manifest_results: "list[ManifestResult]",
    *,
    verbose: bool = False,
    diff_cmd: "str | None" = None,
    subset: bool = False,
    unreadable: bool = False,
) -> None:
    """
    The closing line of a pass: success on stdout, failure on stderr. A subset
    run's - `subset`, or a manifest result carrying a scope. `exit_status` is
    the pass's code over its MHLs; `unreadable`, whether it met a directory it
    could not list.
    """
    subset = subset or any(mr.subset is not None for mr in manifest_results)
    verified = "The selected files have" if subset else "All MHL manifests have"
    failed = f"Verification failed for some of the {'selected' if subset else 'MHL'} files"
    if unreadable:
        log_error(_unreadable_closing(failed if exit_status and exit_status not in WARNINGS else None))
    elif exit_status == 0:
        # Flag when any manifest relied on non-hash checks (<null>) - the ✨
        # becomes a ⚠️ warning and the qualifier is appended.
        has_size_only = any(mr.n_size_only for mr in manifest_results)
        has_existence_only = any(mr.n_existence_only for mr in manifest_results)
        kinds = [k for k, present in (("size-only", has_size_only), ("existence-only", has_existence_only)) if present]
        emoji = "⚠️ " if kinds else "✨️"
        suffix = f" (some of them with {' and '.join(kinds)} checks)." if kinds else "."
        log_success(
            f"{emoji} {verified} been successfully verified{suffix}",
        )
    elif exit_status == ExitCode.NEW_FILES:
        if verbose:
            follow_up = "See details above."
        elif diff_cmd is not None:
            follow_up = f"Re-run with -v, or run '{diff_cmd}' to list them."
        else:
            follow_up = "Re-run with -v to list them."
        log_warning(f"⚠️  {verified} been verified, but unknown files were found. {follow_up}")
    elif exit_status in WARNINGS:
        log_warning(f"⚠️  {verified} been verified, with warnings. See details above.")
    else:
        log_error(f"❌ {failed}. See details above.")


def _schema_check(src: Path, recursive: bool) -> int:
    """
    Validate the MHL files at `src` (every one under it with `recursive`, or
    `src` itself) against the XSD its kind calls for, one status line per file
    (see discovery.schema_targets), every file checked all the same.
    """
    targets = schema_targets(src, recursive=recursive)
    if not targets:
        _warn_nothing_found(src, 0 if recursive else _mhls_among(schema_targets(src, recursive=True)))
        return 0
    codes = [
        report_unreadable(target, _render_status)
        if isinstance(target, UnreadableDirectory)
        else schema_check_file(target, emit=_render_status)
        for target in targets
    ]
    return _close_schema_check(codes, len(targets) - _mhls_among(targets))


def _close_schema_check(codes: "list[int]", unreadable: int = 0) -> int:
    """
    The closing line of a schema check over its files' codes, and its exit code.
    `unreadable` of the codes are directories that could not be listed.
    """
    exit_status = next((code for code in codes if code), 0)
    failed = "Schema check failed for some of the MHL files"
    if unreadable:
        log_error(_unreadable_closing(failed if sum(code != 0 for code in codes) > unreadable else None))
    elif exit_status == 0:
        log_success("✨️ All MHL files are schema valid.")
    else:
        log_error(f"❌ {failed}. See details above.")
    return exit_status


def verify(
    src: Path,
    verbose: bool,
    selection: "str | list[str] | None",
    manifest: "Path | None",
    report: bool,
    recursive: bool = False,
    directory_hashes: bool = False,
) -> None:
    """
    Verify the MHLs at `src` (every one under it with `recursive`, or `src`
    itself), read-only, and exit on the first non-zero code. With `report`,
    write the verification report into the target directory - after verifying,
    so a directory with no MHL files does not leave an empty log behind.
    `directory_hashes` also compares ASC MHL directory hashes.
    """
    started_at = datetime.now().astimezone()
    try:
        exit_status, manifest_results, found = _run(src, verbose, manifest, selection, recursive, directory_hashes)
    except MhlError as e:
        sys.exit(fail(e))
    if report and found:
        _write_report(src, started_at, manifest_results, exit_status)
    sys.exit(exit_status)


def verify_subset(
    subset_paths: "tuple[str, ...]",
    verbose: bool,
    selection: "str | list[str] | None",
    report: bool,
    directory_hashes: bool = False,
    standalone: "tuple[Path, Path] | None" = None,
    at: "Path | None" = None,
) -> None:
    """
    `verify --subset`: the MHLs recording the paths are inferred and each is
    verified over its paths, or - with `standalone`, the (root, manifest) pair
    named with --root - that one manifest over the paths inside its root, or -
    with `at` (PATH) - the MHLs there that record them. With `report`, the
    report goes into the root every MHL shares; paths spanning several roots
    are refused (2) before any byte is read.
    """
    started_at = datetime.now().astimezone()
    try:
        targets: list[tuple[DiscoveredItem, Subset | None]]
        if standalone is not None:
            root, manifest = standalone
            targets = [(StandaloneManifest(path=manifest, root=root), Subset.parse(subset_paths, root))]
        elif at is not None:
            targets = _subset_targets_at(subset_paths, at)
        else:
            targets = [(target.item, target.subset) for target in infer_subset_targets(subset_paths)]
        roots = list(dict.fromkeys(item_root(item) for item, _ in targets))
        if report and len(roots) > 1:
            raise SubsetError(
                "--report writes one report into the data set's root; the subset spans several: "
                + ", ".join(f"'{root}'" for root in roots)
            )
        exit_status, manifest_results = _run_targets(targets, verbose, selection, directory_hashes)
    except MhlError as e:
        sys.exit(fail(e))
    if report:
        _write_report(roots[0], started_at, manifest_results, exit_status)
    sys.exit(exit_status)


def _subset_targets_at(subset_paths: "tuple[str, ...]", at: Path) -> "list[tuple[DiscoveredItem, Subset | None]]":
    """
    `verify PATH --subset`: the MHLs at `at` - a directory's History and classic
    manifests, or the one MHL file named - that record the paths, each with its
    subset (discovery.subset_groups_at); every path must lie inside their data
    set. SubsetError (2) for a PATH holding no MHL.
    """
    items = all_readable(discover(at))
    if not items:
        raise SubsetError(f"no MHL files found under '{at}' to verify the subset against")
    level = os.fspath(at if at.is_dir() else item_root(items[0]))
    located = []
    for typed in subset_paths:
        scope_relative(typed, level)
        located.append((os.path.abspath(typed), typed))
    groups = subset_groups_at(located, level, items, str(at))
    return [(item, Subset.parse(typed, item_root(item))) for item, typed in groups]


def _write_report(src: Path, started_at: datetime, manifest_results: "list[ManifestResult]", exit_status: int) -> None:
    """Write the verification report next to `src` and say where."""
    finished_at = datetime.now().astimezone()
    with open_report(src) as (rf, rp):
        render_report(rf, src, started_at, finished_at, manifest_results, exit_status)
    _stdout_line(f"report saved to: {rp}")


# -----------------------------------------------------------------------------
# diff / flatten
# -----------------------------------------------------------------------------


# The codes of a diff that ran and found a difference; unknown files (21) only
# warn, and any other non-zero code means the item could not be diffed.
_DIFF_FINDING_CODES = (ExitCode.MISSING, ExitCode.SIZE_MISMATCH)


def diff(
    src: Path, verbose: bool, manifest: "Path | None" = None, recursive: bool = False, patterns: tuple[str, ...] = ()
) -> None:
    """
    Diff the MHLs at `src` - verify's discovery rule, or `src` against a
    standalone `manifest` - each alone: unknown, missing and size-differing
    files. `patterns` exclude paths from a classic manifest's unknown files, as
    a `generate classic -e` left them out. Exits with the pass's code.
    """
    items = _pass_items(src, recursive, manifest)
    if not items:
        sys.exit(0)
    if patterns and any(isinstance(item, AscmhlHistory | StandaloneManifest) for item in items):
        _notice("exclude patterns apply to classic MHLs only; ASC MHLs use their recorded ignore patterns")
    codes = [diff_item(item, verbose, emit=_render_status, exclude_patterns=patterns) for item in items]
    sys.exit(_close_diff(codes, len(items) - _mhls_among(items)))


def _close_diff(codes: "list[int]", unreadable: int = 0) -> int:
    """
    The closing line of a diff pass over its items' codes, and its exit code:
    the first non-zero one. The line tells found differences from items that
    could not be diffed at all, and from the `unreadable` of the codes that are
    directories that could not be listed.
    """
    exit_status = _pass_exit_status(codes)
    differences = any(code in _DIFF_FINDING_CODES for code in codes)
    ran = (ExitCode.OK, ExitCode.NEW_FILES, *_DIFF_FINDING_CODES)
    undiffable = sum(code not in ran for code in codes) > unreadable
    if unreadable and undiffable and differences:
        log_error(_unreadable_closing("Differences found, some MHL files could not be diffed"))
    elif unreadable and undiffable:
        log_error(_unreadable_closing("Some MHL files could not be diffed"))
    elif unreadable:
        log_error(_unreadable_closing("Differences found for some of the MHL files" if differences else None))
    elif exit_status == 0:
        log_success("✨️ No differences found.")
    elif exit_status == ExitCode.NEW_FILES:
        log_warning("⚠️  No differences found, but unknown files were found. See details above.")
    elif undiffable and differences:
        log_error("❌ Differences found, and some MHL files could not be diffed. See details above.")
    elif undiffable:
        log_error("❌ Some MHL files could not be diffed. See details above.")
    else:
        log_error("❌ Differences found for some of the MHL files. See details above.")
    return exit_status


def flatten(path: str, destination: str, verbose: bool, subset: "Subset | None" = None) -> None:
    """
    Consolidate a history into a packing list plus collection entry. `subset`
    narrows the packing list to a select subset of the history.
    """
    try:
        result = flatten_ascmhl(path, destination, subset=subset)
    except MhlError as e:
        sys.exit(fail(e))
    _print_flatten(result, verbose)


def _print_flatten(result: "FlattenResult", verbose: bool) -> None:
    """
    What a flatten wrote: the packing list (and its subset), the collection
    under -v.
    """
    label = "" if result.subset is None else f" ({result.subset.label})"
    _stdout_line(f"Created packing list: {result.packinglist}{label}")
    if verbose:
        _stdout_line(f"Updated collection: {result.collection}")


def flatten_subset(subset_paths: "tuple[str, ...]", destination: str, verbose: bool) -> None:
    """
    `flatten --subset`: the History is the closest one holding the paths.
    """
    try:
        targets = infer_subset_targets(subset_paths, histories_only=True)
        if len(targets) > 1:
            roots = ", ".join(f"'{item_root(target.item)}'" for target in targets)
            raise SubsetError(f"a packing list consolidates one ASC MHL history; the subset spans several: {roots}")
    except MhlError as e:
        sys.exit(fail(e))
    (target,) = targets
    flatten(str(item_root(target.item)), destination, verbose, target.subset)


# -----------------------------------------------------------------------------
# refactor
# -----------------------------------------------------------------------------


def run_refactor(
    report_paths: "list[str]",
    verbose: bool,
    write: "Callable[[TransferReport, ResolvedRoot], int]",
    *,
    root: "str | None",
    records_directories: bool,
    patterns: tuple[str, ...] = (),
) -> None:
    """
    The `refactor` command around a dialect's own manifest writer, once per job:
    load the job, find the directory it describes, resolve the report against it
    and call `write(report, resolved)`, which returns 0 or the exit code of its
    failure. A failed job does not stop the others; the exit code is the first
    non-zero one.
    """
    if root is not None and not os.path.isdir(root):
        sys.exit(fail(f"--root '{root}' is not a directory"))
    codes = [
        refactor_job(paths, verbose, write, root, records_directories, patterns) for paths in group_jobs(report_paths)
    ]
    sys.exit(next((code for code in codes if code), 0))


def refactor_job(
    paths: "list[str]",
    verbose: bool,
    write: "Callable[[TransferReport, ResolvedRoot], int]",
    root: "str | None",
    records_directories: bool,
    patterns: tuple[str, ...] = (),
) -> int:
    """One job of `run_refactor`: 0, or the exit code of its failure; 10 when a listed path is absent from disk."""
    report = load_report_root(paths, root)
    if isinstance(report, int):
        return report
    (directory,) = report.destinations
    resolved = resolve_report_root(
        report, directory, verbose, warn_absent_empty_dirs=records_directories, patterns=patterns
    )
    return resolved if isinstance(resolved, int) else write(report, resolved)


def load_report_root(report_paths: "list[str]", root: "str | None" = None) -> "TransferReport | int":
    """
    Load one job's report(s) and return the job retargeted onto the one
    directory it describes: `root`, else the sibling of the report's folder
    named as one of its destinations. The exit code when that fails.
    """
    try:
        report = load_job(report_paths)
        report = locate_root(report) if root is None else retarget(report, root)
    except MhlError as e:
        return fail(e)
    for label in report.unsupported_labels:
        _stderr_line(f"[WARNING] {label} digests cannot be recorded in an MHL; ignored")
    return report


def resolve_report_root(
    report: TransferReport,
    root: str,
    verbose: bool,
    *,
    warn_absent_empty_dirs: bool = False,
    patterns: tuple[str, ...] = (),
) -> "ResolvedRoot | int":
    """
    Check the report's entries under `root` against disk. Directories, OS
    metadata and the rows `patterns` exclude show as [SKIP] lines (verbose);
    absent empty folders as a [WARNING] summary line (`warn_absent_empty_dirs`)
    or verbose [SKIP] ones. Any other listed path absent from disk is an [ERROR]
    line and makes the root unusable (exit code 10). [SKIP] lines go to stdout,
    [WARNING] and [ERROR] lines to stderr.
    """
    try:
        resolved = resolve_root(report, root, patterns)
    except MhlError as e:
        return fail(e)
    if verbose:
        for rel in resolved.directories:
            _stdout_line(f"[SKIP] {rel} (directory)")
        for rel, reason in resolved.skipped:
            _stdout_line(f"[SKIP] {rel} ({reason})")
        if not warn_absent_empty_dirs:
            for rel in resolved.absent_empty_directories:
                _stdout_line(f"[SKIP] {rel} (empty directory, not on disk)")
    if warn_absent_empty_dirs and (dirs := resolved.absent_empty_directories):
        noun = "directory" if len(dirs) == 1 else "directories"
        _stderr_line(f"[WARNING] {len(dirs)} missing empty {noun}: {', '.join(dirs)}")
    for rel, kind in resolved.absent:
        _stderr_line(f"[ERROR] missing {kind}: {rel}")
    return int(ExitCode.MISSING) if resolved.absent else resolved


def refactor_ascmhl(report_paths: "list[str]", verbose: bool, root: "str | None") -> None:
    """
    Initiate an ASC MHL history from each job's transfer report, in the
    directory the report describes (see refactor.write_ascmhl_history).
    """

    def write(report: "TransferReport", resolved: "ResolvedRoot") -> int:
        try:
            manifest = write_ascmhl_history(report, resolved, on_line=line_sink(verbose))
        except MhlError as e:
            return fail(e)
        if verbose:
            _stdout_line(f"Created new generation: {manifest}")
        return 0

    run_refactor(report_paths, verbose, write, root=root, records_directories=True)


def refactor_classic(
    report_paths: "list[str]",
    verbose: bool,
    output_dir: "str | None",
    root: "str | None",
    patterns: tuple[str, ...] = (),
) -> None:
    """
    Write a classic MHL from each job's transfer report, into the directory the
    report describes - `root`, else the sibling of the report's folder named as
    its destination. The rows `patterns` match are left out, and the patterns
    disclosed in the manifest's <log>.
    """

    def write(report: "TransferReport", resolved: "ResolvedRoot") -> int:
        try:
            write_classic_mhl(
                report, resolved, output_dir=output_dir, on_line=line_sink(verbose), on_warning=_stderr_line
            )
        except MhlError as e:
            return fail(e)
        return 0

    run_refactor(report_paths, verbose, write, root=root, records_directories=False, patterns=patterns)


def report_resolved_sources(resolved: ResolvedSources, verbose: bool) -> int:
    """
    Show the disk check of an MHL refactor: skipped paths as verbose [SKIP]
    lines (stdout), absent files and size differences as [ERROR] lines (stderr).
    Returns the exit code that stops the refactor, or 0.
    """
    if verbose:
        for rel, reason in resolved.skipped:
            _stdout_line(f"[SKIP] {rel} ({reason})")
    for rel in resolved.missing:
        _stderr_line(f"[ERROR] missing file: {rel}")
    for entry in resolved.size_mismatches:
        _stderr_line(f"{status_line(entry)}  ({failure_paren(entry)})")
    return int(resolved.code)


def refactor_ascmhl_from_mhls(paths: "list[str]", verbose: bool, root: "str | None") -> None:
    """
    Initiate an ASC MHL history from classic MHLs and standalone ASC MHL
    manifests of one directory, one generation each, oldest first. A later
    generation's digest that differs from an earlier one's is recorded `failed`
    and reported as a hash mismatch.
    """
    try:
        root, sources = load_asc_sources(paths, root)
    except MhlError as e:
        sys.exit(fail(e))
    warned: set[str] = set()
    for source in sources:
        for tag, why in source.unsupported:
            if tag not in warned:
                warned.add(tag)
                _stderr_line(f"[WARNING] {tag} digests cannot be recorded in an ASC MHL ({why}); ignored")
    resolved = resolve_sources(sources, root)
    if code := report_resolved_sources(resolved, verbose):
        sys.exit(code)
    try:
        manifests, entries = write_ascmhl_from_sources(sources, resolved, on_line=line_sink(verbose))
    except MhlError as e:
        sys.exit(fail(e))
    report = VerifyReport(entries=entries)
    for line in render_generate_lines(report, verbose, streamed=verbose):
        _stderr_line(line)
    if verbose:
        for manifest in manifests:
            _stdout_line(f"Created new generation: {manifest}")
    sys.exit(int(verify_exit_code(entries)))


def refactor_classic_from_mhls(
    paths: "list[str]", verbose: bool, output_dir: "str | None", root: "str | None", patterns: tuple[str, ...] = ()
) -> None:
    """
    Write a classic MHL from each ASC MHL history or standalone ASC MHL
    manifest. A failed source does not stop the others; the exit code is the
    first non-zero one.
    """
    codes = [_refactor_classic_source(path, verbose, output_dir, root, patterns) for path in dict.fromkeys(paths)]
    sys.exit(next((code for code in codes if code), 0))


def _refactor_classic_source(
    path: str, verbose: bool, output_dir: "str | None", root: "str | None", patterns: tuple[str, ...]
) -> int:
    try:
        root, source = load_classic_source(path, root)
    except MhlError as e:
        return fail(e)
    for rel in source.unusable:
        _stderr_line(f"[WARNING] no usable hash entry: {rel} (not recorded)")
    resolved = resolve_sources([source], root, exclude_patterns=patterns, fill_from_disk=True)
    if code := report_resolved_sources(resolved, verbose):
        return code
    try:
        write_classic_from_source(
            source, resolved, output_dir=output_dir, on_line=line_sink(verbose), on_warning=_stderr_line
        )
    except MhlError as e:
        return fail(e)
    return 0


# -----------------------------------------------------------------------------
# rename
# -----------------------------------------------------------------------------


def rename(old: str, new: str, verbose: bool) -> None:
    """
    Rename a file/directory and update every MHL that records it: the closest
    ASC MHL history gets a generation recording previousPath (spec 5.6.6), the
    classic MHLs above it get their <file> paths rewritten.
    """
    try:
        result = rename_item(old, new)
    except MhlError as e:
        sys.exit(fail(e))
    for report in result.reports:
        print_lines(render_verify_lines(report, verbose))
    # Always listed, -v or not: a rename edits MHLs other tools wrote, possibly
    # several folders up, and the user must be able to see which.
    for edit in result.edits:
        changes = []
        if edit.renamed:
            changes.append(f"{edit.renamed} {'entry' if edit.renamed == 1 else 'entries'} renamed")
        if edit.rehashed:
            changes.append(f"{edit.rehashed} MHL {'record' if edit.rehashed == 1 else 'records'} re-hashed")
        _stdout_line(f"Updated MHL: {edit.path} ({', '.join(changes)})")
    if verbose and result.generation is not None:
        _stdout_line(f"Created new generation: {result.generation}")
    sys.exit(result.code)


# -----------------------------------------------------------------------------
# argparse scaffolding
# -----------------------------------------------------------------------------

_SUBCOMMANDS = {"generate", "verify", "diff", "flatten", "refactor", "rename", "xsd"}
_GLOBAL_FLAGS = {"-v", "--verbose"}  # valid before the subcommand, so the dispatcher looks past them
_DIALECT_VERBS = {"generate", "refactor"}  # the verbs that name the dialect they write
_DIALECTS = ("asc", "classic")
_DEFAULT_DIALECT = "asc"


def build_parser(
    prog: str, description: str
) -> "tuple[argparse.ArgumentParser, argparse._SubParsersAction, argparse.ArgumentParser]":
    """
    The tool's top-level parser: a global --help and -v, --version, and a
    required verb. Returns (parser, subparsers, global_opts).
    """
    global_opts = make_parser()
    global_opts.add_argument("--help", action="help", help="show this help message and exit")
    global_opts.add_argument(
        "-v", "--verbose", action="store_true", default=argparse.SUPPRESS, help="display detailed logs"
    )
    parser = make_parser(prog=prog, description=description, parents=[global_opts])
    parser.add_argument("--version", action="version", version=__version__)
    subparsers = parser.add_subparsers(dest="command", required=True, parser_class=make_parser)
    return parser, subparsers, global_opts


def parse_and_run(parser: argparse.ArgumentParser) -> None:
    """Parse sys.argv, normalise a never-given -v to False, and run the verb's `func`."""
    args = parser.parse_args()
    if not hasattr(args, "verbose"):
        args.verbose = False
    _Run.bucket = any(is_bucket_url(arg) for arg in sys.argv[1:])
    args.func(args)


def default_dialect() -> None:
    """
    generate and refactor name the dialect they write as a subcommand, `asc`
    when none is given: `mhl generate <dir>` is `mhl generate asc <dir>`. Only
    the first argument after the verb (global flags looked past) is taken as a
    dialect, so a directory named like one is spelt `./classic`. `--help`
    without a dialect is the verb's own help, listing both.
    """
    raw = sys.argv[1:]
    at = next((i for i, t in enumerate(raw) if t not in _GLOBAL_FLAGS), len(raw))
    if at == len(raw) or raw[at] not in _DIALECT_VERBS:
        return
    rest = raw[at + 1 :]
    first = next((i for i, t in enumerate(rest) if t not in _GLOBAL_FLAGS), len(rest))
    if (first < len(rest) and rest[first] in _DIALECTS) or "--help" in rest:
        return
    sys.argv.insert(at + 2 + first, _DEFAULT_DIALECT)


def hint_algorithm_flag(verbs: "dict[str, tuple[argparse.ArgumentParser, Callable[[str], bool]]]") -> None:
    """
    `verb -h <algo>` might slip for `verb -a <algo>` ('-h' for "hash"; there is
    no -h). When -h is immediately followed by a name `valid` accepts for that
    verb, the usage error points at -a instead of argparse's generic one. Runs
    after the parsers are built and the dialect defaulted, before parsing.
    `verbs` is keyed by verb, or by `verb dialect` for generate and refactor.
    """
    argv = sys.argv[1:]
    for i in range(len(argv) - 1):
        if argv[i] != "-h":
            continue
        at = next((j for j, t in enumerate(argv[:i]) if t in _SUBCOMMANDS), None)
        if at is None:
            continue
        key = argv[at]
        if key in _DIALECT_VERBS:
            key += " " + next((t for t in argv[at + 1 : i] if t in _DIALECTS), _DEFAULT_DIALECT)
        if key not in verbs:
            continue
        parser, valid = verbs[key]
        if valid(argv[i + 1]):
            parser.error(_usage(f"unrecognized argument: -h; did you mean '-a {argv[i + 1]}' (-a / --algorithm)?"))


# -----------------------------------------------------------------------------
# CLI entry point
# -----------------------------------------------------------------------------


def main() -> None:
    """
    Console-script entry point: after the start-up, the CLI body runs inside the
    PyPI update check, and ends quietly when its reader stops early.
    """
    start_up()
    with quiet_broken_pipe():
        run_with_update_check("mhl-suite", __version__, _main)


def _add_parsers(
    subparsers: "argparse._SubParsersAction", global_opts: argparse.ArgumentParser
) -> "dict[str, argparse.ArgumentParser]":
    """Every verb's parser; returns those that take -a, by verb (`generate <dialect>` for generate)."""
    generate_p = subparsers.add_parser(
        "generate",
        help="write a new ASC MHL history generation (default) or a classic MHL",
        description="Write an MHL of a directory; the dialect defaults to asc.",
        parents=[global_opts],
    )
    generate_dialects = generate_p.add_subparsers(dest="dialect", required=True, parser_class=make_parser)

    generate_asc_p = generate_dialects.add_parser(
        "asc", help="verify data and write a new ASC MHL history generation (default)", parents=[global_opts]
    )
    generate_asc_p.add_argument(
        "path",
        nargs="?",
        default=None,
        type=generate_target,
        help="directory to generate a generation for, a generation .mhl, or a bucket prefix (gs://bucket/prefix); "
        "with --subset, the history to update (default: the closest one above each path)",
    )
    generate_asc_p.add_argument(
        "-a",
        "--algorithm",
        type=parse_asc_algorithms,
        action="append",
        default=None,
        metavar="ALGO[,ALGO...]",
        help=f"hash algorithm: {', '.join(ASC_NAMES)} (default: pre-existing, or {DEFAULT_ALGORITHM}; a bucket: md5)",
    )
    generate_asc_p.add_argument(
        "--directory-hashes",
        action="store_true",
        help="record directory hashes and compare them against the history's",
    )
    add_exclude_arguments(
        generate_asc_p,
        help_suffix=" relative to PATH (with --subset, to the inferred history's root), recorded in the history "
        "from here on",
    )
    add_subset_argument(
        generate_asc_p, "verify and record only this file or directory, in the closest history holding it"
    )
    generate_asc_p.set_defaults(func=lambda a: _generate_asc_args(generate_asc_p, a))

    generate_classic_p = generate_dialects.add_parser(
        "classic",
        help="write a classic MHL of a directory or bucket prefix, nothing verified first",
        parents=[global_opts],
    )
    generate_classic_p.add_argument(
        "path", type=classic_target, help="directory, or gs://bucket/prefix, to write a classic MHL of"
    )
    generate_classic_p.add_argument(
        "-a",
        "--algorithm",
        type=parse_classic_algorithms,
        action="append",
        default=None,
        metavar="ALGO[,ALGO...]",
        help=(
            f"hash algorithm: {', '.join([*CLASSIC_NAMES, NULL_TAG])} "
            f"(default: {CLASSIC_DEFAULT_ALGORITHM}; a bucket: md5)"
        ),
    )
    generate_classic_p.add_argument(
        "-o",
        "--output-dir",
        dest="output_dir",
        default=None,
        metavar="DIR",
        help="directory - or, for a bucket, parent prefix - to write the MHL into (default: the root itself)",
    )
    add_exclude_arguments(generate_classic_p)

    def run_generate_classic(a: argparse.Namespace) -> None:
        if isinstance(a.path, BucketUrl):
            _generate_classic_bucket_args(generate_classic_p, a)
            return
        if a.output_dir is not None and is_bucket_url(a.output_dir):
            generate_classic_p.error(
                _usage(f"-o '{a.output_dir}' names a bucket; a classic MHL of a directory goes to a directory")
            )
        generate_classic(
            a.path,
            combine_classic_algorithms(a.algorithm),
            a.verbose,
            a.output_dir,
            tuple(a.exclude),
        )

    generate_classic_p.set_defaults(func=run_generate_classic)

    verify_p = subparsers.add_parser("verify", help="verify MHLs, read-only (both dialects)", parents=[global_opts])
    _add_walk_arguments(
        verify_p,
        path_type=verify_target,
        path_help="an MHL file, a directory whose MHLs to take, "
        "or a bucket prefix (gs://bucket/prefix) whose MHLs to verify from object metadata; "
        "with --subset, the MHL to verify the paths against (default: inferred from each path)",
        optional=True,
        root_help="the directory a standalone ASC MHL manifest describes",
    )
    verify_p.add_argument(
        "-a",
        "--algorithm",
        type=parse_verify_selection,
        action="append",
        default=None,
        metavar="ALGO[,ALGO...]",
        help=f"hash algorithm: {', '.join([*ASC_NAMES, VERIFY_ALL])} (default: fastest recorded; a bucket: md5)",
    )
    verify_p.add_argument(
        "--directory-hashes",
        action="store_true",
        help="also compare recorded directory hashes (ASC MHL only)",
    )
    verify_p.add_argument("--report", action="store_true", help="export a verification report to the target directory")
    add_subset_argument(verify_p, "verify only this file or directory, against the closest MHLs recording it")
    verify_p.set_defaults(func=lambda a: _verify_args(verify_p, a))

    diff_p = subparsers.add_parser(
        "diff",
        help="report unknown, missing and size-differing files, no hashing (both dialects)",
        parents=[global_opts],
    )
    _add_walk_arguments(
        diff_p,
        path_type=diff_target,
        path_help="an MHL file, a directory whose MHLs to take, "
        "or a bucket prefix (gs://bucket/prefix) whose MHLs to diff against the object listing",
        root_help="the directory a standalone ASC MHL manifest describes",
    )
    add_exclude_arguments(diff_p, help_suffix=", as given to generate classic (classic MHLs only)")
    diff_p.set_defaults(func=lambda a: _diff_args(diff_p, a))

    flatten_p = subparsers.add_parser(
        "flatten", help="consolidate an ASC MHL history into a packing-list manifest", parents=[global_opts]
    )
    flatten_p.add_argument(
        "path",
        nargs="?",
        default=None,
        type=flatten_target,
        help="directory carrying an ascmhl history, a generation .mhl, or a bucket prefix (gs://bucket/prefix); "
        "with --subset, the history to consolidate (default: the closest one holding the paths)",
    )
    flatten_p.add_argument("destination", help="directory to write the packing list and collection into")
    add_subset_argument(flatten_p, "consolidate only this file or directory, from the closest history holding it")

    def run_flatten(a: argparse.Namespace) -> None:
        _refuse_buckets(flatten_p, "flatten writes the packing list into a directory", a.destination)
        if a.subset:
            bucket = _bucket_subset(flatten_p, a)
            _same_medium(flatten_p, a, bucket)
            if bucket:
                if a.path is not None:
                    flatten_bucket_prefix(a.path, a.destination, a.verbose, tuple(a.subset))
                else:
                    flatten_bucket_urls(tuple(a.subset), a.destination, a.verbose)
                return
            if a.path is not None:
                flatten(a.path, a.destination, a.verbose, _parsed_subset(tuple(a.subset), a.path))
            else:
                flatten_subset(tuple(a.subset), a.destination, a.verbose)
            return
        if a.path is None:
            flatten_p.error(_REQUIRED_PATH)
        if isinstance(a.path, BucketUrl):
            flatten_bucket_prefix(a.path, a.destination, a.verbose)
            return
        flatten(a.path, a.destination, a.verbose)

    flatten_p.set_defaults(func=run_flatten)

    refactor_p = subparsers.add_parser(
        "refactor",
        help="refactor transfer reports or MHLs into ASC MHL histories (default) or classic MHLs",
        description="Refactor reports or MHLs into another MHL; the dialect defaults to asc.",
        parents=[global_opts],
    )
    dialects = refactor_p.add_subparsers(dest="dialect", required=True, parser_class=make_parser)
    for dialect, help_text, source_help in (
        (
            "asc",
            "initiate an ASC MHL history from each job's report, or from classic MHLs and standalone manifests "
            "(default)",
            "transfer reports, or classic MHLs and standalone ASC MHL manifests of one directory "
            "(one generation each, oldest first)",
        ),
        (
            "classic",
            "write a classic MHL from each job's report, or from each ASC MHL history or standalone manifest",
            "transfer reports, or ASC MHL histories (directory, ascmhl folder or generation file) "
            "and standalone ASC MHL manifests",
        ),
    ):
        dialect_p = dialects.add_parser(dialect, help=help_text, parents=[global_opts])
        dialect_p.add_argument(
            "source",
            nargs="+",
            help=f"{source_help}; a ShotPut Pro job's .txt and .csv (same folder, same name) are read together",
        )
        dialect_p.add_argument(
            "--root",
            default=None,
            metavar="DIR",
            help="the directory the source describes (default: for a report, the folder beside it named as its "
            "destination; for a classic MHL, its folder)",
        )
        if dialect == "classic":
            dialect_p.add_argument(
                "-o",
                "--output-dir",
                dest="output_dir",
                default=None,
                metavar="DIR",
                help="directory to write the MHL into (default: directory root)",
            )
            add_exclude_arguments(dialect_p)
        dialect_p.set_defaults(func=lambda a, p=dialect_p: _refactor_args(p, a))

    rename_p = subparsers.add_parser(
        "rename", help="rename a file or directory and update every MHL that records it", parents=[global_opts]
    )
    rename_p.add_argument("old", help="current path")
    rename_p.add_argument("new", help="new path")

    def run_rename(a: argparse.Namespace) -> None:
        _refuse_buckets(rename_p, "mhl rename does not take one", a.old, a.new)
        rename(a.old, a.new, a.verbose)

    rename_p.set_defaults(func=run_rename)

    xsd_p = subparsers.add_parser("xsd", help="validate against the XML Schema Definition", parents=[global_opts])
    _add_walk_arguments(
        xsd_p,
        path_type=xsd_target,
        path_help="a .mhl manifest or ascmhl_chain/collection .xml, a directory whose MHL files to check, "
        "or a bucket prefix (gs://bucket/prefix)",
    )
    xsd_p.set_defaults(func=lambda a: sys.exit(_xsd_exit_status(a)))

    return {"generate asc": generate_asc_p, "generate classic": generate_classic_p, "verify": verify_p}


def _add_walk_arguments(
    parser: argparse.ArgumentParser,
    *,
    path_type: "Callable[[str], object]",
    path_help: str,
    optional: bool = False,
    root_help: "str | None" = None,
) -> None:
    """
    The path and discovery options of verify, diff and xsd - one rule: a named
    file is that file, a directory (or a bucket prefix) the MHLs whose scope it
    is, and --recursive every one under it. `path_type` vets the verb's path;
    `optional` (verify) lets --subset stand in for it. --root (verify, diff)
    names the media a standalone ASC MHL manifest describes.
    """
    if optional:
        parser.add_argument("path", nargs="?", default=None, type=path_type, help=path_help)
    else:
        parser.add_argument("path", type=path_type, help=path_help)
    parser.add_argument("-r", "--recursive", action="store_true", help="search the directory's whole tree for MHLs")
    if root_help is not None:
        parser.add_argument("--root", default=None, metavar="DIR", type=root_path, help=root_help)


def _standalone_pair(parser: argparse.ArgumentParser, a: argparse.Namespace) -> "tuple[Path, Path | None]":
    """
    (directory, manifest) for verify/diff: with --root, the root and `path` as
    its standalone manifest; else `path` and None. What `path` holds is the
    loader's call, but a directory or a History's own file is refused here:
    neither is a standalone manifest, and a History knows its root.
    """
    if a.root is None:
        return a.path, None
    if not a.path.is_file() or is_chain_file(a.path) or isinstance(classify(a.path), AscmhlHistory):
        hint = "--root pairs one with the directory it describes"
        parser.error(_usage("is not a standalone ASC MHL manifest", subject=a.path, hint=hint))
    return a.root, a.path


_BUCKET_MD5_ONLY = "a bucket can only be verified by md5, the one MHL format GCS computes"
_BUCKET_SEAL_MD5_ONLY = "a bucket can only be sealed by md5, the one MHL format GCS computes"
_BUCKET_ROOT = "--root pairs a standalone manifest with a local directory; a bucket prefix holds its History"

# What --subset cannot be combined with, and why (spec 5.6.4's select subset is
# a run over files - on a drive or in a bucket - whose MHLs are inferred from
# the paths).
_SUBSET_RECURSIVE = "--subset infers each path's MHL; there is no directory for -r to search"
_SUBSET_MIXED = "--subset takes local paths or gs:// URLs, not both in one run"
_SUBSET_MIXED_PATH = "PATH and --subset are both local paths or both gs:// URLs, not one of each"
_REQUIRED_PATH = "the following arguments are required: path"


def add_subset_argument(parser: argparse.ArgumentParser, help_text: str) -> None:
    """
    `--subset PATH`, repeatable: the select subset a run is narrowed to - a
    file, or a directory standing for everything beneath it, an ordinary path
    or a cloud bucket URL.
    """
    parser.add_argument(
        "--subset",
        action="append",
        default=[],
        metavar="PATH",
        help=f"{help_text} (repeatable; absolute, relative to the current directory or gs://…; "
        "inside PATH when one is given)",
    )


def _same_medium(parser: argparse.ArgumentParser, a: argparse.Namespace, bucket: bool) -> None:
    """
    A PATH with --subset names the MHL the paths are judged from, so both are
    local or both are cloud bucket URLs; mixing them is a usage error.
    """
    if a.path is not None and isinstance(a.path, BucketUrl) != bucket:
        parser.error(_SUBSET_MIXED_PATH)


def _generate_classic_bucket_args(parser: argparse.ArgumentParser, a: argparse.Namespace) -> None:
    """
    generate classic on a bucket: -o names a prefix of the same bucket (the
    engine vets which), -a may name md5 or nothing.
    """
    output = None
    if a.output_dir is not None:
        if not is_bucket_url(a.output_dir):
            parser.error(
                _usage(f"-o '{a.output_dir}' is a directory; a classic MHL of a bucket prefix goes to a prefix of it")
            )
        output = bucket_url(a.output_dir)
    if a.algorithm and combine_classic_algorithms(a.algorithm) != [MD5]:
        parser.error(_BUCKET_SEAL_MD5_ONLY)
    generate_classic_bucket(a.path, output, tuple(a.exclude), a.verbose)


def _verify_args(parser: argparse.ArgumentParser, a: argparse.Namespace) -> None:
    if a.subset:
        _verify_subset_args(parser, a)
        return
    if a.path is None:
        parser.error(_REQUIRED_PATH)
    if isinstance(a.path, BucketUrl):
        _verify_bucket_options(parser, a)
        verify_bucket_prefix(a.path, a.verbose, a.recursive)
        return
    src, manifest = _standalone_pair(parser, a)
    verify(src, a.verbose, combine_selection(a.algorithm), manifest, a.report, a.recursive, a.directory_hashes)


def _verify_bucket_options(parser: argparse.ArgumentParser, a: argparse.Namespace) -> None:
    """
    verify on a bucket: no --root, no --report, no directory hashes, md5 or
    nothing.
    """
    if a.root is not None:
        parser.error(_BUCKET_ROOT)
    if a.report:
        parser.error("--report writes the report into the verified directory; a bucket has none")
    if a.directory_hashes:
        parser.error("--directory-hashes is not available for a bucket: its directories are not hashed")
    if combine_selection(a.algorithm) not in (None, [MD5]):
        parser.error(_BUCKET_MD5_ONLY)


def _bucket_subset(parser: argparse.ArgumentParser, a: argparse.Namespace) -> bool:
    """
    Whether --subset names bucket URLs - well-formed ones; mixing them with
    local paths is a usage error.
    """
    buckets = [is_bucket_url(p) for p in a.subset]
    if any(buckets) and not all(buckets):
        parser.error(_SUBSET_MIXED)
    if all(buckets):
        for value in a.subset:
            try:
                bucket_url(value)
            except argparse.ArgumentTypeError as exc:
                parser.error(f"--subset: {exc}")
    return all(buckets)


def _verify_subset_args(parser: argparse.ArgumentParser, a: argparse.Namespace) -> None:
    """
    `verify --subset`: ordinary paths, or bucket URLs; PATH, when given, names
    the MHL (or the directory whose MHLs) the paths are verified against - a
    standalone manifest, which walking up cannot find, with --root as ever.
    """
    if a.recursive:
        parser.error(_SUBSET_RECURSIVE)
    bucket = _bucket_subset(parser, a)
    _same_medium(parser, a, bucket)
    if bucket:
        _verify_bucket_options(parser, a)
        verify_bucket_urls(tuple(a.subset), a.verbose, at=a.path)
        return
    standalone = None
    if a.root is not None:
        if a.path is None:
            parser.error(
                "--root pairs a standalone ASC MHL manifest with the directory it describes; name the manifest"
            )
        root, manifest = _standalone_pair(parser, a)
        standalone = (root, cast("Path", manifest))
    verify_subset(
        tuple(a.subset),
        a.verbose,
        combine_selection(a.algorithm),
        a.report,
        a.directory_hashes,
        standalone=standalone,
        at=None if standalone else a.path,
    )


def _generate_asc_args(parser: argparse.ArgumentParser, a: argparse.Namespace) -> None:
    algorithms = combine_asc_algorithms(a.algorithm)
    patterns = tuple(a.exclude)
    if a.subset:
        bucket = _bucket_subset(parser, a)
        _same_medium(parser, a, bucket)
        if bucket:
            _generate_bucket_options(parser, a, algorithms)
            if a.path is not None:
                generate_asc_bucket(a.path, algorithms, patterns, a.verbose, tuple(a.subset))
            else:
                generate_asc_bucket_urls(tuple(a.subset), algorithms, patterns, a.verbose)
            return
        if a.path is not None:
            generate_asc_at(a.path, tuple(a.subset), algorithms, a.directory_hashes, patterns, a.verbose)
        else:
            generate_asc_subset(tuple(a.subset), algorithms, a.directory_hashes, patterns, a.verbose)
        return
    if a.path is None:
        parser.error(_REQUIRED_PATH)
    if isinstance(a.path, BucketUrl):
        _generate_bucket_options(parser, a, algorithms)
        generate_asc_bucket(a.path, algorithms, patterns, a.verbose)
        return
    sys.exit(generate_asc(a.path, algorithms, a.directory_hashes, patterns, a.verbose))


def _generate_bucket_options(
    parser: argparse.ArgumentParser, a: argparse.Namespace, algorithms: tuple[str, ...]
) -> None:
    """generate asc on a bucket: no directory hashes, md5 or nothing."""
    if a.directory_hashes:
        parser.error("--directory-hashes is not available for a bucket: its directories are not hashed")
    if algorithms not in ((), (MD5,)):
        parser.error(_BUCKET_MD5_ONLY)


def _diff_args(parser: argparse.ArgumentParser, a: argparse.Namespace) -> None:
    if isinstance(a.path, BucketUrl):
        if a.root is not None:
            parser.error(_BUCKET_ROOT)
        diff_bucket_prefix(a.path, a.verbose, a.recursive, tuple(a.exclude))
        return
    src, manifest = _standalone_pair(parser, a)
    diff(src, a.verbose, manifest, a.recursive, tuple(a.exclude))


def _xsd_exit_status(a: argparse.Namespace) -> int:
    if isinstance(a.path, BucketUrl):
        return schema_check_bucket_prefix(a.path, a.recursive)
    return _schema_check(a.path, a.recursive)


def _refactor_args(parser: argparse.ArgumentParser, a: argparse.Namespace) -> None:
    _refuse_buckets(parser, "mhl refactor does not take one", *a.source, a.root, getattr(a, "output_dir", None))
    patterns = tuple(a.exclude) if a.dialect == "classic" else ()
    try:
        kinds = [source_kind(source).kind for source in a.source]
    except MhlError as e:
        sys.exit(fail(e))
    if any(kind != REPORT for kind in kinds):
        if REPORT in kinds:
            parser.error("pass transfer reports or MHLs, not both")
        if a.root is not None and not os.path.isdir(a.root):
            sys.exit(fail(f"--root '{a.root}' is not a directory"))
        if a.dialect == "asc":
            refactor_ascmhl_from_mhls(a.source, a.verbose, a.root)
        else:
            if a.root is not None and len(dict.fromkeys(a.source)) > 1:
                parser.error("--root names the directory of one standalone ASC MHL manifest; pass that one only")
            refactor_classic_from_mhls(a.source, a.verbose, a.output_dir, a.root, patterns)
        return
    if a.root is not None and len(group_jobs(a.source)) > 1:
        parser.error("--root names the directory of one job; pass that job's report(s) only")
    if a.dialect == "asc":
        refactor_ascmhl(a.source, a.verbose, a.root)
    else:
        refactor_classic(a.source, a.verbose, a.output_dir, a.root, patterns)


def _main() -> None:
    parser, subparsers, global_opts = build_parser("mhl", metadata("mhl-suite")["Summary"])
    takes_algorithm = _add_parsers(subparsers, global_opts)
    default_dialect()
    hint_algorithm_flag(
        {
            "generate classic": (takes_algorithm["generate classic"], lambda name: _classic_name(name) is not None),
            "generate asc": (takes_algorithm["generate asc"], lambda name: asc_canonical_name(name) is not None),
            "verify": (takes_algorithm["verify"], lambda name: name == VERIFY_ALL or _verify_name(name) is not None),
        }
    )
    install_signal_handlers()
    try:
        parse_and_run(parser)
    except KeyboardInterrupt as e:
        sys.exit(interrupted(e))


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
