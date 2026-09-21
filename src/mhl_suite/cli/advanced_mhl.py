#!/usr/bin/env python3
"""
advanced-mhl - native tool for generating and verifying ASC MHL histories.

This module is the command-line interface, and the only place in the ASC MHL
path that writes to the terminal or exits the process: the engines
(ascmhl_generate, ascmhl_ops, ascmhl_history) return structured results or raise
typed errors, and this module renders them (via the shared renderer in
mhl_suite.verify) and maps them to exit codes.

Subcommands (ASC MHL Specification v1.0 operations):

    advanced-mhl generate <directory>   - create/verify and append a generation (5.6.2/5.6.4/5.6.5)
    advanced-mhl check <directory>      - verify read-only, writes nothing (--manifest: against a standalone manifest)
    advanced-mhl diff <directory>       - unknown/missing files, no hashing (5.6.3)
    advanced-mhl rename <old> <new>     - rename and record previousPath (5.6.6)
    advanced-mhl flatten <dir> <dest>   - packing list + collection (5.6.7)
    advanced-mhl refactor <report>      - initiate a history from a transfer report
    advanced-mhl xsd-schema-check <f>   - validate against the bundled XSD
"""

import argparse
import os
import sys
from pathlib import Path

from lxml import etree

from mhl_suite import __version__
from mhl_suite._exit_codes import ExitCode
from mhl_suite.algorithms import ASC_FORMATS, ASC_NAMES, asc_canonical_name
from mhl_suite.ascmhl_generate import (
    DEFAULT_ALGORITHM,
    AscmhlGenerateError,
    GenerateOptions,
    GenerateResult,
    RecordIn,
    generate_ascmhl,
    initiate_from_records,
)
from mhl_suite.ascmhl_history import History, HistoryError, load_history, load_manifest, verify_ascmhl
from mhl_suite.ascmhl_ops import diff_ascmhl, flatten_ascmhl, rename_ascmhl
from mhl_suite.cli._common import (
    add_refactor_parser,
    add_schema_check_parser,
    build_parser,
    combine_selection,
    dispatch_bare_argument,
    fail,
    hint_algorithm_flag,
    parse_algorithm_list,
    parse_and_run,
    parse_selection,
    print_lines,
    provenance,
    run_refactor,
)
from mhl_suite.discovery import AscmhlHistory, classify
from mhl_suite.refactor import ResolvedRoot, TransferReport
from mhl_suite.update_checker import run_with_update_check
from mhl_suite.verify import VERIFY_ALL, VerifyReport, render_generate_lines, render_verify_lines
from mhl_suite.xsd_check import ascmhl_schema_report, is_asc_root, root_element

# -----------------------------------------------------------------------------
# Shared argument handling
# -----------------------------------------------------------------------------


def parse_asc_algorithms(value: str) -> list[str]:
    """argparse type= for `generate -a`: canonical ASC format names."""
    return parse_algorithm_list(value, resolve=asc_canonical_name, choices=ASC_NAMES)


def parse_check_algorithms(value: str) -> "str | list[str]":
    """argparse type= for `check -a`: the names, or `all` (VERIFY_ALL - every recorded format)."""
    return parse_selection(value, resolve=asc_canonical_name, choices=[*ASC_NAMES, VERIFY_ALL])


def combine_algorithms(parsed: "list[list[str]] | None") -> tuple[str, ...]:
    """
    Merge repeated `-a` occurrences (action="append") into one ordered tuple.
    Empty when none was given: the engine then continues in the history's own
    format(s), or starts a fresh history in its default.
    """
    if not parsed:
        return ()
    return tuple(dict.fromkeys(name for group in parsed for name in group))


def history_path(value: str) -> str:
    """
    argparse type= for the `path` of generate/check/diff/flatten: the media
    directory carrying the history - given directly, or by any of its generation
    files (`.../ascmhl/NNNN_*.mhl` resolves to `...`, as mhlver does; which
    generation is named makes no difference). A file that is not a generation of
    an ASC MHL history, or a path that does not exist, is a usage error. A
    directory is left to the engine (30 when it carries no history).
    """
    if not os.path.exists(value):
        raise argparse.ArgumentTypeError(f"'{value}' not found")
    if not os.path.isfile(value):
        return value
    item = classify(Path(value))
    if isinstance(item, AscmhlHistory):
        return str(item.root)
    try:
        top = root_element(value)
    except (etree.XMLSyntaxError, OSError):
        top = None
    if top is not None and etree.QName(top).localname == "hashlist":
        if is_asc_root(top):
            raise argparse.ArgumentTypeError(
                f"'{value}' is not a generation of an ASC MHL history"
                "\n  Use: advanced-mhl check <root_directory> --manifest <file>"
            )
        raise argparse.ArgumentTypeError(f"'{value}' is not an ASC MHL manifest\n  Use: simple-mhl verify <file>")
    raise argparse.ArgumentTypeError(f"'{value}' is not an ASC MHL manifest")


def gather_ignore_patterns(patterns: "list[str] | None", spec_file: "str | None") -> tuple[str, ...]:
    """`-i` patterns plus the non-empty lines of an `--ignore-spec` file, in order."""
    out = list(patterns or [])
    if spec_file is not None:
        try:
            with open(spec_file, encoding="utf-8") as fh:
                out.extend(line.rstrip("\n") for line in fh if line.strip())
        except OSError as exc:
            sys.stderr.write(f"Error: '{spec_file}' cannot be read: {exc.strerror or exc}\n")
            sys.exit(2)
    return tuple(out)


def _load(path: str) -> History:
    """
    The History under `path` for a read-only verb, or exit: a broken History is
    the CLI's to present.
    """
    try:
        return load_history(path)
    except HistoryError as exc:
        sys.exit(fail(exc))
    except OSError as exc:
        sys.stderr.write(f"Error: '{path}' cannot be read: {exc.strerror or exc}\n")
        sys.exit(ExitCode.ERROR)


# -----------------------------------------------------------------------------
# Commands
# -----------------------------------------------------------------------------


def _print_report(report: VerifyReport, verbose: bool) -> None:
    print_lines(render_verify_lines(report, verbose))


def _print_generate_result(result: GenerateResult, verbose: bool) -> None:
    print_lines(render_generate_lines(result.report, verbose))
    if verbose:
        for manifest in result.manifests_written:
            print(f"Created new generation: {manifest}")


def generate(
    path: str, algorithms: tuple[str, ...], directory_hashes: bool, patterns: tuple[str, ...], verbose: bool
) -> None:
    """Generate a new generation: initiate or append one per history level."""
    options = GenerateOptions(algorithms=algorithms, directory_hashes=directory_hashes, ignore_patterns=patterns)
    try:
        result = generate_ascmhl(path, options)
    except (AscmhlGenerateError, HistoryError) as e:
        sys.exit(fail(e))
    _print_generate_result(result, verbose)
    if result.write_failures and result.generate_code == ExitCode.OK:
        sys.exit(ExitCode.ERROR)
    sys.exit(int(result.generate_code))


def check(
    path: str,
    selection: "str | list[str] | None",
    size_only: bool,
    verbose: bool,
    manifest: "str | None" = None,
) -> None:
    """
    Verify data but read-only rather than writing a new generation on disk:
    check recorded hashes (or recorded sizes with --size-only).

    With `manifest`, the data set under `path` is verified against that
    standalone manifest instead of its own history (spec 5.6.4, Manifest
    Verify; the reference tool's `verify -pl`): a flattened packing list that
    travelled with a delivery, or a manifest created in place without a
    History, checked against the media it describes. The history on disk, if
    any, is not consulted and nothing is written.

    Spec 5.6.4 requires a History Verify to append a generation recording the
    results, so read-only checking is as a composition of two spec operations:
    flatten the history (5.6.7) into a standalone manifest, then verify that
    manifest (5.6.4), which carries no append duty because it is not a
    verification "using a history". The flatten happens in-memory to avoid
    writing on disk when dealing with locked, WORM or archived media - a
    manifest verify reads the same consolidated view `flatten` writes out, and
    verify_ascmhl resolves it. Use `generate` to record the verification as a
    new generation.
    """
    history = None
    if manifest is not None:
        try:
            history = load_manifest(manifest, path)
        except HistoryError as exc:
            sys.exit(fail(exc))
        except OSError as exc:
            sys.stderr.write(f"Error: '{manifest}' cannot be read: {exc.strerror or exc}\n")
            sys.exit(2)
    else:
        history = _load(path)
    report = verify_ascmhl(path, size_only=size_only, selection=selection, history=history)
    _print_report(report, verbose)
    sys.exit(int(report.code))


def diff(path: str, verbose: bool) -> None:
    """Report unknown and missing files; no hashing, nothing written."""
    report = diff_ascmhl(path, history=_load(path))
    _print_report(report, verbose)
    sys.exit(int(report.code))


def rename(old: str, new: str, verbose: bool) -> None:
    """
    Rename a file/directory and record previousPath in a new generation. The
    file is verified against its recorded hash first: a mismatch aborts the
    rename.
    """
    try:
        manifest, report = rename_ascmhl(old, new)
    except (AscmhlGenerateError, HistoryError) as e:
        sys.exit(fail(e))
    _print_report(report, verbose)
    if verbose and manifest is not None:
        print(f"Created new generation: {manifest}")
    sys.exit(int(report.code))


def flatten(path: str, destination: str, verbose: bool) -> None:
    """Consolidate a history into a packing list plus collection entry."""
    try:
        packinglist, collection = flatten_ascmhl(path, destination)
    except (AscmhlGenerateError, HistoryError) as e:
        sys.exit(fail(e))
    print(f"Created packing list: {packinglist}")
    if verbose:
        print(f"Updated collection: {collection}")


def refactor(report_paths: "list[str]", directory_hashes: bool, verbose: bool) -> None:
    """
    Initiate an ASC MHL history from an offload tool's transfer report: digests
    and dates are refactored from the report, the exact size comes from a stat
    of each file (and the dates too where the report has none), directory hashes
    are derived from the refactored digests - all of it disclosed in
    creatorinfo's <comment>. One history per destination the report names; an
    existing history is exit 2.
    """

    def write(report: TransferReport, resolved: ResolvedRoot) -> int:
        if not resolved.formats:
            sys.stderr.write(
                f"Error: the report carries no checksum an ASC MHL can record ({', '.join(sorted(ASC_FORMATS))})\n"
            )
            sys.exit(2)  # the same report for every destination: no point going on
        records = [
            RecordIn(f.rel_path, f.stat, f.digests, report.hashdate, created=f.created, modified=f.modified)
            for f in resolved.files
        ]
        derived = {"directory hashes": "derived from the report's digests"} if directory_hashes else {}
        try:
            manifest = initiate_from_records(
                resolved.root,
                records,
                algorithms=resolved.formats,
                directories=resolved.directories,
                directory_hashes=directory_hashes,
                comment=provenance(report, resolved, creation_date=True, **derived),
            )
        except AscmhlGenerateError as e:
            return fail(e)
        if verbose:
            print_lines(f"[NEW] {f.rel_path}" for f in resolved.files)
            print(f"Created new generation: {manifest}")
        return 0

    run_refactor(report_paths, verbose, write)


# -----------------------------------------------------------------------------
# CLI entry point
# -----------------------------------------------------------------------------

_SUBCOMMANDS = {"generate", "check", "diff", "rename", "flatten", "refactor", "xsd-schema-check"}


def main() -> None:
    """Console-script entry point: the CLI body runs inside the PyPI update check."""
    run_with_update_check("mhl-suite", __version__, _main)


def _add_generate_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "-a",
        "--algorithm",
        type=parse_asc_algorithms,
        action="append",
        default=None,
        metavar="ALGO[,ALGO...]",
        help=f"hash algorithm: {', '.join(ASC_NAMES)} (default: pre-existing, or {DEFAULT_ALGORITHM})",
    )
    parser.add_argument(
        "--no-directory-hashes",
        dest="directory_hashes",
        action="store_false",
        help="skip directory (content/structure) hashes",
    )
    parser.add_argument(
        "-i",
        "--ignore",
        action="append",
        default=None,
        metavar="PATTERN",
        help="ignore pattern (gitignore syntax, may be repeated); the recorded list only grows",
    )
    parser.add_argument(
        "--ignore-spec",
        default=None,
        metavar="FILE",
        help="file of ignore patterns, one per line",
    )


def _main() -> None:
    # Bare invocation: `advanced-mhl <dir>` and `advanced-mhl <generation.mhl>`
    # both generate.
    dispatch_bare_argument(_SUBCOMMANDS, "generate", "generate")

    parser, subparsers, global_opts = build_parser("advanced-mhl", "Modern tool for generating and verifying ASC MHL")

    generate_p = subparsers.add_parser(
        "generate", help="verify data and write a new ASC MHL history generation", parents=[global_opts]
    )
    generate_p.add_argument(
        "path", type=history_path, help="directory to generate a generation for, or a generation .mhl"
    )
    _add_generate_options(generate_p)
    generate_p.set_defaults(
        func=lambda a: generate(
            a.path,
            combine_algorithms(a.algorithm),
            a.directory_hashes,
            gather_ignore_patterns(a.ignore, a.ignore_spec),
            a.verbose,
        )
    )

    check_p = subparsers.add_parser(
        "check", help="verify data without writing on disk (uses 'flatten' in-memory)", parents=[global_opts]
    )
    check_p.add_argument("path", type=history_path, help="directory carrying an ascmhl history, or a generation .mhl")
    check_p.add_argument(
        "-a",
        "--algorithm",
        type=parse_check_algorithms,
        action="append",
        default=None,
        metavar="ALGO[,ALGO...]",
        help=f"hash algorithm: {', '.join(ASC_NAMES)}, all (default: fastest)",
    )
    check_p.add_argument(
        "-S",
        "--size-only",
        dest="size_only",
        action="store_true",
        help="compare recorded file sizes without hashing",
    )
    check_p.add_argument(
        "--manifest",
        default=None,
        metavar="FILE",
        help="verify against this standalone manifest",
    )
    check_p.set_defaults(
        func=lambda a: check(
            a.path,
            combine_selection(a.algorithm),
            a.size_only,
            a.verbose,
            a.manifest,
        )
    )

    diff_p = subparsers.add_parser("diff", help="report unknown and missing files", parents=[global_opts])
    diff_p.add_argument("path", type=history_path, help="directory carrying an ascmhl history, or a generation .mhl")
    diff_p.set_defaults(func=lambda a: diff(a.path, a.verbose))

    rename_p = subparsers.add_parser(
        "rename", help="rename a file or directory (after verifying it)", parents=[global_opts]
    )
    rename_p.add_argument("old", help="current path")
    rename_p.add_argument("new", help="new path")
    rename_p.set_defaults(func=lambda a: rename(a.old, a.new, a.verbose))

    flatten_p = subparsers.add_parser(
        "flatten", help="consolidate an ASC MHL history into a packing-list manifest", parents=[global_opts]
    )
    flatten_p.add_argument("path", type=history_path, help="directory carrying an ascmhl history, or a generation .mhl")
    flatten_p.add_argument("destination", help="directory to write the packing list and collection into")
    flatten_p.set_defaults(func=lambda a: flatten(a.path, a.destination, a.verbose))

    refactor_p = add_refactor_parser(
        subparsers,
        global_opts,
        verb_help="refactor a transfer report into an ASC MHL history",
        report_help="the offload tool's transfer report, or both reports (.txt and .csv) of a ShotPut Pro job",
    )
    refactor_p.add_argument(
        "--no-directory-hashes",
        dest="directory_hashes",
        action="store_false",
        help="skip directory (content/structure) hashes",
    )
    refactor_p.set_defaults(func=lambda a: refactor(a.report, a.directory_hashes, a.verbose))

    add_schema_check_parser(
        subparsers,
        global_opts,
        path_help="path to a .mhl manifest or ascmhl_chain/collection .xml",
        report=_schema_report,
    )

    hint_algorithm_flag(
        {"generate": (generate_p, _is_asc_format), "check": (check_p, lambda n: n == VERIFY_ALL or _is_asc_format(n))}
    )
    parse_and_run(parser)


def _is_asc_format(name: str) -> bool:
    return asc_canonical_name(name) is not None


def _schema_report(file_path: str) -> "tuple[int, list[str]]":
    """A manifest (.mhl) against the manifest XSD, a chain/collection (.xml) against the directory XSD."""
    return ascmhl_schema_report(file_path, directory_file=file_path.lower().endswith(".xml"))


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
