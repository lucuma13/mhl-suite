"""
What simple-mhl and advanced-mhl share at the terminal - the CLI layer's private
helper module, so neither tool imports the other.

The argparse scaffolding, the bare-argument dispatch rule, the `refactor` and
`xsd-schema-check` subparsers, report printing, and the CLI half of `refactor`
itself, that both tools render identically.
"""

import argparse
import os
import sys
from typing import TYPE_CHECKING

from mhl_suite import __version__
from mhl_suite._exit_codes import ExitCode
from mhl_suite.errors import MhlError
from mhl_suite.osutils import to_terminal_sep
from mhl_suite.refactor import ResolvedRoot, TransferReport, load_job, locate_root, resolve_root, retarget
from mhl_suite.sorting import sort_key
from mhl_suite.verify import VERIFY_ALL, OnLine

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable

GLOBAL_FLAGS = {"-v", "--verbose"}  # valid before the subcommand, so the dispatcher looks past them


# -----------------------------------------------------------------------------
# argparse scaffolding
# -----------------------------------------------------------------------------


def build_parser(
    prog: str, description: str
) -> "tuple[argparse.ArgumentParser, argparse._SubParsersAction, argparse.ArgumentParser]":
    """
    The tool's top-level parser: a global -v (accepted before or after the
    verb), --version, and a required verb. Returns (parser, subparsers,
    global_opts); every verb's parser takes `parents=[global_opts]`.

    -v uses default=SUPPRESS on purpose: without it the subparser's own default
    would clobber a True set by the top-level parser; with SUPPRESS the
    attribute is only written when -v is actually present, so whichever parser
    sees it wins (parse_and_run normalises the absent case to False).
    """
    global_opts = argparse.ArgumentParser(add_help=False)
    global_opts.add_argument(
        "-v", "--verbose", action="store_true", default=argparse.SUPPRESS, help="display detailed logs"
    )
    parser = argparse.ArgumentParser(prog=prog, description=description, parents=[global_opts])
    parser.add_argument("--version", action="version", version=__version__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    return parser, subparsers, global_opts


def parse_and_run(parser: argparse.ArgumentParser) -> None:
    """Parse sys.argv, normalise a never-given -v to False, and run the verb's `func`."""
    args = parser.parse_args()
    if not hasattr(args, "verbose"):
        args.verbose = False
    args.func(args)


def dispatch_bare_argument(subcommands: "set[str]", directory_verb: str, manifest_verb: str) -> None:
    """
    The suite's bare-invocation rule: with no verb, a directory means
    `directory_verb` and a .mhl file means `manifest_verb`; nothing else is
    inferred. Leading global flags are looked past, so `tool -v <dir>` works
    like `tool <dir> -v`.
    """
    raw = sys.argv[1:]
    at = next((i for i, t in enumerate(raw) if t not in GLOBAL_FLAGS), len(raw))
    if at == len(raw) or raw[at] in subcommands or raw[at].startswith("-"):
        return
    if os.path.isdir(raw[at]):
        sys.argv[at + 1 : at + 1] = [directory_verb]
    elif raw[at].lower().endswith(".mhl"):
        sys.argv[at + 1 : at + 1] = [manifest_verb]


def add_refactor_parser(
    subparsers: "argparse._SubParsersAction", global_opts: argparse.ArgumentParser, *, verb_help: str, report_help: str
) -> argparse.ArgumentParser:
    """
    The `refactor` verb's parser with its `report` positional and `--root`; the
    dialect adds its own options.
    """
    refactor_p = subparsers.add_parser("refactor", help=verb_help, parents=[global_opts])
    refactor_p.add_argument("report", nargs="+", help=report_help)
    refactor_p.add_argument(
        "--root",
        default=None,
        metavar="DIR",
        help="the directory the report describes (default: the folder beside the report named as its destination)",
    )
    return refactor_p


def add_schema_check_parser(
    subparsers: "argparse._SubParsersAction",
    global_opts: argparse.ArgumentParser,
    *,
    path_help: str,
    report: "Callable[[str], tuple[int, list[str]]]",
) -> None:
    """
    The `xsd-schema-check` verb: validate exactly the named file with the
    dialect's `report` (path -> (code, error lines)), errors to stderr, exit on
    the code.
    """

    def run(path: str) -> None:
        code, lines = report(path)
        for line in lines:
            sys.stderr.write(line + "\n")
        if code:
            sys.exit(code)

    xsd_p = subparsers.add_parser(
        "xsd-schema-check", help="validate against the XML Schema Definition", parents=[global_opts]
    )
    xsd_p.add_argument("path", type=existing_file, help=path_help)
    xsd_p.set_defaults(func=lambda a: run(a.path))


def fail(error: "Exception | str", code: ExitCode = ExitCode.USAGE) -> int:
    """
    Present an engine error and return the exit code to end with: the error's
    own for an MhlError, else `code`. The caller exits with it.
    """
    sys.stderr.write(f"Error: {error}\n")
    return int(error.code) if isinstance(error, MhlError) else int(code)


def hint_algorithm_flag(verbs: "dict[str, tuple[argparse.ArgumentParser, Callable[[str], bool]]]") -> None:
    """
    `verb -h <algo>` might slip for `verb -a <algo>` ('-h' for "hash"). When
    -h/--help is immediately followed by a name `valid` accepts for that verb,
    print a hint pointing at -a, then the verb's help, and exit 2. Runs after
    the parsers are built, before parsing.
    """
    argv = sys.argv[1:]
    for i in range(len(argv) - 1):
        if argv[i] not in ("-h", "--help"):
            continue
        verb = next((t for t in argv[:i] if t in verbs), None)
        if verb is None:
            continue
        parser, valid = verbs[verb]
        if valid(argv[i + 1]):
            print(f"\nDid you mean '-a {argv[i + 1]}' (-a / --algorithm)?\n", file=sys.stderr)
            parser.print_help()
            sys.exit(2)


def parse_algorithm_list(value: str, *, resolve: "Callable[[str], str | None]", choices: "Iterable[str]") -> list[str]:
    """
    argparse type= for a write-side `-a` (seal, generate): a comma-separated
    list of names, case-insensitive, each put through the dialect's `resolve`
    and de-duplicated in order; empty is "no algorithm given"; an unknown name
    is a usage error listing `choices`.
    """
    names = [raw.strip().lower() for raw in value.split(",") if raw.strip()]
    if not names:
        raise argparse.ArgumentTypeError("no algorithm given")
    resolved: list[str] = []
    for name in names:
        canonical = resolve(name)
        if canonical is None:
            raise argparse.ArgumentTypeError(
                f"'{name}' is not a supported algorithm (choose from {', '.join(choices)})"
            )
        resolved.append(canonical)
    return list(dict.fromkeys(resolved))


def parse_selection(
    value: str, *, resolve: "Callable[[str], str | None]", choices: "Iterable[str]"
) -> "str | list[str]":
    """
    argparse type= for a verify-side `-a` (verify, check): parse_algorithm_list
    plus the keyword `all` - anywhere in the list it returns the VERIFY_ALL
    sentinel, every recorded format, superseding any names.
    """
    if VERIFY_ALL in (raw.strip().lower() for raw in value.split(",")):
        return VERIFY_ALL
    return parse_algorithm_list(value, resolve=resolve, choices=choices)


def combine_selection(parsed: "list[str | list[str]] | None") -> "str | list[str] | None":
    """
    Merge repeated verify-side `-a` occurrences (action="append", one parsed
    value each) into one selection: None when none was given, VERIFY_ALL if
    given anywhere, else the names flattened and de-duplicated in order.
    """
    if not parsed:
        return None
    if VERIFY_ALL in parsed:
        return VERIFY_ALL
    return list(dict.fromkeys(name for group in parsed for name in group))


def print_lines(lines: "Iterable[str]") -> None:
    """
    Print rendered report lines; paths are stored forward-slash, the terminal
    shows the native separator.
    """
    for line in lines:
        print(to_terminal_sep(line))


def line_sink(verbose: bool) -> "OnLine | None":
    """
    Where an engine that streams sends each entry's line as it happens: stdout
    under -v, else None.
    """
    return (lambda line: print_lines([line])) if verbose else None


# -----------------------------------------------------------------------------
# refactor
# -----------------------------------------------------------------------------


def existing_file(value: str) -> str:
    """argparse type= for a positional that must name an existing file: anything else is a usage error (2)."""
    if not os.path.exists(value):
        raise argparse.ArgumentTypeError(f"'{value}' not found")
    if os.path.isdir(value):
        raise argparse.ArgumentTypeError(f"'{value}' is a directory, a file was expected")
    return value


def run_refactor(
    report_paths: "list[str]",
    verbose: bool,
    write: "Callable[[TransferReport, ResolvedRoot], int]",
    *,
    root: "str | None",
    records_directories: bool,
) -> None:
    """
    The `refactor` command around a dialect's own manifest writer: load the job,
    find the directory it describes (see load_report_root), resolve the report
    against it and call `write(report, resolved)`, which returns 0 or the exit
    code of its failure; 10 when a listed path is absent from disk, for which
    nothing is written.
    """
    report = load_report_root(report_paths, root)
    (directory,) = report.destinations
    resolved = resolve_report_root(report, directory, verbose, warn_absent_empty_dirs=records_directories)
    code = int(ExitCode.MISSING) if resolved is None else write(report, resolved)
    if code:
        sys.exit(code)


def provenance(report: TransferReport, resolved: ResolvedRoot, *, creation_date: bool = False, **more: str) -> str:
    """
    The manifest's account of where its facts came from: every field the
    report did not supply verbatim - the dates as resolved, the size (report
    sizes are rounded; the schemas want the byte count), and the dialect's own
    (`more`, e.g. derived directory hashes).
    """
    disclosures = {"lastmodificationdate": resolved.date_source}
    if creation_date:
        disclosures["creationdate"] = resolved.date_source
    disclosures["size"] = "from disk at refactor time"
    disclosures.update(more)
    return report.provenance(disclosures)


def load_report_root(report_paths: "list[str]", root: "str | None" = None) -> TransferReport:
    """
    Load the report(s) and return the job retargeted onto the one directory it
    describes: `root`, else the sibling of the report's folder named as one of
    its destinations.
    """
    if root is not None and not os.path.isdir(root):
        sys.exit(fail(f"--root '{root}' is not a directory"))
    try:
        report = load_job(report_paths)
        report = locate_root(report) if root is None else retarget(report, root)
    except MhlError as e:
        sys.exit(fail(e))
    for label in report.unsupported_labels:
        sys.stderr.write(f"[WARNING] {label} digests cannot be recorded in an MHL; ignored\n")
    return report


def resolve_report_root(
    report: TransferReport, root: str, verbose: bool, *, warn_absent_empty_dirs: bool = False
) -> "ResolvedRoot | None":
    """
    Check the report's entries under `root` against disk. Directories and OS
    metadata show as [SKIP] lines (verbose); absent empty folders as [WARNING]
    lines (`warn_absent_empty_dirs`) or verbose [SKIP] ones. Any other listed
    path absent from disk is an [ERROR] line and makes the root unusable (None).
    """
    try:
        resolved = resolve_root(report, root)
    except MhlError as e:
        sys.exit(fail(e))
    if verbose:
        for rel in resolved.directories:
            print(to_terminal_sep(f"[SKIP] {rel} (directory)"))
        for rel, reason in resolved.skipped:
            print(to_terminal_sep(f"[SKIP] {rel} ({reason})"))
        if not warn_absent_empty_dirs:
            for rel in resolved.absent_empty_directories:
                print(to_terminal_sep(f"[SKIP] {rel} (empty directory, not on disk)"))
    if warn_absent_empty_dirs:
        for rel in resolved.absent_empty_directories:
            sys.stderr.write(to_terminal_sep(f"[WARNING] missing directory: {rel}") + "\n")
    absent = [(rel, "directory") for rel in resolved.missing_directories] + [(rel, "file") for rel in resolved.missing]
    for rel, kind in sorted(absent, key=lambda a: sort_key(a[0], is_dir=a[1] == "directory")):
        print(to_terminal_sep(f"[ERROR] missing {kind}: {rel}"))
    if absent:
        return None
    if not resolved.files:
        sys.stderr.write(f"Error: the report lists no files under '{root}'\n")
        sys.exit(ExitCode.ERROR)
    return resolved
