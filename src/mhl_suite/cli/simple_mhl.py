#!/usr/bin/env python3
"""
simple-mhl - modern verification and sealing tool for classic MHL files.

This module is the command-line interface, and the only place in the classic
path that writes to the terminal or exits the process: the engines
(classic_seal, classic_verify) return structured results or raise typed
errors, and this module renders them (via the shared renderer in mhl_suite.verify) and maps them to
exit codes.

The subcommands, via argparse:

    simple-mhl seal <directory>          - walk a directory and write an MHL
    simple-mhl verify <file.mhl>         - re-hash files listed in a manifest
    simple-mhl refactor <report>         - write an MHL from a transfer report
    simple-mhl rename <old> <new>        - rename and update the MHLs above it
    simple-mhl xsd-schema-check <file>   - validate XML structure against XSD
"""

import argparse
import os
import sys
from dataclasses import replace

from mhl_suite import __version__
from mhl_suite.algorithms import (
    ALGORITHMS,
    CLASSIC_NAMES,
    NULL_TAG,
    classic_canonical_name,
    classic_canonical_tag,
)
from mhl_suite.classic_rename import rename_classic
from mhl_suite.classic_seal import SealResult, seal_classic, seal_classic_records
from mhl_suite.classic_verify import verify_classic
from mhl_suite.cli._common import (
    add_refactor_parser,
    add_schema_check_parser,
    build_parser,
    combine_selection,
    dispatch_bare_argument,
    fail,
    hint_algorithm_flag,
    line_sink,
    parse_algorithm_list,
    parse_and_run,
    parse_selection,
    print_lines,
    provenance,
    run_refactor,
)
from mhl_suite.discovery import is_ascmhl_v2
from mhl_suite.errors import MhlError
from mhl_suite.osutils import not_found_message, to_terminal_sep
from mhl_suite.refactor import ResolvedRoot, TransferReport
from mhl_suite.update_checker import run_with_update_check
from mhl_suite.verify import VERIFY_ALL, render_verify_lines
from mhl_suite.xsd_check import classic_schema_report

# -----------------------------------------------------------------------------
# Argument types
# -----------------------------------------------------------------------------

_USE_MHLVER = "simple-mhl only handles classic MHL files; mhlver verifies ASC MHL"


def classic_manifest_path(value: str) -> str:
    """
    argparse type= for `verify`'s path: an existing classic .mhl file. Anything
    else is a usage error (2), the mirror of advanced-mhl's history_path: not
    found (with the Unicode-normalization "did you mean" hint), a directory
    (naming mhlver when it is an ascmhl/ history), the wrong extension, or an
    ASC MHL manifest. Malformed XML is left to the engine (40): is_ascmhl_v2
    swallows parse errors and answers False.
    """
    if not os.path.exists(value):
        raise argparse.ArgumentTypeError(not_found_message(value))
    if os.path.isdir(value):
        if os.path.basename(os.path.normpath(value)) == "ascmhl":
            raise argparse.ArgumentTypeError(f"'{value}' is an ASC MHL history\n  {_USE_MHLVER}")
        raise argparse.ArgumentTypeError(f"'{value}' is a directory, a .mhl file was expected")
    if not value.lower().endswith(".mhl"):
        raise argparse.ArgumentTypeError(f"'{value}' is not a .mhl file")
    if is_ascmhl_v2(value):
        raise argparse.ArgumentTypeError(f"'{value}' is an ASC MHL manifest\n  {_USE_MHLVER}")
    return value


# -----------------------------------------------------------------------------
# Verify command
# -----------------------------------------------------------------------------


def verify(
    mhl_file: str, verbose: bool = False, algorithm: "str | list[str] | None" = None, size_only: bool = False
) -> None:
    """
    Verify a classic MHL manifest and present the result on the terminal.

    Thin wrapper over classic_verify.verify_classic: runs the engine, prints the
    rendered [OK]/[ERROR] lines, then exits on the report's code.

    Exit codes (see _exit_codes.ExitCode): 0 clean, 2 wrong invocation (path not
    found / not a .mhl file / ASC MHL / bad algorithm), 1 not an MHL manifest,
    40 malformed XML, 10 missing files only, 11 hash mismatch (wins over
    missing); size-only mode reports 13 for any size mismatch.
    """
    try:
        report = verify_classic(mhl_file, algorithm=algorithm, size_only=size_only)
    except (MhlError, ValueError) as e:
        sys.exit(fail(e))
    print_lines(render_verify_lines(report, verbose))
    if report.code:
        sys.exit(report.code)


# -----------------------------------------------------------------------------
# Seal command
# -----------------------------------------------------------------------------


def _print_seal_warnings(result: SealResult) -> None:
    """A seal's always-shown warnings (unscannable directories), on stderr."""
    for line in result.warnings():
        sys.stderr.write(to_terminal_sep(line) + "\n")


def seal(path: str, algorithms: "list[str]", verbose: bool, output_dir: "str | None") -> None:
    """Seal a directory, rendering a SealError as stderr text with exit 2."""
    try:
        result = seal_classic(path, algorithms, output_dir, on_line=line_sink(verbose))
    except MhlError as e:
        sys.exit(fail(e))
    _print_seal_warnings(result)


# -----------------------------------------------------------------------------
# Refactor command
# -----------------------------------------------------------------------------


def refactor(report_paths: "list[str]", verbose: bool, output_dir: "str | None", root: "str | None" = None) -> None:
    """
    Write a classic MHL from an offload tool's transfer report: digests and
    dates are refactored from the report, the exact size comes from a stat of
    each file (and the dates too where the report has none), all of it disclosed
    in <log>. The manifest goes into the directory the report describes -
    `root`, else the sibling of the report's folder named as its destination.
    """

    def write(report: TransferReport, resolved: ResolvedRoot) -> int:
        representable = {fmt for fmt in resolved.formats if ALGORITHMS[fmt].classic_representable}
        for fmt in resolved.formats:
            if fmt not in representable:
                sys.stderr.write(f"[WARNING] {fmt} digests cannot be recorded in a classic MHL; ignored\n")
        if not representable:
            sys.stderr.write(
                "Error: the report carries no checksum a classic MHL can record (md5, sha1, xxh64)\n"
                "  advanced-mhl refactor can record xxh3, xxh128 and c4 in an ASC MHL.\n"
            )
            sys.exit(2)
        records = [replace(f, entries=[e for e in f.entries if e.fmt in representable]) for f in resolved.files]
        log = provenance(report, resolved)  # disclosed in <log>, next to the seal context
        sink = line_sink(verbose)
        try:
            seal_classic_records(resolved.root, records, log=log, output_dir=output_dir, on_line=sink)
        except MhlError as e:
            return fail(e)
        return 0

    run_refactor(report_paths, verbose, write, root=root, records_directories=False)


# -----------------------------------------------------------------------------
# Rename command
# -----------------------------------------------------------------------------


def rename(old: str, new: str, verbose: bool) -> None:
    """
    Rename a file/directory and rewrite the <file> paths of every classic MHL
    above it that records it, re-hashing the records other MHLs keep of the
    rewritten ones. Each recorded file must exist at its recorded size, and
    each such record must match first.
    """
    try:
        result = rename_classic(old, new)
    except MhlError as e:
        sys.exit(fail(e))
    print_lines(render_verify_lines(result.report, verbose))
    # Always listed, -v or not: a rename edits MHLs other tools wrote, possibly
    # several folders up, and the user must be able to see which.
    for edit in result.edits:
        changes = []
        if edit.renamed:
            changes.append(f"{edit.renamed} {'entry' if edit.renamed == 1 else 'entries'} renamed")
        if edit.rehashed:
            changes.append(f"{edit.rehashed} MHL {'record' if edit.rehashed == 1 else 'records'} re-hashed")
        print(f"Updated MHL: {edit.path} ({', '.join(changes)})")
    if result.report.code:
        sys.exit(result.report.code)


# -----------------------------------------------------------------------------
# CLI entry point
# -----------------------------------------------------------------------------


def _seal_name(name: str) -> "str | None":
    """`null`, or the canonical classic name - so `xxhash` and `xxh64` collapse to one <xxhash64be>."""
    return NULL_TAG if name == NULL_TAG else classic_canonical_name(name)


def _verify_tag(name: str) -> "str | None":
    """
    The canonical manifest tag a verify selection compares against (aliases
    collapse, e.g. xxh64 → xxhash64be).
    """
    return classic_canonical_tag(name) if classic_canonical_name(name) is not None else None


def parse_algorithms(value: str) -> list[str]:
    """
    argparse type= for `seal -a`: canonical names (or `null`, whose exclusivity
    the engine enforces).
    """
    return parse_algorithm_list(value, resolve=_seal_name, choices=[*CLASSIC_NAMES, NULL_TAG])


def combine_seal_algorithms(parsed: "list[list[str]] | None") -> list[str]:
    """
    Merge repeated `seal -a` occurrences in order; no `-a` at all means the
    default, xxh64.
    """
    if not parsed:
        return ["xxh64"]
    return list(dict.fromkeys(name for group in parsed for name in group))


def parse_verify_algorithms(value: str) -> "str | list[str]":
    """
    argparse type= for `verify -a`: canonical manifest tags, or `all`
    (VERIFY_ALL).
    """
    return parse_selection(value, resolve=_verify_tag, choices=[*CLASSIC_NAMES, VERIFY_ALL])


_SUBCOMMANDS = {"seal", "verify", "refactor", "rename", "xsd-schema-check"}


def main() -> None:
    """Console-script entry point: the CLI body runs inside the PyPI update check."""
    run_with_update_check("mhl-suite", __version__, _main)


def _main() -> None:
    # Bare invocation: `simple-mhl <directory>` seals it, `simple-mhl
    # <file>.mhl` verifies it.
    dispatch_bare_argument(_SUBCOMMANDS, "seal", "verify")

    parser, subparsers, global_opts = build_parser(
        "simple-mhl", "Modern verification and sealing tool for classic MHL files"
    )

    seal_p = subparsers.add_parser(
        "seal",
        help="seal a directory",
        parents=[global_opts],
    )
    seal_p.add_argument("path", help="path to directory to seal")
    seal_p.add_argument(
        "-a",
        "--algorithm",
        type=parse_algorithms,
        action="append",
        default=None,
        metavar="ALGO[,ALGO...]",
        help=f"hash algorithm: {', '.join([*CLASSIC_NAMES, NULL_TAG])} (default: xxh64)",
    )
    seal_p.add_argument(
        "-S",
        "--size-only",
        action="store_true",
        help="record file sizes only, no digest (alias for -a null)",
    )
    seal_p.add_argument(
        "-o",
        "--output-dir",
        dest="output_dir",
        default=None,
        metavar="DIR",
        help="directory to write the MHL into (default: directory root)",
    )
    seal_p.set_defaults(
        func=lambda a: seal(
            a.path,
            combine_seal_algorithms(([[NULL_TAG]] if a.size_only else []) + (a.algorithm or [])),
            a.verbose,
            a.output_dir,
        )
    )

    verify_p = subparsers.add_parser("verify", help="verify an MHL file", parents=[global_opts])
    verify_p.add_argument("path", type=classic_manifest_path, help="path to MHL file")
    verify_p.add_argument(
        "-a",
        "--algorithm",
        type=parse_verify_algorithms,
        action="append",
        default=None,
        metavar="ALGO[,ALGO...]",
        help=f"hash algorithm: {', '.join([*CLASSIC_NAMES, VERIFY_ALL])} (default: fastest)",
    )
    verify_p.add_argument(
        "-S",
        "--size-only",
        action="store_true",
        help="check file sizes only (skip hashing)",
    )
    verify_p.set_defaults(func=lambda a: verify(a.path, a.verbose, combine_selection(a.algorithm), a.size_only))

    refactor_p = add_refactor_parser(
        subparsers,
        global_opts,
        verb_help="refactor a transfer report into an MHL",
        report_help="the offload tool's transfer report(s)",
    )
    refactor_p.add_argument(
        "-o",
        "--output-dir",
        dest="output_dir",
        default=None,
        metavar="DIR",
        help="directory to write the MHL into (default: directory root)",
    )
    refactor_p.set_defaults(func=lambda a: refactor(a.report, a.verbose, a.output_dir, a.root))

    rename_p = subparsers.add_parser(
        "rename", help="rename a file or directory and update the MHLs that record it", parents=[global_opts]
    )
    rename_p.add_argument("old", help="current path")
    rename_p.add_argument("new", help="new path")
    rename_p.set_defaults(func=lambda a: rename(a.old, a.new, a.verbose))

    add_schema_check_parser(subparsers, global_opts, path_help="path to MHL file", report=classic_schema_report)

    hint_algorithm_flag(
        {
            "seal": (seal_p, lambda name: name == NULL_TAG or classic_canonical_name(name) is not None),
            "verify": (verify_p, lambda name: name == VERIFY_ALL or classic_canonical_name(name) is not None),
        }
    )
    parse_and_run(parser)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
