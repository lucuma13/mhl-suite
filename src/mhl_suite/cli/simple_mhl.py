#!/usr/bin/env python3
"""
simple-mhl - modern verification and sealing tool for classic MHL files.

This module is the command-line interface, and the only place in the classic
path that writes to the terminal or exits the process: the engines
(classic_seal, classic_verify) return structured results or raise typed
errors, and this module renders them (via the shared renderer in mhl_suite.verify) and maps them to
exit codes.

Three subcommands are exposed via argparse:

    simple-mhl seal <directory>          - walk a directory and write an MHL
    simple-mhl verify <file.mhl>         - re-hash files listed in a manifest
    simple-mhl refactor <report>         - write an MHL from a transfer report
    simple-mhl xsd-schema-check <file>   - validate XML structure against XSD
"""

import argparse
import os
import sys

from mhl_suite import __version__
from mhl_suite._exit_codes import ExitCode
from mhl_suite.algorithms import (
    ALGORITHMS,
    CLASSIC_NAMES,
    NULL_TAG,
    classic_canonical_name,
    classic_canonical_tag,
)
from mhl_suite.classic_seal import SealError, SealRecord, seal_classic, seal_classic_records
from mhl_suite.classic_verify import MalformedManifestError, NotManifestError, verify_classic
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
from mhl_suite.discovery import is_ascmhl_v2
from mhl_suite.osutils import normalization_variant_on_disk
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
        msg = f"'{value}' not found"
        variant = normalization_variant_on_disk(value)
        if variant is not None:
            shown = variant if os.path.isabs(value) else os.path.relpath(variant)
            msg += f"\n  A path with a different Unicode normalization exists - did you mean:\n    {shown}"
        raise argparse.ArgumentTypeError(msg)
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
    except ValueError as e:
        sys.exit(fail(e))
    except NotManifestError:
        sys.stderr.write(f"Error: '{mhl_file}' is not an MHL manifest\n")
        sys.exit(ExitCode.ERROR)
    except MalformedManifestError as e:
        sys.stderr.write(f"Error: '{mhl_file}' is not well-formed XML: {e}\n")
        sys.exit(ExitCode.MALFORMED_XML)
    print_lines(render_verify_lines(report, verbose))
    if report.code:
        sys.exit(report.code)


# -----------------------------------------------------------------------------
# Seal command
# -----------------------------------------------------------------------------


def seal(path: str, algorithms: "list[str]", verbose: bool, output_dir: "str | None") -> None:
    """Seal a directory, rendering SealError as stderr text with exit 2."""
    try:
        seal_classic(path, algorithms, verbose, output_dir)
    except SealError as e:
        sys.exit(fail(e))


# -----------------------------------------------------------------------------
# Refactor command
# -----------------------------------------------------------------------------


def refactor(report_paths: "list[str]", verbose: bool, output_dir: "str | None") -> None:
    """
    Write a classic MHL from an offload tool's transfer report: digests and
    dates are refactored from the report, the exact size comes from a stat of
    each file (and the dates too where the report has none), all of it disclosed
    in <log>. One manifest per destination the report names, written as `seal`
    would; an unusable checksum set or a seal error is exit 2.
    """

    def write(report: TransferReport, resolved: ResolvedRoot) -> int:
        tags = {fmt: ALGORITHMS[fmt].classic_tag for fmt in resolved.formats}
        for fmt, tag in tags.items():
            if tag is None:
                sys.stderr.write(f"[WARNING] {fmt} digests cannot be recorded in a classic MHL; ignored\n")
        tags = {fmt: tag for fmt, tag in tags.items() if tag is not None}
        if not tags:
            sys.stderr.write(
                "Error: the report carries no checksum a classic MHL can record (md5, sha1, xxh64)\n"
                "  advanced-mhl refactor can record xxh3, xxh128 and c4 in an ASC MHL.\n"
            )
            sys.exit(2)  # the same report for every destination: no point going on
        records = [
            SealRecord(
                f.rel_path,
                f.stat,
                {tag: f.digests[fmt] for fmt, tag in tags.items()},
                report.hashdate,
                last_modified=f.modified,
            )
            for f in resolved.files
        ]
        log = provenance(report, resolved)  # disclosed in <log>, next to the seal context
        try:
            seal_classic_records(resolved.root, records, log=log, verbose=verbose, output_dir=output_dir)
        except SealError as e:
            return fail(e)
        return 0

    run_refactor(report_paths, verbose, write)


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


_SUBCOMMANDS = {"seal", "verify", "refactor", "xsd-schema-check"}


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
    refactor_p.set_defaults(func=lambda a: refactor(a.report, a.verbose, a.output_dir))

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
