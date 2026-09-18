"""
What simple-mhl and advanced-mhl share at the terminal - the CLI layer's
private helper module, so neither tool imports the other.

Currently the CLI half of `refactor`: load a transfer report, choose the
directories to write manifests for, and check each against disk - printing the
warnings and per-file lines, and exiting on the errors, that both tools render
identically. The manifest itself is each tool's own engine call.
"""

import os
import sys
from typing import TYPE_CHECKING

from mhl_suite._exit_codes import ExitCode
from mhl_suite.osutils import to_terminal_sep
from mhl_suite.refactor import ReportError, ResolvedRoot, TransferReport, load_job, resolve_root

if TYPE_CHECKING:
    from collections.abc import Callable


def run_refactor(
    report_paths: "list[str]", verbose: bool, write: "Callable[[TransferReport, ResolvedRoot], int]"
) -> None:
    """
    The `refactor` command around a dialect's own manifest writer: load the job,
    then for every destination that exists resolve the report against it and
    call `write(report, resolved)`, which returns 0 or the exit code of its
    failure. A destination that fails is reported and the others are still
    written; the worst code exits (10 for a listed file absent from a
    destination, for which nothing is written).
    """
    report, roots = load_report_roots(report_paths)
    code = 0  # includes usage-error 2, which is no ExitCode, hence a plain int
    for root in roots:
        resolved = resolve_report_root(report, root, verbose)
        code = max(code, int(ExitCode.MISSING) if resolved is None else write(report, resolved))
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


def load_report_roots(report_paths: "list[str]") -> "tuple[TransferReport, list[str]]":
    """
    Load the report(s), exiting 2 when they are not usable, and return the job
    with the roots to write for: every destination root the report names that
    exists on this system - absent ones are warned about, none at all is exit 1.
    Checksum types no MHL can record are warned about once here.
    """
    try:
        report = load_job(report_paths)
    except ReportError as e:
        sys.stderr.write(f"{e}\n")
        sys.exit(2)
    for label in report.unsupported_labels:
        sys.stderr.write(f"[WARNING] {label} digests cannot be recorded in an MHL; ignored\n")
    # A single-file job's .csv names the copied file as its destination (see
    # mhl_suite.refactor): the manifest then goes into that file's directory.
    roots = [os.path.dirname(root) if os.path.isfile(root) else root for root in report.destinations]
    present = [root for root in roots if os.path.isdir(root)]
    for root in roots:
        if root not in present:
            sys.stderr.write(f"[WARNING] destination not found: {root}\n")
    if not present:
        sys.stderr.write("Error: none of the report's destinations exists on this system.\n")
        sys.exit(ExitCode.ERROR)
    return report, present


def resolve_report_root(report: TransferReport, root: str, verbose: bool) -> "ResolvedRoot | None":
    """
    Check the report's entries under `root` against disk. Directories and OS
    metadata show as [SKIP] lines (verbose); a listed file absent from disk is
    an [ERROR] line and makes the root unusable (None) - a manifest attesting
    to files that are not there would be no manifest at all.
    """
    try:
        resolved = resolve_root(report, root)
    except ReportError as e:
        sys.stderr.write(f"{e}\n")
        sys.exit(2)
    if verbose:
        for rel in resolved.directories:
            print(to_terminal_sep(f"[SKIP] {rel} (directory)"))
        for rel, reason in resolved.skipped:
            print(to_terminal_sep(f"[SKIP] {rel} ({reason})"))
    for rel in resolved.missing:
        print(to_terminal_sep(f"[ERROR] missing file: {rel}"))
    if resolved.missing:
        return None
    if not resolved.files:
        sys.stderr.write(f"Error: the report lists no files under '{root}'\n")
        sys.exit(ExitCode.ERROR)
    return resolved
