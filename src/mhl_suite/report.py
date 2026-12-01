"""
The per-manifest aggregation model (ManifestResult) and the writer for
`mhl verify --report`'s log.

Kept separate from the terminal-output path so the streaming log behaviour isn't
affected. Per-file outcomes are the engines' own semantic VerifyEntries -
there is no parallel FileResult type to copy them into - and the failure
labels/parentheticals come from the shared renderer (mhl_suite.verify), so the report file and the
terminal cannot drift.
"""

from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TextIO

from mhl_suite import __version__
from mhl_suite._exit_codes import WARNINGS, ExitCode
from mhl_suite.osutils import (
    UNENCODABLE,
    current_username,
    escape_control,
    filename_timestamp,
    friendly_hostname,
    sync_to_disk,
)
from mhl_suite.verify import ErrorKind, Status, SubsetScope, VerifyEntry, failure_label, failure_paren

# manifest_status values:
#   * "ok"         - all files verified (unknown files only warn)
#   * "failed"     - one or more per-file failures
#   * "error"      - manifest-level failure (malformed XML, etc.)
#   * "unreadable" - no manifest: a directory the search could not list, with
#                    the OS's reason as manifest_error


@dataclass
class ManifestResult:
    """Collected results for one manifest file."""

    manifest_path: Path
    manifest_status: str  # "ok" | "failed" | "error" | "unreadable"
    manifest_error: str = ""  # set when manifest_status is "error" or "unreadable"
    file_results: list[VerifyEntry] = field(default_factory=list)
    subset: "SubsetScope | None" = None

    # Convenience counts.
    @property
    def n_ok(self) -> int:
        return sum(1 for r in self.file_results if r.status == Status.OK)

    @property
    def n_missing(self) -> int:
        return sum(1 for r in self.file_results if r.status == Status.MISSING)

    @property
    def n_mismatch(self) -> int:
        return sum(1 for r in self.file_results if r.status == Status.MISMATCH and not r.warning)

    @property
    def n_directory_mismatch(self) -> int:
        return sum(1 for r in self.file_results if r.warning)

    @property
    def n_new(self) -> int:
        return sum(1 for r in self.file_results if r.status == Status.NEW)

    @property
    def n_error(self) -> int:
        return sum(1 for r in self.file_results if r.status == Status.ERROR)

    @property
    def n_size_only(self) -> int:
        return sum(1 for r in self.file_results if r.status == Status.OK and r.size_only)

    @property
    def n_existence_only(self) -> int:
        return sum(1 for r in self.file_results if r.status == Status.OK and r.existence_only)

    @property
    def n_files(self) -> int:
        return sum(1 for r in self.file_results if not r.is_directory)

    @property
    def n_directories(self) -> int:
        return sum(1 for r in self.file_results if r.is_directory)


# -----------------------------------------------------------------------------
# Report file
# -----------------------------------------------------------------------------


@contextmanager
def open_report(src: Path) -> Generator[tuple[TextIO, Path]]:
    """
    Open a timestamped report log next to `src` and yield (file, path).

    Context-manager form ensures the file is always closed and we don't have to
    thread try/finally through the main flow. The path is yielded so we can echo
    it on completion ("report saved to: ...").

    Unlike the old streaming approach, this file handle is only used by
    render_report() which writes the complete structured report at the end of
    the verification run. Nothing is written here at open time.

    The report is UTF-8. A name that is not valid UTF-8 - no manifest records
    one, but an unknown file or a directory above the MHL can carry one - is
    written with its bytes escaped, as the terminal shows it.
    """
    report_dir = src if src.is_dir() else src.parent
    timestamp = filename_timestamp(datetime.now(UTC))
    report_path = report_dir / f"mhl_report_{src.name}_{timestamp}.log"
    with open(report_path, "w", encoding="utf-8", errors=UNENCODABLE, newline="\n") as fh:
        yield fh, report_path
        sync_to_disk(fh)


_W = 119  # total report width (matches the === / --- separator length)
_SEP_HEAVY = "=" * _W
_SEP_LIGHT = "-" * _W


def _summary_line(
    counts: ManifestResult,
    *,
    passed: bool,
    warn_weak: bool = False,
    n_manifests: int | None = None,
    n_unreadable: int = 0,
) -> str:
    """
    Build the ' | '-joined verdict line shared by the global summary and each
    per-manifest sub-summary, from the counts of `counts`. Pass n_manifests=None
    to omit the manifest count (per-manifest lines don't repeat it).

    When the run passed but relied on weak (non-hash) checks - size-only or
    existence-only <null> entries - the verdict names which kinds were used and,
    when warn_weak is set, is downgraded to ⚠️ VERIFIED WITH WARNINGS. The two
    kinds are labelled distinctly: an existence-only entry checked neither hash
    nor size, so it must not read as a SIZE-ONLY check. Unknown files (spec
    5.6.3) and directory hash mismatches downgrade the verdict to a warning.
    """
    n_weak = counts.n_size_only + counts.n_existence_only
    warned = counts.n_new or counts.n_directory_mismatch
    if not passed:
        verdict = "❌ FAILED"
    elif n_weak:
        head = "⚠️ VERIFIED WITH WARNINGS" if warn_weak or warned else "✅ VERIFIED"
        kinds = []
        if counts.n_size_only:
            kinds.append("SIZE-ONLY")
        if counts.n_existence_only:
            kinds.append("EXISTENCE-ONLY")
        prefix = "SOME " if n_weak != counts.n_ok else ""
        verdict = f"{head} ({prefix}{' AND '.join(kinds)} CHECKS)"
    else:
        verdict = "⚠️ VERIFIED WITH WARNINGS" if warned else "✅ VERIFIED"
    parts = [verdict]
    if n_manifests is not None:
        parts.append(f"{n_manifests} {'manifest' if n_manifests == 1 else 'manifests'}")
    parts.append(f"{counts.n_files} {'file' if counts.n_files == 1 else 'files'}")
    if counts.n_directories:
        parts.append(f"{counts.n_directories} {'directory' if counts.n_directories == 1 else 'directories'}")
    parts.append(f"{counts.n_ok} verified")
    if counts.n_missing:
        parts.append(f"{counts.n_missing} missing")
    if counts.n_mismatch:
        parts.append(f"{counts.n_mismatch} mismatch")
    if counts.n_directory_mismatch:
        parts.append(f"{counts.n_directory_mismatch} directory hash mismatch")
    if counts.n_error:
        parts.append(f"{counts.n_error} error")
    if counts.n_new:
        parts.append(f"{counts.n_new} new or unknown")
    if n_unreadable:
        parts.append(f"{n_unreadable} {'directory' if n_unreadable == 1 else 'directories'} unreadable")
    return " | ".join(parts)


def render_report(
    fh: TextIO,
    src: Path,
    started_at: datetime,
    finished_at: datetime,
    manifest_results: list[ManifestResult],
    exit_status: int,
) -> None:
    """
    Write the structured verification report to fh, each line escaped as the
    terminal's are (osutils.escape_control).
    """

    def line(*lines: str) -> None:
        fh.writelines(escape_control(text) + "\n" for text in lines or ("",))

    # -- Header ---------------------------------------------------------------
    line(_SEP_HEAVY)
    line("MHL Verification Report")
    line(_SEP_HEAVY)
    line()

    host = friendly_hostname()
    operator = current_username()

    fmt = "%Y-%m-%d %H:%M:%S %Z"
    line(f"Source:     {src}")
    # A subset run says so up front: its verdict covers those paths only.
    for path in next((mr.subset.paths for mr in manifest_results if mr.subset is not None), ()):
        line(f"Subset:     {path}")
    line(f"Tool:       mhl-suite {__version__}")
    line(f"User:       {operator}")
    line(f"Host:       {host}")
    line(f"Started:    {started_at.astimezone().strftime(fmt)}")
    line(f"Finished:   {finished_at.astimezone().strftime(fmt)}")
    line()

    unreadable = [mr for mr in manifest_results if mr.manifest_status == "unreadable"]
    manifest_results = [mr for mr in manifest_results if mr.manifest_status != "unreadable"]

    # Aggregate counts across all manifests: every file result folded into one.
    n_manifests = len(manifest_results)
    totals = ManifestResult(src, "", file_results=[fr for mr in manifest_results for fr in mr.file_results])

    # -- Summary --------------------------------------------------------------
    line("Summary")
    line(_SEP_LIGHT)
    passed = exit_status == ExitCode.OK or exit_status in WARNINGS
    line(_summary_line(totals, passed=passed, warn_weak=True, n_manifests=n_manifests, n_unreadable=len(unreadable)))
    line()

    # -- Issues ---------------------------------------------------------------
    # Everything that isn't a clean OK, pulled to the top across all manifests
    # Omitted entirely when there's nothing to show.
    issue_lines: list[str] = []
    for mr in manifest_results:
        if mr.manifest_status == "error":
            issue_lines.append(f"🚨 {mr.manifest_path}: {mr.manifest_error or 'manifest-level error'}")
            continue
        for fr in mr.file_results:
            if fr.status != Status.OK:
                issue_lines.extend(_format_file_result(fr, indent=""))
    for mr in unreadable:
        issue_lines += [f"🚨 unreadable directory: {mr.manifest_path}", f"   ({mr.manifest_error})"]

    if issue_lines:
        line("Issues")
        line(_SEP_LIGHT)
        line(*issue_lines)
        line()

    # -- Manifests ------------------------------------------------------------
    if manifest_results:
        line("Manifest" if n_manifests == 1 else "Manifests")
        line(_SEP_LIGHT)

    for mr in manifest_results:
        # Manifest header line - show the .mhl path (for classic MHL) or the
        # ascmhl directory (for ASC MHL)
        line(f"📄 {mr.manifest_path}")

        if mr.manifest_status == "error":
            line(f"    ✗ {mr.manifest_error or 'manifest-level error'}")
            continue

        # Per-manifest sub-summary - same fields as the global verdict minus the
        # manifest count. An unknown file (spec 5.6.3) is a warning, not a verification
        # failure, so it doesn't flip the manifest's PASSED/FAILED state.
        line(_summary_line(mr, passed=mr.n_missing == 0 and mr.n_mismatch == 0 and mr.n_error == 0))

        for fr in mr.file_results:
            line(*_format_file_result(fr))
        line()

    line(_SEP_HEAVY)


def _format_file_result(fr: VerifyEntry, indent: str = "    ") -> list[str]:
    """
    Return the report line(s) for a single VerifyEntry.

    `indent` is the leading whitespace for the primary line; the Details section
    indents under its manifest header (4 spaces) while the Issues section sits
    at column 0. Continuation (detail) lines are indented `indent` + 3 spaces.

    Mismatch entries render across two lines, labelled by the shared
    failure_label/failure_paren renderer helpers:

        ❌ hash mismatch: path/to/file.mxf
           (calc xxh64: abc123 | stored xxh64: def456)

        ❌ size mismatch: path/to/file.mxf
           (calc size: 122 | stored size: 4170)
    """
    cont = indent + "   "  # continuation/detail line indent
    path = fr.display_path
    if fr.status == Status.OK:
        return [f"{indent}✓ {path}"]
    if fr.status == Status.MISSING:
        return [f"{indent}❌ missing: {path}"]
    if fr.warning:
        return [f"{indent}⚠️ {failure_label(fr)}: {path}"]
    if fr.status == Status.MISMATCH:
        paren = failure_paren(fr)
        # A multi-hash (-a all) mismatch has no single parenthetical.
        return [f"{indent}❌ {failure_label(fr)}: {path}", *([f"{cont}({paren})"] if paren else [])]
    if fr.status == Status.NEW:
        return [f"{indent}⚠️ new or unknown: {path}"]
    # Status.ERROR - the label carries the category; IO errors add the OS text.
    reason = failure_label(fr)
    if fr.error == ErrorKind.IO and fr.detail:
        reason = f"{reason}: {fr.detail}"
    return [f"{indent}🚨 error: {fr.path}", f"{cont}({reason})"]
