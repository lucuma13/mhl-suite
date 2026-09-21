"""
Cross-dialect discovery and verification orchestrator.

The engine behind the `mhlver` CLI, in two halves that feed each other:

Discovery finds every MHL under a path and classifies it once into typed items -
ClassicManifest for a classic (v1) file, AscmhlHistory for an ASC MHL History
(one item per History, however many generation manifests its ascmhl/ folder
holds; a History nested inside another discovered History's media directory is
folded into the outer item, spec 5.3.2/5.3.3). A third item, StandaloneManifest,
is never discovered: a standalone ASC MHL manifest cannot say which media it
describes, so the caller pairs it with the root (mhlver's --manifest). Each item
lazily parses/loads its manifest exactly once and caches the result, so the
dialect sniff happens once per file and the progress weights come from the same
parse verification consumes. Dialect rule: the manifest header is authoritative
(is_ascmhl_v2 reads only the root start-tag), so a classic v1 file is never
treated as ASC MHL even inside a folder named `ascmhl`; the folder-name check is
a pure performance gate.

verify_item() then runs the right dialect verify for each item - classic via
classic_verify, ASC MHL via ascmhl_history, both in-process through the shared
engine. It is print-free: it returns structured ManifestResults and emits
per-manifest StatusLine render data through an injected `emit` callback, so the
CLI (mhl_suite.cli.mhlver) owns all terminal I/O and this stays a testable
library. Each item's exit code is translated to a human-readable message via
dispatch tables keyed by the harmonised _exit_codes.ExitCode values.
"""

from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from lxml import etree

from mhl_suite import ascmhl_history, classic_verify, xsd_check
from mhl_suite._exit_codes import ExitCode
from mhl_suite.ascmhl_generate import AscmhlGenerateError, generate_ascmhl
from mhl_suite.ascmhl_history import History, HistoryError, verify_ascmhl
from mhl_suite.classic_verify import verify_classic
from mhl_suite.report import ManifestResult
from mhl_suite.verify import VerifyReport, render_generate_lines, render_verify_lines

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from mhl_suite.ascmhl_history import History
    from mhl_suite.classic_verify import ParsedManifest


# -----------------------------------------------------------------------------
# Discovery
# -----------------------------------------------------------------------------


def is_ascmhl_v2(mhl_file: "str | Path") -> bool:
    """
    True if `mhl_file`'s root element declares ASC MHL v2 rather than classic
    MHL.

    Reads only the root start-tag (iterparse, stopping at the first element)
    and applies xsd_check.is_asc_root. Any parse/read error yields False
    (treat as not-v2); the malformedness surfaces later where the file is
    actually verified.
    """
    try:
        return xsd_check.is_asc_root(xsd_check.root_element(mhl_file))
    except (etree.XMLSyntaxError, OSError):
        return False


@dataclass(eq=False)
class ClassicManifest:
    """A classic (v1) MHL manifest; parses itself once, lazily."""

    path: Path
    _parsed: "ParsedManifest | None" = field(default=None, repr=False)
    _load_failed: bool = field(default=False, repr=False)

    @property
    def label(self) -> str:
        """What status lines call this item."""
        return self.path.name

    def try_parsed(self) -> "ParsedManifest | None":
        """
        The parsed manifest, cached; None when it is malformed - the verify
        pass re-parses then and reports the real error, so nothing is lost by
        swallowing it here.
        """
        if self._parsed is None and not self._load_failed:
            try:
                self._parsed = classic_verify.parse_classic_manifest(str(self.path))
            except (classic_verify.MalformedManifestError, classic_verify.NotManifestError):
                self._load_failed = True
        return self._parsed

    def weight(self, size_only: bool) -> int:
        """
        Progress-bar weight: the byte volume verify will hash-read, or 1 under
        size-only (which reads no media bytes, so manifests count equally).
        """
        if size_only:
            return 1
        parsed = self.try_parsed()
        return parsed.hash_bytes if parsed is not None else 0


@dataclass(eq=False)
class AscmhlHistory:
    """An ASC MHL History (the ascmhl/ folder with its chain and generation manifests); loads itself once, lazily."""

    root: Path  # the media directory the manifests describe (parent of ascmhl/)
    manifests: list[Path]  # generation files, sorted (latest last)
    _history: "History | None" = field(default=None, repr=False)
    _load_failed: bool = field(default=False, repr=False)

    @property
    def latest(self) -> Path:
        """The latest generation manifest (used as the item's representative file)."""
        return self.manifests[-1]

    @property
    def label(self) -> str:
        return str(self.root)

    def try_history(self) -> "History | None":
        """
        The loaded history, cached; None when loading fails (broken chain,
        malformed XML, …) - the verify pass reloads then and reports the real
        error with its pinned code.
        """
        if self._history is None and not self._load_failed:
            try:
                self._history = ascmhl_history.load_history(self.root)
            except (ascmhl_history.HistoryError, etree.XMLSyntaxError, OSError):
                self._load_failed = True
        return self._history

    def weight(self, size_only: bool) -> int:
        """Progress-bar weight: the recorded bytes of every verifiable file, or 1 under size-only."""
        if size_only:
            return 1
        history = self.try_history()
        return ascmhl_history.history_byte_total(history) if history is not None else 0


@dataclass(eq=False)
class StandaloneManifest:
    """
    A standalone ASC MHL manifest - a flattened packing list (spec 5.6.7) or a
    manifest created in place without a History - paired with the media
    directory it describes.
    """

    path: Path  # the manifest
    root: Path  # the media directory it describes
    _history: "History | None" = field(default=None, repr=False)
    _load_failed: bool = field(default=False, repr=False)

    @property
    def label(self) -> str:
        return self.path.name

    def load(self) -> "History":
        """The manifest as a one-generation History, cached; raises HistoryError / OSError."""
        if self._history is None:
            self._history = ascmhl_history.load_manifest(self.path, self.root)
        return self._history

    def try_history(self) -> "History | None":
        """The loaded History, or None when loading fails (the verify pass reloads and reports)."""
        if self._history is None and not self._load_failed:
            try:
                self.load()
            except (ascmhl_history.HistoryError, OSError):
                self._load_failed = True
        return self._history

    def weight(self, size_only: bool) -> int:
        """Progress-bar weight: the recorded bytes of every verifiable file, or 1 under size-only."""
        if size_only:
            return 1
        history = self.try_history()
        return ascmhl_history.history_byte_total(history) if history is not None else 0


DiscoveredItem = ClassicManifest | AscmhlHistory | StandaloneManifest


def _find_mhl_files(root: Path) -> "Iterator[Path]":
    """
    Yield every .mhl file under `root`, case-insensitively, skipping macOS
    resource forks (filenames starting with '._'). rglob's character classes
    are the only portable case-insensitive match pathlib offers.
    """
    for p in root.rglob("*.[mM][hH][lL]"):
        if not p.name.startswith("._"):
            yield p


def _routes_to_ascmhl(mhl_file: Path) -> bool:
    """Dialect decision for one file (see module docstring for the rule)."""
    return mhl_file.parent.name == ascmhl_history.ASCMHL_FOLDER and is_ascmhl_v2(mhl_file)


def classify(mhl_file: Path) -> DiscoveredItem:
    """
    Classify a single manifest path into its typed item.

    A v2 manifest stands for its whole History: the item collects every
    sibling generation file - by the loader's own rule (the NNNN_* naming
    convention and a v2 header), so a stray classic manifest sitting inside
    the ascmhl/ folder is never mistaken for a generation.
    """
    if _routes_to_ascmhl(mhl_file):
        media_dir = mhl_file.parent.parent
        siblings = sorted(
            p
            for p in mhl_file.parent.glob("*.mhl")
            if not p.name.startswith("._") and ascmhl_history.GENERATION_RE.match(p.stem) and is_ascmhl_v2(p)
        )
        return AscmhlHistory(root=media_dir, manifests=siblings or [mhl_file])
    return ClassicManifest(path=mhl_file)


def discover(src: Path) -> list[DiscoveredItem]:
    """
    Find and classify every manifest under `src` (or `src` itself when it is a
    file), sorted by path with ASC MHL Histories deduplicated twice over: a
    History's generations verify as one unit, so its ascmhl/ folder contributes
    a single item however many .mhl files it holds - and a History nested
    inside another discovered History's media directory contributes none. Hash
    records live in the History closest to the file and the whole record set is
    assembled across nested Histories (spec 5.3.2/5.3.3), so the outer item
    already covers the nested one; visiting it separately would verify its
    files twice (and append a second, unreferenced generation when recording).
    """
    if src.is_file():
        return [classify(src)]
    if not src.is_dir():
        return []

    items: dict[Path, DiscoveredItem] = {}  # key: classic file path / media directory
    for f in sorted(_find_mhl_files(src)):
        if _routes_to_ascmhl(f):
            media_dir = f.parent.parent
            if media_dir not in items:
                items[media_dir] = classify(f)
        else:
            items[f] = ClassicManifest(path=f)

    scopes = [key for key, item in items.items() if isinstance(item, AscmhlHistory)]
    return [
        items[key]
        for key in sorted(items)
        if not (isinstance(items[key], AscmhlHistory) and any(scope in key.parents for scope in scopes))
    ]


# -----------------------------------------------------------------------------
# Per-manifest status rendering data
# -----------------------------------------------------------------------------
# A verify produces one or more StatusLine values describing what to print:
# which dispatch table, the exit code, the target label, and the per-file
# output text. The orchestrator never prints - it hands these to the injected
# `emit` callback, which the CLI turns into coloured terminal output. Emitting
# per manifest as the loop yields it preserves live status streaming;
# `emit=None` discards (a library caller that only wants the ManifestResults).


@dataclass
class StatusLine:
    """
    One per-manifest status to render: a dispatch-table lookup plus the
    per-file output text. `table` maps an exit code to (message template,
    severity)."""

    table: "dict[int, tuple[str, str]]"
    code: int
    label: str
    output: str


def _emit(
    emit: "Callable[[StatusLine], None] | None",
    table: "dict[int, tuple[str, str]]",
    code: int,
    label: str,
    output: str,
) -> None:
    """Hand one per-manifest StatusLine to the sink, if a sink was provided."""
    if emit is not None:
        emit(StatusLine(table, code, label, output))


# -----------------------------------------------------------------------------
# Exit-code dispatch tables
# -----------------------------------------------------------------------------
# Wording note: the per-file detail (which files, what kind of failure) comes
# from the render module's structured `[ERROR] <category>: <path>` lines, which
# are self-explanatory standalone. The tables therefore only say "this manifest
# failed" - the lines below the status explain why. The exit code itself still
# encodes the precise failure category for tooling.

_CLASSICMHL_RESULTS: dict[int, tuple[str, str]] = {
    ExitCode.OK: ("✅ MHL verified: {target}", "success"),
    ExitCode.ERROR: ("🚨 Not an MHL manifest: {target}", "warning"),
    ExitCode.MISSING: ("❌ Verification failed: {target}", "error"),
    ExitCode.HASH_MISMATCH: ("❌ Verification failed: {target}", "error"),
    ExitCode.SIZE_MISMATCH: ("❌ Verification failed: {target}", "error"),
    ExitCode.MALFORMED_XML: ("🚨 Malformed XML: {target} cannot be parsed.", "warning"),
    ExitCode.SCHEMA_NONCOMPLIANT: ("⚠️ Schema non-compliant: {target}", "error"),
}

# A standalone ASC MHL manifest. It does not say which media it describes, so a
# walk cannot verify it; `--manifest` takes the root from the user, and the hint
# says so.
_STANDALONE_ASC_RESULTS: dict[int, tuple[str, str]] = {
    ExitCode.ERROR: ("🚨 Standalone ASC MHL manifest, not verifiable on its own: {target}", "warning"),
}
_STANDALONE_ASC_HINT = "verify it against the directory it describes: mhlver <dir> --manifest <file>"

# Schema-check uses the same codes but with a different success message.
_CLASSICMHL_SCHEMA_RESULTS: dict[int, tuple[str, str]] = {
    **_CLASSICMHL_RESULTS,
    ExitCode.OK: ("📝 MHL schema valid: {target}", "success"),
}

_ASCMHL_VERIFY_RESULTS: dict[int, tuple[str, str]] = {
    ExitCode.OK: ("✅ ASC MHL verified: {target}", "success"),
    # The append the spec mandates could not happen (or the engine balked at
    # the target) - the notice lines above the status carry the specifics.
    ExitCode.ERROR: ("🚨 ASC MHL verification error: {target}", "warning"),
    ExitCode.MISSING: ("❌ ASC MHL verification failed: {target}", "error"),
    ExitCode.HASH_MISMATCH: ("❌ ASC MHL verification failed: {target}", "error"),
    # SIZE_MISMATCH (13) is a suite extension (the reference tool has no size
    # check), kept distinct from HASH_MISMATCH so size failures don't look like
    # hash failures.
    ExitCode.SIZE_MISMATCH: ("❌ ASC MHL verification failed: {target}", "error"),
    ExitCode.SINGLE_FILE_NOT_FOUND: ("❌ ASC MHL verification failed: {target}", "error"),
    ExitCode.NEW_FILES: (
        "⚠️ ASC MHL: unknown files found in {target} that are not recorded in history.",
        "error",
    ),
    ExitCode.NO_HISTORY: ("❌ ASC MHL verification failed: {target}", "error"),
    ExitCode.MODIFIED_MANIFEST: ("❌ ASC MHL verification failed: {target}", "error"),
    ExitCode.NO_CHAIN: ("❌ ASC MHL verification failed: {target}", "error"),
    ExitCode.MISSING_MANIFEST: ("❌ ASC MHL verification failed: {target}", "error"),
    ExitCode.UNCHAINED_MANIFEST: ("❌ ASC MHL verification failed: {target}", "error"),
    ExitCode.MALFORMED_XML: ("🚨 Malformed XML: {target} cannot be parsed.", "warning"),
}

_ASCMHL_SCHEMA_RESULTS: dict[int, tuple[str, str]] = {
    ExitCode.OK: ("📝 ASC MHL schema valid: {target}", "success"),
    ExitCode.SCHEMA_NONCOMPLIANT: (
        "⚠️ ASC MHL schema non-compliant: {target} does not match the ASC MHL schema.",
        "error",
    ),
    ExitCode.MALFORMED_XML: ("🚨 Malformed XML: {target} cannot be parsed.", "warning"),
}


# -----------------------------------------------------------------------------
# verify_item - per-item dispatch
# -----------------------------------------------------------------------------


def _manifest_result(item: DiscoveredItem, report: VerifyReport, table: "dict[int, tuple[str, str]]") -> ManifestResult:
    """Fold one item's VerifyReport into the report model (entries carried as-is - same type)."""
    if report.code == 0:
        mstatus = "ok"
    elif report.entries:
        mstatus = "failed"
    else:
        mstatus = "error"  # manifest-level failure: malformed / integrity gate
    template, _severity = table.get(report.code, ("Unexpected exit {code}", "warning"))
    merror = "" if mstatus != "error" else template.format(target=item.label, code=report.code)
    manifest_path = item.latest if isinstance(item, AscmhlHistory) else item.path
    return ManifestResult(
        manifest_path=manifest_path,
        manifest_status=mstatus,
        manifest_error=merror,
        file_results=report.entries,
    )


def verify_item(
    item: DiscoveredItem,
    verbose: bool,
    schema: bool,
    size_only: bool = False,
    read_only: bool = False,
    emit: "Callable[[StatusLine], None] | None" = None,
    on_bytes: "Callable[[int], None] | None" = None,
    on_total: "Callable[[int], None] | None" = None,
) -> "tuple[int, ManifestResult | None]":
    """
    Verify one discovered item with the right dialect engine.

    Verifying an ASC MHL History appends a new generation recording the results,
    as spec 5.6.4 requires; `read_only` keeps the check from writing anything (a
    flatten → manifest-verify, spec 5.6.7/5.6.4 - for locked or WORM media).
    `size_only` requests the fast size-only check and `schema` validates against
    the bundled XSDs instead of verifying; neither computes content hashes, so
    neither is a spec 5.6.4 verification to record - no generation is appended.
    `emit`, if given, receives a StatusLine per manifest for the CLI to render;
    `on_bytes` advances a progress bar as each file is hashed (per chunk,
    possibly from worker threads). `on_total`, if given, receives the append
    path's true byte total before hashing, so a caller can correct a bar whose
    weight excluded new files (ASC MHL append only; never fired for classic,
    schema, size-only, or read-only checks, which hash nothing new).

    Returns (exit_code, ManifestResult | None). ManifestResult is None in schema
    mode (no per-file detail exists then).
    """
    if isinstance(item, AscmhlHistory):
        return _verify_ascmhl_item(item, verbose, schema, size_only, read_only, emit, on_bytes, on_total)
    if isinstance(item, StandaloneManifest):
        return _verify_standalone_item(item, verbose, schema, size_only, emit, on_bytes)
    return _verify_classic_item(item, verbose, schema, size_only, emit, on_bytes)


def schema_check_file(path: Path, emit: "Callable[[StatusLine], None] | None") -> int:
    """
    Validate exactly `path` against the XSD its kind calls for - a classic or
    ASC MHL manifest by its root element, a chain/collection .xml against the
    directory schema - and emit one StatusLine.
    """
    if path.suffix.lower() == ".xml":
        code, lines = xsd_check.ascmhl_schema_report(path, directory_file=True)
        table = _ASCMHL_SCHEMA_RESULTS
    elif is_ascmhl_v2(path):
        code, lines = xsd_check.ascmhl_schema_report(path)
        table = _ASCMHL_SCHEMA_RESULTS
    else:
        code, lines = xsd_check.classic_schema_report(path)
        table = _CLASSICMHL_SCHEMA_RESULTS
    _emit(emit, table, code, str(path), "\n".join(lines))
    return code


def _verify_classic_item(
    item: ClassicManifest,
    verbose: bool,
    schema: bool,
    size_only: bool,
    emit: "Callable[[StatusLine], None] | None",
    on_bytes: "Callable[[int], None] | None",
) -> "tuple[int, ManifestResult | None]":
    """Classic manifest: schema mode or verify via the shared engine."""
    if schema:
        code, lines = xsd_check.classic_schema_report(str(item.path))
        _emit(emit, _CLASSICMHL_SCHEMA_RESULTS, code, item.label, "\n".join(lines))
        return code, None

    try:
        report = verify_classic(str(item.path), size_only=size_only, on_progress=on_bytes, parsed=item.try_parsed())
    except classic_verify.AscManifestError:
        _emit(emit, _STANDALONE_ASC_RESULTS, ExitCode.ERROR, item.label, _STANDALONE_ASC_HINT)
        return ExitCode.ERROR, None
    except classic_verify.NotManifestError:
        _emit(emit, _CLASSICMHL_RESULTS, ExitCode.ERROR, item.label, "")
        return ExitCode.ERROR, None
    except classic_verify.MalformedManifestError as exc:
        _emit(emit, _CLASSICMHL_RESULTS, ExitCode.MALFORMED_XML, item.label, str(exc))
        return ExitCode.MALFORMED_XML, None
    output = "\n".join(render_verify_lines(report, verbose))
    _emit(emit, _CLASSICMHL_RESULTS, report.code, item.label, output)
    return report.code, _manifest_result(item, report, _CLASSICMHL_RESULTS)


def _verify_standalone_item(
    item: StandaloneManifest,
    verbose: bool,
    schema: bool,
    size_only: bool,
    emit: "Callable[[StatusLine], None] | None",
    on_bytes: "Callable[[int], None] | None",
) -> "tuple[int, ManifestResult | None]":
    """
    Standalone ASC MHL manifest: schema mode, or a Manifest Verify (spec 5.6.4)
    of the data set under its root - read-only. A manifest that cannot be loaded
    (not an ASC MHL manifest, malformed XML, unreadable) is the item's whole
    result, with the loader's message as the notice.
    """
    if schema:
        code, lines = xsd_check.ascmhl_schema_report(item.path)
        _emit(emit, _ASCMHL_SCHEMA_RESULTS, code, item.label, "\n".join(lines))
        return code, None

    try:
        history = item.load()
    except HistoryError as err:
        report = VerifyReport(code=err.code, notices=[str(err)])
    except OSError as exc:
        report = VerifyReport(code=ExitCode.ERROR, notices=[f"'{item.path}' cannot be read: {exc.strerror or exc}"])
    else:
        report = verify_ascmhl(item.root, size_only=size_only, on_progress=on_bytes, history=history)
    lines = render_verify_lines(report, verbose)
    _emit(emit, _ASCMHL_VERIFY_RESULTS, report.code, item.label, "\n".join(lines))
    return report.code, _manifest_result(item, report, _ASCMHL_VERIFY_RESULTS)


def _verify_ascmhl_item(
    item: AscmhlHistory,
    verbose: bool,
    schema: bool,
    size_only: bool,
    read_only: bool,
    emit: "Callable[[StatusLine], None] | None",
    on_bytes: "Callable[[int], None] | None",
    on_total: "Callable[[int], None] | None" = None,
) -> "tuple[int, ManifestResult | None]":
    """
    ASC MHL History: schema mode (every generation + chain) or verify via the
    shared engine.
    """
    if schema:
        # Schema validity is a per-file property, so every generation and the
        # chain are checked; the first failure's code is the signal returned.
        code = 0
        chain_file = item.latest.parent / ascmhl_history.CHAIN_FILENAME
        for file, directory_file in [*((m, False) for m in item.manifests), (chain_file, True)]:
            file_code, lines = xsd_check.ascmhl_schema_report(file, directory_file=directory_file)
            _emit(emit, _ASCMHL_SCHEMA_RESULTS, file_code, str(file), "\n".join(lines))
            code = code or file_code
        return code, None

    if size_only or read_only:
        report = verify_ascmhl(item.root, size_only=size_only, on_progress=on_bytes, history=item.try_history())
        lines = render_verify_lines(report, verbose)
    else:
        report, lines = _verify_and_append(item, verbose, on_bytes, on_total)

    _emit(emit, _ASCMHL_VERIFY_RESULTS, report.code, item.label, "\n".join(lines))
    return report.code, _manifest_result(item, report, _ASCMHL_VERIFY_RESULTS)


def _verify_and_append(
    item: AscmhlHistory,
    verbose: bool,
    on_bytes: "Callable[[int], None] | None",
    on_total: "Callable[[int], None] | None" = None,
) -> "tuple[VerifyReport, list[str]]":
    """
    The conformant default: verify the managed data set and append a new
    generation recording the results (spec 5.6.4/5.6.5), via the generation
    engine - which also propagates generations through nested histories (spec
    5.3.2). Returns the report and its rendered lines.

    A generation that cannot be written (a locked or read-only volume) must not
    pass silently as if it were recorded: the failure is surfaced and an
    otherwise-clean code escalates to ERROR, pointing at --read-only, the mode
    that makes the no-write behaviour explicit.
    """
    try:
        result = generate_ascmhl(item.root, on_progress=on_bytes, on_total=on_total)
    except HistoryError as err:
        report = VerifyReport(code=err.code, notices=[str(err)])
        return report, render_verify_lines(report, verbose)
    except AscmhlGenerateError as err:
        report = VerifyReport(code=ExitCode.ERROR, notices=[str(err)])
        return report, render_verify_lines(report, verbose)

    report = result.report
    report.code = result.generate_code
    if result.write_failures:
        report.notices.append(
            "[ERROR] verification results could not be recorded in a new generation "
            "(spec 5.6.4); use --read-only to verify without writing"
        )
        if report.code == ExitCode.OK:
            report.code = ExitCode.ERROR
    lines = render_generate_lines(report, verbose)
    if verbose:
        lines.extend(f"Created new generation: {m}" for m in result.manifests_written)
    return report, lines
