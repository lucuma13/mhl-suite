"""
Cross-dialect discovery and verification orchestrator.

The engine behind `mhl verify`, in two halves that feed each other:

Discovery finds the MHLs at a path (a directory's ascmhl/ History and the MHL
files directly in it; every one below with recursive) and classifies each once
into typed items -
ClassicManifest for a classic (v1) file, AscmhlHistory for an ASC MHL History
(one item per History, however many generation manifests its ascmhl/ folder
holds; a History nested inside another discovered History's media directory is
folded into the outer item, spec 5.3.2/5.3.3). A third item, StandaloneManifest,
is never discovered: a standalone ASC MHL manifest cannot say which media it
describes, so the caller pairs it with the root (the --root of verify and diff). Each item
lazily parses/loads its manifest exactly once and caches the result, so the
dialect sniff happens once per file and the progress weights come from the same
parse verification consumes. Dialect rule: the manifest header is authoritative
(is_ascmhl_v2 reads only the root start-tag), so a classic v1 file is never
treated as ASC MHL even inside a folder named `ascmhl`; the folder-name check is
a pure performance gate.

verify_item() then runs the right dialect verify for each item - classic via
classic_verify, ASC MHL via ascmhl_history, both in-process through the shared
engine, read-only (an ASC MHL History is flattened in memory and manifest
verified, - recording is `generate`'s job); diff_item() likewise runs each
item's diff (spec 5.6.3). They are print-free: verify_item returns
structured ManifestResults, and both emit per-manifest StatusLine render data through
an injected `emit` callback, so the CLI (mhl_suite.cli.mhl) owns all terminal
I/O and this stays a testable library. Each item's exit code is translated to a
human-readable message via dispatch tables keyed by the harmonised
_exit_codes.ExitCode values.
"""

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Literal, NamedTuple

from lxml import etree

from mhl_suite import ascmhl_history, classic_verify, xmlutil, xsd_check
from mhl_suite._exit_codes import WARNINGS, ExitCode
from mhl_suite.ascmhl_history import verify_ascmhl
from mhl_suite.ascmhl_ops import COLLECTION_FILENAME, diff_ascmhl
from mhl_suite.classic_verify import diff_classic, verify_classic
from mhl_suite.ignorelist import is_os_junk
from mhl_suite.report import ManifestResult
from mhl_suite.verify import RenderedLine, VerifyReport, render_verify_tagged

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Sequence
    from typing import BinaryIO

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
    and applies xmlutil.is_asc_root. Any parse/read error yields False
    (treat as not-v2); the malformedness surfaces later where the file is
    actually verified.
    """
    try:
        return xmlutil.is_asc_root(xmlutil.root_element(mhl_file))
    except (etree.XMLSyntaxError, OSError):
        return False


def hashlist_dialect(path: "str | Path | BinaryIO") -> "Literal['asc', 'classic'] | None":
    """
    The MHL dialect `path`'s root element declares: 'asc', 'classic', or None
    when it is no <hashlist> (or cannot be read as XML). `path` may be an open
    stream - a manifest fetched into memory is sniffed the same way.
    """
    try:
        top = xmlutil.root_element(path)
    except (etree.XMLSyntaxError, OSError):
        return None
    if xmlutil.localname(top.tag) != "hashlist":
        return None
    return "asc" if xmlutil.is_asc_root(top) else "classic"


def classic_mhls_in(directory: "str | Path") -> list[str]:
    """
    The names of the classic MHL files directly in `directory` (not in
    subfolders), sorted.
    """
    try:
        names = os.listdir(directory)
    except OSError:
        return []
    return sorted(
        name
        for name in names
        if name.lower().endswith(".mhl")
        and not is_os_junk(name)
        and os.path.isfile(os.path.join(directory, name))
        and not is_ascmhl_v2(os.path.join(directory, name))
    )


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
        The parsed manifest, cached; None when it cannot be read or parsed - the
        verify pass re-parses then and reports the real error, so nothing is
        lost by swallowing it here.
        """
        if self._parsed is None and not self._load_failed:
            try:
                self._parsed = classic_verify.parse_classic_manifest(str(self.path))
            except (
                classic_verify.UnreadableManifestError,
                classic_verify.MalformedManifestError,
                classic_verify.NotManifestError,
            ):
                self._load_failed = True
        return self._parsed

    def weight(self) -> int:
        """Progress-bar weight: the byte volume verify will hash-read."""
        parsed = self.try_parsed()
        return parsed.hash_bytes if parsed is not None else 0


@dataclass(eq=False)
class _HistoryItem:
    """
    What the two History-backed items share: a lazily loaded, cached History
    (`load` is the subclass's loader) and the progress weight derived from it.
    """

    root: Path  # the media directory the manifest(s) describe
    _history: "History | None" = field(default=None, repr=False, init=False)
    _load_failed: bool = field(default=False, repr=False, init=False)

    def _load(self) -> "History":
        raise NotImplementedError

    def load(self) -> "History":
        """The History, cached; raises HistoryError / OSError (and lxml's XMLSyntaxError from a History folder)."""
        if self._history is None:
            self._history = self._load()
        return self._history

    def try_history(self) -> "History | None":
        """
        The loaded History, or None when loading fails (broken chain, malformed
        XML, …) - the verify pass reloads then and reports the real error with
        its pinned code.
        """
        if self._history is None and not self._load_failed:
            try:
                self.load()
            except (ascmhl_history.HistoryError, etree.XMLSyntaxError, OSError):
                self._load_failed = True
        return self._history

    def weight(self) -> int:
        """Progress-bar weight: the recorded bytes of every verifiable file."""
        history = self.try_history()
        return ascmhl_history.history_byte_total(history) if history is not None else 0


@dataclass(eq=False)
class AscmhlHistory(_HistoryItem):
    """
    An ASC MHL History (the ascmhl/ folder with its chain and generation
    manifests); loads itself once, lazily.
    """

    manifests: list[Path] = field(default_factory=list)  # generation files, sorted (latest last)

    @property
    def latest(self) -> Path:
        """
        The latest generation manifest (used as the item's representative file),
        or the ascmhl/ folder itself when no generation file survives.
        """
        return self.manifests[-1] if self.manifests else self.root / ascmhl_history.ASCMHL_FOLDER

    @property
    def label(self) -> str:
        return str(self.root)

    def _load(self) -> "History":
        return ascmhl_history.load_history(self.root)


@dataclass(eq=False)
class StandaloneManifest(_HistoryItem):
    """
    A standalone ASC MHL manifest - a flattened packing list (spec 5.6.7) or a
    manifest created in place without a History - paired with the media
    directory it describes.
    """

    path: Path  # the manifest

    @property
    def label(self) -> str:
        return self.path.name

    def _load(self) -> "History":
        """The manifest as a one-generation History."""
        return ascmhl_history.load_manifest(self.path, self.root)


DiscoveredItem = ClassicManifest | AscmhlHistory | StandaloneManifest


class _Walk(NamedTuple):
    """What one pass over a tree finds (see _walk)."""

    mhl_files: list[Path]  # every .mhl, sorted
    history_folders: list[Path]  # every ascmhl/ folder holding a chain
    directory_files: list[Path]  # every chain and collection file


_DIRECTORY_FILENAMES = frozenset({ascmhl_history.CHAIN_FILENAME, COLLECTION_FILENAME})


def _walk(root: Path, recursive: bool) -> _Walk:
    """
    One pass over `root`: every .mhl file, case-insensitively, skipping macOS
    resource forks (filenames starting with '._'), sorted - plus every ascmhl/
    folder holding a chain file, a recorded History even when its generation
    files are gone, and every chain and collection file. Not `recursive`, the
    pass covers `root` itself and its own ascmhl/ folder only.
    """
    walk = _Walk(mhl_files=[], history_folders=[], directory_files=[])
    for dirpath, dirnames, filenames in os.walk(root):
        here = Path(dirpath)
        if not recursive:
            dirnames[:] = [d for d in dirnames if d == ascmhl_history.ASCMHL_FOLDER] if here == root else []
        if here.name == ascmhl_history.ASCMHL_FOLDER and ascmhl_history.CHAIN_FILENAME in filenames:
            walk.history_folders.append(here)
        walk.mhl_files.extend(here / n for n in filenames if n.lower().endswith(".mhl") and not n.startswith("._"))
        walk.directory_files.extend(here / n for n in filenames if n in _DIRECTORY_FILENAMES)
    walk.mhl_files.sort()
    return walk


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
        return AscmhlHistory(root=mhl_file.parent.parent, manifests=_generation_files(mhl_file.parent) or [mhl_file])
    return ClassicManifest(path=mhl_file)


def is_chain_file(path: Path) -> bool:
    """
    True for an ascmhl/ folder's chain file.
    """
    return path.name == ascmhl_history.CHAIN_FILENAME and path.parent.name == ascmhl_history.ASCMHL_FOLDER


def _history_folder_of(path: Path) -> "Path | None":
    """
    The ascmhl/ folder whose History the named file `path` stands for - its
    chain, or a generation file by header or by the NNNN_* name (so a
    generation too broken to sniff still leads to its History) - else None.
    """
    if is_chain_file(path):
        return path.parent
    if path.parent.name != ascmhl_history.ASCMHL_FOLDER or path.suffix.lower() != ".mhl":
        return None
    if ascmhl_history.GENERATION_RE.match(path.stem) or is_ascmhl_v2(path):
        return path.parent
    return None


def _generation_files(folder: Path) -> list[Path]:
    """
    The generation files of the ascmhl/ folder `folder`, sorted (latest last),
    by the loader's own rule: the NNNN_* naming convention and a v2 header.
    """
    return sorted(
        p
        for p in folder.glob("*.mhl")
        if not p.name.startswith("._") and ascmhl_history.GENERATION_RE.match(p.stem) and is_ascmhl_v2(p)
    )


def _history_item(folder: Path) -> AscmhlHistory:
    """The History whose ascmhl/ folder is `folder`, whatever survives of it."""
    return AscmhlHistory(root=folder.parent, manifests=_generation_files(folder))


def discover(src: Path, *, recursive: bool = False) -> list[DiscoveredItem]:
    """
    Find and classify the manifests at `src` (or `src` itself when it is a file;
    the chain file, like a generation file, stands for its History), sorted by
    path. A directory stands for the manifests whose scope it is and with
    `recursive` for every manifest under it.

    ASC MHL Histories are deduplicated twice over: a History's generations
    verify as one unit, so its ascmhl/ folder contributes a single item however
    many .mhl files it holds - and a History nested inside another discovered
    History's media directory contributes none. Hash records live in the History
    closest to the file and the whole record set is assembled across nested
    Histories (spec 5.3.2/5.3.3), so the outer item already covers the nested
    one; visiting it separately would verify its files twice.

    An ascmhl/ folder holding its chain is a History even with no generation
    file left: the chain lists what should be there, so the loss is verified and
    reported. Named as `src`, an ascmhl/ folder is its History whatever it
    holds; otherwise one with neither chain nor generations records nothing and
    yields no item.
    """
    if src.is_file():
        return [_history_item(src.parent)] if is_chain_file(src) else [classify(src)]
    if not src.is_dir():
        return []
    if src.name == ascmhl_history.ASCMHL_FOLDER:
        return [_history_item(src)]

    walk = _walk(src, recursive)
    items: dict[Path, DiscoveredItem] = {}  # key: classic file path / media directory
    for f in walk.mhl_files:
        if _routes_to_ascmhl(f):
            media_dir = f.parent.parent
            if media_dir not in items:
                items[media_dir] = classify(f)
        else:
            items[f] = ClassicManifest(path=f)
    for folder in walk.history_folders:
        if folder.parent not in items:
            items[folder.parent] = _history_item(folder)

    scopes = [key for key, item in items.items() if isinstance(item, AscmhlHistory)]
    return [
        items[key]
        for key in sorted(items)
        if not (isinstance(items[key], AscmhlHistory) and any(scope in key.parents for scope in scopes))
    ]


def schema_targets(src: Path, *, recursive: bool = False) -> list[Path]:
    """
    The files `mhl xsd` validates, sorted by path: for a History's
    chain or generation file, every file of that ascmhl/ folder; for any other
    file, `src` itself; for a directory, the .mhl, chain and collection files
    directly in it and in its own ascmhl/ folder - with `recursive`, every one
    under it. Each file is still validated on its own, so nothing folds the way
    discover() folds for verify: a nested History's files and a packing list
    outside any ascmhl/ folder are validated like the rest.
    """
    if src.is_file():
        folder = _history_folder_of(src)
        if folder is None:
            return [src]
        src = folder
    if not src.is_dir():
        return []
    walk = _walk(src, recursive)
    return sorted([*walk.mhl_files, *walk.directory_files])


# -----------------------------------------------------------------------------
# Per-manifest status rendering data
# -----------------------------------------------------------------------------
# A verify produces one or more StatusLine values describing what to print:
# which dispatch table, the exit code, the target label, and the lines under
# it, each tagged finding or progress. The orchestrator never prints - it hands
# these to the injected `emit` callback, which the CLI turns into coloured
# terminal output. Emitting per manifest as the loop yields it preserves live
# status streaming; `emit=None` discards (a library caller that only wants the
# ManifestResults).


@dataclass
class StatusLine:
    """
    One per-manifest status to render: a dispatch-table lookup plus the lines
    under it, in order, each tagged finding or progress (verify.RenderedLine)
    so the CLI can route it by kind. `table` maps an exit code to (message
    template, severity).
    """

    table: "dict[int, tuple[str, str]]"
    code: int
    label: str
    lines: "list[RenderedLine]"


def _findings(texts: "Iterable[str]") -> "list[RenderedLine]":
    """
    Plain text lines - a schema report, a hint, a parse error - as
    findings.
    """
    return [RenderedLine(text, finding=True) for text in texts if text]


def _emit(
    emit: "Callable[[StatusLine], None] | None",
    table: "dict[int, tuple[str, str]]",
    code: int,
    label: str,
    lines: "list[RenderedLine]",
) -> None:
    """Hand one per-manifest StatusLine to the sink, if a sink was provided."""
    if emit is not None:
        emit(StatusLine(table, code, label, lines))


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
    ExitCode.MALFORMED_XML: ("🚨 Malformed XML: {target} cannot be parsed.", "warning"),
}
_CLASSICMHL_UNREADABLE_RESULTS: dict[int, tuple[str, str]] = {
    ExitCode.ERROR: ("🚨 MHL verification error: {target}", "warning"),
}

# A standalone ASC MHL manifest. It does not say which media it describes, so a
# walk cannot verify it; `--root` takes the root from the user, and the hint
# says so.
_STANDALONE_ASC_RESULTS: dict[int, tuple[str, str]] = {
    ExitCode.ERROR: ("🚨 Standalone ASC MHL manifest, not verifiable on its own: {target}", "warning"),
}
_STANDALONE_ASC_HINT = "Use: mhl verify <file> --root <root_directory>"

_CLASSICMHL_SCHEMA_RESULTS: dict[int, tuple[str, str]] = {
    ExitCode.OK: ("📝 MHL schema valid: {target}", "success"),
    ExitCode.ERROR: ("🚨 MHL schema check error: {target}", "warning"),
    ExitCode.MALFORMED_XML: ("🚨 Malformed XML: {target} cannot be parsed.", "warning"),
    ExitCode.SCHEMA_NONCOMPLIANT: ("⚠️ Schema non-compliant: {target}", "error"),
}

_ASCMHL_VERIFY_RESULTS: dict[int, tuple[str, str]] = {
    ExitCode.OK: ("✅ ASC MHL verified: {target}", "success"),
    # The engine balked at the target - the notice lines carry the specifics.
    ExitCode.ERROR: ("🚨 ASC MHL verification error: {target}", "warning"),
    ExitCode.MISSING: ("❌ ASC MHL verification failed: {target}", "error"),
    ExitCode.HASH_MISMATCH: ("❌ ASC MHL verification failed: {target}", "error"),
    ExitCode.DIRECTORY_HASH_MISMATCH: ("⚠️ ASC MHL verified, with directory hash mismatches: {target}", "warning"),
    ExitCode.SINGLE_FILE_NOT_FOUND: ("❌ ASC MHL verification failed: {target}", "error"),
    ExitCode.NEW_FILES: ("⚠️ ASC MHL verified, with unknown files: {target}", "warning"),
    ExitCode.NO_HISTORY: ("❌ ASC MHL verification failed: {target}", "error"),
    ExitCode.MODIFIED_MANIFEST: ("❌ ASC MHL verification failed: {target}", "error"),
    ExitCode.NO_CHAIN: ("❌ ASC MHL verification failed: {target}", "error"),
    ExitCode.MISSING_MANIFEST: ("❌ ASC MHL verification failed: {target}", "error"),
    ExitCode.UNCHAINED_MANIFEST: ("❌ ASC MHL verification failed: {target}", "error"),
    ExitCode.MALFORMED_XML: ("🚨 Malformed XML: {target} cannot be parsed.", "warning"),
}

_ASCMHL_SCHEMA_RESULTS: dict[int, tuple[str, str]] = {
    ExitCode.OK: ("📝 ASC MHL schema valid: {target}", "success"),
    ExitCode.ERROR: ("🚨 ASC MHL schema check error: {target}", "warning"),
    ExitCode.SCHEMA_NONCOMPLIANT: (
        "⚠️ ASC MHL schema non-compliant: {target} does not match the ASC MHL schema.",
        "error",
    ),
    ExitCode.MALFORMED_XML: ("🚨 Malformed XML: {target} cannot be parsed.", "warning"),
}

# diff (spec 5.6.3 plus the size check), both dialects: the findings under the
# status line say which files differ and how.
_DIFF_RESULTS: dict[int, tuple[str, str]] = {
    ExitCode.OK: ("✅ No differences: {target}", "success"),
    ExitCode.ERROR: ("🚨 Cannot diff: {target}", "warning"),
    ExitCode.MISSING: ("❌ Differences found: {target}", "error"),
    ExitCode.SIZE_MISMATCH: ("❌ Differences found: {target}", "error"),
    ExitCode.NEW_FILES: ("⚠️ No differences, with unknown files: {target}", "warning"),
    ExitCode.NO_HISTORY: ("❌ Diff failed: {target}", "error"),
    ExitCode.MODIFIED_MANIFEST: ("❌ Diff failed: {target}", "error"),
    ExitCode.NO_CHAIN: ("❌ Diff failed: {target}", "error"),
    ExitCode.MISSING_MANIFEST: ("❌ Diff failed: {target}", "error"),
    ExitCode.UNCHAINED_MANIFEST: ("❌ Diff failed: {target}", "error"),
    ExitCode.MALFORMED_XML: ("🚨 Malformed XML: {target} cannot be parsed.", "warning"),
}
_CLASSIC_DIFF_RESULTS: dict[int, tuple[str, str]] = {
    **_DIFF_RESULTS,
    ExitCode.ERROR: ("🚨 Not an MHL manifest: {target}", "warning"),
}
_STANDALONE_ASC_DIFF_RESULTS: dict[int, tuple[str, str]] = {
    ExitCode.ERROR: ("🚨 Standalone ASC MHL manifest, cannot be diffed on its own: {target}", "warning"),
}
_STANDALONE_ASC_DIFF_HINT = "Use: mhl diff <file> --root <root_directory>"


# -----------------------------------------------------------------------------
# verify_item - per-item dispatch
# -----------------------------------------------------------------------------


def _manifest_result(item: DiscoveredItem, report: VerifyReport, table: "dict[int, tuple[str, str]]") -> ManifestResult:
    """Fold one item's VerifyReport into the report model (entries carried as-is - same type)."""
    if report.code == ExitCode.OK or report.code in WARNINGS:
        mstatus = "ok"
    elif report.entries:
        mstatus = "failed"
    else:
        mstatus = "error"  # manifest-level failure: malformed / integrity gate
    merror = "" if mstatus != "error" else table[report.code][0].format(target=item.label)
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
    selection: "str | list[str] | None" = None,
    emit: "Callable[[StatusLine], None] | None" = None,
    on_bytes: "Callable[[int], None] | None" = None,
    directory_hashes: bool = False,
) -> "tuple[int, ManifestResult | None]":
    """
    Verify one discovered item with the right dialect engine. Read-only: nothing
    is ever written.

    An ASC MHL History is verified as a flatten → Manifest Verify (spec
    5.6.7/5.6.4): the consolidated records are checked in memory, and the
    append duty of a History Verify does not arise. Recording a verification
    as a new generation is `generate`'s job. `selection` picks the recorded
    format(s) to check (None: the single fastest; VERIFY_ALL; or a list of
    names - a file recording none of them fails, never skipped). `emit`, if
    given, receives a StatusLine per manifest for the CLI to render; `on_bytes`
    advances a progress bar as each file is hashed (per chunk, possibly from
    worker threads). `directory_hashes` also compares an ASC MHL item's
    recorded directory hashes (classic MHLs record none). Validating against
    the XSDs is schema_check_file's job, file by file.

    Returns (exit_code, ManifestResult | None). ManifestResult is None when a
    classic item cannot be verified as a manifest at all (unreadable, not one,
    malformed XML, a standalone ASC MHL manifest met in a walk).
    """
    if isinstance(item, AscmhlHistory):
        return _verify_ascmhl_item(item, verbose, selection, emit, on_bytes, directory_hashes)
    if isinstance(item, StandaloneManifest):
        return _verify_standalone_item(item, verbose, selection, emit, on_bytes, directory_hashes)
    return _verify_classic_item(item, verbose, selection, emit, on_bytes)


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
    _emit(emit, table, code, str(path), _findings(lines))
    return code


def _verify_classic_item(
    item: ClassicManifest,
    verbose: bool,
    selection: "str | list[str] | None",
    emit: "Callable[[StatusLine], None] | None",
    on_bytes: "Callable[[int], None] | None",
) -> "tuple[int, ManifestResult | None]":
    """Classic manifest: verify via the shared engine."""
    try:
        report = verify_classic(
            str(item.path),
            algorithm=selection,
            on_progress=on_bytes,
            parsed=item.try_parsed(),
        )
    except classic_verify.AscManifestError:
        _emit(emit, _STANDALONE_ASC_RESULTS, ExitCode.ERROR, item.label, _findings([_STANDALONE_ASC_HINT]))
        return ExitCode.ERROR, None
    except classic_verify.NotManifestError:
        _emit(emit, _CLASSICMHL_RESULTS, ExitCode.ERROR, item.label, [])
        return ExitCode.ERROR, None
    except classic_verify.UnreadableManifestError as exc:
        _emit(emit, _CLASSICMHL_UNREADABLE_RESULTS, ExitCode.ERROR, item.label, _findings([str(exc)]))
        return ExitCode.ERROR, None
    except classic_verify.MalformedManifestError as exc:
        _emit(emit, _CLASSICMHL_RESULTS, ExitCode.MALFORMED_XML, item.label, _findings([exc.reason]))
        return ExitCode.MALFORMED_XML, None
    _emit(emit, _CLASSICMHL_RESULTS, report.code, item.label, render_verify_tagged(report, verbose))
    return report.code, _manifest_result(item, report, _CLASSICMHL_RESULTS)


def _verify_standalone_item(
    item: StandaloneManifest,
    verbose: bool,
    selection: "str | list[str] | None",
    emit: "Callable[[StatusLine], None] | None",
    on_bytes: "Callable[[int], None] | None",
    directory_hashes: bool = False,
) -> "tuple[int, ManifestResult | None]":
    """
    Standalone ASC MHL manifest: a Manifest Verify (spec 5.6.4) of the data
    set under its root. A manifest that cannot be loaded (not an ASC MHL
    manifest, malformed XML, unreadable) is the item's whole result, with the
    loader's message as the notice.
    """
    report = verify_ascmhl(
        item.root,
        selection=selection,
        on_progress=on_bytes,
        history=item.try_history(),
        manifest=item.path,
        directory_hashes=directory_hashes,
    )
    _emit(emit, _ASCMHL_VERIFY_RESULTS, report.code, item.label, render_verify_tagged(report, verbose))
    return report.code, _manifest_result(item, report, _ASCMHL_VERIFY_RESULTS)


def _verify_ascmhl_item(
    item: AscmhlHistory,
    verbose: bool,
    selection: "str | list[str] | None",
    emit: "Callable[[StatusLine], None] | None",
    on_bytes: "Callable[[int], None] | None",
    directory_hashes: bool = False,
) -> "tuple[int, ManifestResult | None]":
    """ASC MHL History: a flatten → Manifest Verify via the shared engine."""
    report = verify_ascmhl(
        item.root,
        selection=selection,
        on_progress=on_bytes,
        history=item.try_history(),
        directory_hashes=directory_hashes,
    )
    _emit(emit, _ASCMHL_VERIFY_RESULTS, report.code, item.label, render_verify_tagged(report, verbose))
    return report.code, _manifest_result(item, report, _ASCMHL_VERIFY_RESULTS)


# What a verify produced away from discovery stands for (mhl_suite.bucket):
# an ASC MHL History, a classic manifest, or a standalone ASC MHL manifest met
# where a classic one was expected - each with its discovered kind's table.
VerifiedKind = Literal["asc", "classic", "standalone"]
_KIND_TABLES: "dict[str, dict[int, tuple[str, str]]]" = {
    "asc": _ASCMHL_VERIFY_RESULTS,
    "classic": _CLASSICMHL_RESULTS,
    "standalone": _STANDALONE_ASC_RESULTS,
}


def verify_status_line(report: VerifyReport, label: str, verbose: bool, kind: VerifiedKind = "asc") -> StatusLine:
    """
    The StatusLine of a verify whose report was produced away from discovery,
    rendered exactly as a discovered item of `kind` is.
    """
    return StatusLine(_KIND_TABLES[kind], report.code, label, render_verify_tagged(report, verbose))


# -----------------------------------------------------------------------------
# diff_item - per-item dispatch
# -----------------------------------------------------------------------------


def diff_item(
    item: DiscoveredItem,
    verbose: bool,
    emit: "Callable[[StatusLine], None] | None" = None,
    exclude_patterns: "Sequence[str]" = (),
) -> int:
    """
    Diff one discovered item (spec 5.6.3 plus the size check) with the right
    dialect engine and emit its StatusLine; returns its exit code. Each item is
    diffed alone: a classic manifest against its own folder, a History against
    its media directory, a standalone ASC MHL manifest against the root it was
    paired with. `exclude_patterns` apply to classic manifests only: an ASC MHL
    manifest records its own ignore patterns.
    """
    if isinstance(item, AscmhlHistory | StandaloneManifest):
        manifest = item.path if isinstance(item, StandaloneManifest) else None
        report = diff_ascmhl(item.root, history=item.try_history(), manifest=manifest)
        _emit(emit, _DIFF_RESULTS, report.code, item.label, render_verify_tagged(report, verbose))
        return report.code
    try:
        report = diff_classic(str(item.path), parsed=item.try_parsed(), exclude_patterns=exclude_patterns)
    except classic_verify.AscManifestError:
        _emit(emit, _STANDALONE_ASC_DIFF_RESULTS, ExitCode.ERROR, item.label, _findings([_STANDALONE_ASC_DIFF_HINT]))
        return ExitCode.ERROR
    except classic_verify.NotManifestError:
        _emit(emit, _CLASSIC_DIFF_RESULTS, ExitCode.ERROR, item.label, [])
        return ExitCode.ERROR
    except classic_verify.UnreadableManifestError as exc:
        _emit(emit, _DIFF_RESULTS, ExitCode.ERROR, item.label, _findings([str(exc)]))
        return ExitCode.ERROR
    except classic_verify.MalformedManifestError as exc:
        _emit(emit, _CLASSIC_DIFF_RESULTS, ExitCode.MALFORMED_XML, item.label, _findings([exc.reason]))
        return ExitCode.MALFORMED_XML
    _emit(emit, _CLASSIC_DIFF_RESULTS, report.code, item.label, render_verify_tagged(report, verbose))
    return report.code
