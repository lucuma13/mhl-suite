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
parse verification consumes. Dialect rule: inside an ascmhl/ folder a file named
as a generation (NNNN_*) is its History's, as the loader takes it; any other
file goes by its header (is_ascmhl_v2 reads only the root start-tag), so a
classic v1 file is not treated as ASC MHL for sitting in a folder named
`ascmhl`.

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
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Literal, NamedTuple, Protocol, TypeVar

from lxml import etree

from mhl_suite import ascmhl_history, classic_verify, xmlutil, xsd_check
from mhl_suite._exit_codes import WARNINGS, ExitCode
from mhl_suite.ascmhl_history import IgnoreMatcher, collect_recorded, verify_ascmhl
from mhl_suite.ascmhl_ops import COLLECTION_FILENAME, diff_ascmhl
from mhl_suite.classic_verify import diff_classic, verify_classic
from mhl_suite.errors import MhlError
from mhl_suite.ignorelist import is_os_junk
from mhl_suite.osutils import relative_posix, unreadable_message
from mhl_suite.report import ManifestResult
from mhl_suite.subset import Subset, SubsetError
from mhl_suite.verify import RenderedLine, VerifyReport, render_diff_tagged, render_verify_tagged

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Iterator, Sequence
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
        """The History, cached; raises HistoryError."""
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
            except ascmhl_history.HistoryError:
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


@dataclass(eq=False)
class UnreadableDirectory:
    """
    A directory the search could not list: the MHLs it may hold were not found.
    """

    path: Path
    error: OSError

    @property
    def label(self) -> str:
        return str(self.path)

    @property
    def reason(self) -> str:
        return unreadable_message(self.path, self.error)

    def weight(self) -> int:
        return 0


Found = DiscoveredItem | UnreadableDirectory  # what a search returns

_T = TypeVar("_T")


def all_readable(found: "Iterable[_T | UnreadableDirectory]") -> "list[_T]":
    """
    `found` when the search listed every directory, for a caller that cannot go
    on without one: the first it could not list is an MhlError (1).
    """
    kept: list[_T] = []
    for item in found:
        if isinstance(item, UnreadableDirectory):
            raise MhlError(
                f"cannot be read: {item.error.strerror or item.error}", subject=item.path, code=ExitCode.ERROR
            ) from item.error
        kept.append(item)
    return kept


class _Walk(NamedTuple):
    """What one pass over a tree finds (see _walk)."""

    mhl_files: list[Path]  # every .mhl, sorted
    history_folders: list[Path]  # every ascmhl/ folder holding a chain
    directory_files: list[Path]  # every chain and collection file
    unreadable: list[UnreadableDirectory]  # every directory that could not be listed


_DIRECTORY_FILENAMES = frozenset({ascmhl_history.CHAIN_FILENAME, COLLECTION_FILENAME})


def _walk(root: Path, recursive: bool) -> _Walk:
    """
    One pass over `root`: every .mhl file, case-insensitively, skipping macOS
    resource forks (filenames starting with '._'), sorted - plus every ascmhl/
    folder holding a chain file, a recorded History even when its generation
    files are gone, and every chain and collection file. Not `recursive`, the
    pass covers `root` itself and its own ascmhl/ folder only. os.walk passes
    over a directory it cannot list; `unreadable` keeps each one.
    """
    walk = _Walk(mhl_files=[], history_folders=[], directory_files=[], unreadable=[])

    def unreadable(error: OSError) -> None:
        walk.unreadable.append(UnreadableDirectory(Path(error.filename), error))

    for dirpath, dirnames, filenames in os.walk(root, onerror=unreadable):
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
    """
    Dialect decision for one file. In an ascmhl/ folder a file named as a
    generation is its History's, as the loader takes it; any other goes by its
    header.
    """
    if mhl_file.parent.name != ascmhl_history.ASCMHL_FOLDER:
        return False
    return ascmhl_history.GENERATION_RE.match(mhl_file.stem) is not None or is_ascmhl_v2(mhl_file)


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


_FOLDED = (AscmhlHistory, UnreadableDirectory)  # what a discovered History's media directory takes in


def discover(src: Path, *, recursive: bool = False) -> list[Found]:
    """
    Find and classify the manifests at `src` (or `src` itself when it is a file;
    the chain file, like a generation file, stands for its History), sorted by
    path. A directory stands for the manifests whose scope it is and with
    `recursive` for every manifest under it.

    A directory that cannot be listed is an item too, in path order with the
    manifests: what it holds was not found, and the caller says so. One inside a
    discovered History's media directory is left to that History, which reports
    it.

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
    # key: classic file path / media directory / unreadable directory
    items: dict[Path, Found] = {}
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
    for directory in walk.unreadable:
        items[directory.path] = directory

    scopes = [key for key, item in items.items() if isinstance(item, AscmhlHistory)]
    return [
        items[key]
        for key in sorted(items)
        if not (isinstance(items[key], _FOLDED) and any(scope in key.parents for scope in scopes))
    ]


def schema_targets(src: Path, *, recursive: bool = False) -> "list[Path | UnreadableDirectory]":
    """
    The files `mhl xsd` validates, sorted by path: for a History's
    chain or generation file, every file of that ascmhl/ folder; for any other
    file, `src` itself; for a directory, the .mhl, chain and collection files
    directly in it and in its own ascmhl/ folder - with `recursive`, every one
    under it. Each file is still validated on its own, so nothing folds the way
    discover() folds for verify: a nested History's files and a packing list
    outside any ascmhl/ folder are validated like the rest, and every directory
    that cannot be listed comes back in its place.
    """
    if src.is_file():
        folder = _history_folder_of(src)
        if folder is None:
            return [src]
        src = folder
    if not src.is_dir():
        return []
    walk = _walk(src, recursive)
    return sorted(
        [*walk.mhl_files, *walk.directory_files, *walk.unreadable],
        key=lambda target: target.path if isinstance(target, UnreadableDirectory) else target,
    )


# -----------------------------------------------------------------------------
# Inferring the MHLs of a subset
# -----------------------------------------------------------------------------
# `--subset` names ordinary paths. Without a PATH each path's MHL is found by
# walking up from it: for verify, the closest level holding an MHL that records
# the path
# - a History through its assembled records, nested Histories folded, a classic
# manifest through its own - with every recording MHL at that level taken; for
# generate and flatten, the closest History whose folder holds the path. A
# standalone manifest (a packing list) has no fixed relation to its folder and
# is never inferred: it is named, with --root. With a PATH there is no walk: it
# names the MHL (for verify, the level whose recording MHLs are taken,
# subset_groups_at) and every path must lie inside it.
#
# Where the levels are is the SubsetLevels seam: the disk, or - for a bucket run
# (mhl_suite.bucket) - a bucket's prefixes, their manifests mirrored into
# directories the inference reads as it reads a drive.


class SubsetLevels(Protocol):
    """
    Where a subset path's MHLs are looked for. `locate` is the absolute path
    the walk up starts from for a typed value; `levels` the directories an MHL
    recording that path may sit in, closest first; `mhls_at` the History rooted
    at a level and the classic manifests directly in it.
    """

    def locate(self, typed: str) -> str: ...

    def levels(self, absolute: str) -> "Iterator[str]": ...

    def mhls_at(self, level: str) -> "list[DiscoveredItem]": ...


class DiskLevels:
    """The disk: ordinary paths, their directories up to the filesystem root."""

    def locate(self, typed: str) -> str:
        return os.path.abspath(typed)

    def levels(self, absolute: str) -> "Iterator[str]":
        """
        The directories an MHL recording `absolute` may sit in, closest first.
        """
        current = absolute if os.path.isdir(absolute) and not os.path.islink(absolute) else os.path.dirname(absolute)
        while True:
            yield current
            parent = os.path.dirname(current)
            if parent == current:
                return
            current = parent

    def mhls_at(self, level: str) -> "list[DiscoveredItem]":
        """
        The History rooted at `level` and the classic manifests directly in it.
        """
        items: list[DiscoveredItem] = []
        folder = Path(level) / ascmhl_history.ASCMHL_FOLDER
        if folder.is_dir():
            items.append(_history_item(folder))
        items.extend(ClassicManifest(path=Path(level) / name) for name in classic_mhls_in(level))
        return items


@dataclass
class SubsetTarget:
    """One MHL a subset run covers, and the subset of its data set."""

    item: DiscoveredItem
    subset: "Subset | None"


def infer_subset_targets(paths: "Sequence[str]", *, histories_only: bool = False) -> list[SubsetTarget]:
    """
    The MHLs the ordinary paths `paths` (absolute, or relative to the current
    directory) select, each with the subset of its data set, in path order. With
    `histories_only` (generate, flatten) each path's MHL is the closest History
    whose folder holds it; otherwise (verify) the closest level above it holding
    an MHL that records it, every recording MHL there taken, and - when none
    records it - the closest History whose folder holds it, which reports it as
    unknown or refuses it. Paths of one MHL form one target; Histories nested in
    another target's History merge into it, so one run covers them from the
    outermost. SubsetError (2) for a path with no MHL above it.
    """
    groups = infer_subset_groups(paths, histories_only=histories_only)
    return [SubsetTarget(item, Subset.parse(typed_paths, item_root(item))) for item, typed_paths in groups]


def infer_subset_groups(
    paths: "Sequence[str]", *, histories_only: bool = False, levels: "SubsetLevels | None" = None
) -> "list[tuple[DiscoveredItem, list[str]]]":
    """
    infer_subset_targets' grouping before the subsets are parsed: each MHL with
    the typed values that selected it, in path order - over `levels`, the disk
    when None.
    """
    levels = levels or DiskLevels()
    inference = _SubsetInference(levels)
    groups: dict[tuple[str, Path], tuple[DiscoveredItem, list[str]]] = {}
    for typed in paths:
        if not typed:
            raise SubsetError("a subset path cannot be empty")
        absolute = levels.locate(typed)
        items = inference.histories_holding(absolute, typed) if histories_only else inference.recording(absolute, typed)
        for item in items:
            key = ("asc", item.root) if isinstance(item, AscmhlHistory) else ("classic", item.path)
            groups.setdefault(key, (item, []))[1].append(typed)
    return _merge_nested(sorted(groups.values(), key=lambda pair: item_root(pair[0]).parts))


def subset_groups_at(
    located: "Sequence[tuple[str, str]]", level: str, items: "Sequence[DiscoveredItem]", named: str
) -> "list[tuple[DiscoveredItem, list[str]]]":
    """
    verify's rule when PATH names where to look instead of walking up: of the
    MHLs `items` at `level`, every one recording each of `located` - (absolute,
    typed) pairs, all inside `level` - else the History among them, which
    reports the path as unknown or refuses it. Each MHL with the typed values
    that selected it, in path order. SubsetError (2) for a path none of them
    records when there is no History, naming `named` (PATH as typed).
    """
    inference = _SubsetInference(_OneLevel(level, items))
    groups: dict[tuple[str, Path], tuple[DiscoveredItem, list[str]]] = {}
    for absolute, typed in located:
        for item in inference.recording(absolute, typed, none=f"is not recorded in '{named}'"):
            key = ("asc", item.root) if isinstance(item, AscmhlHistory) else ("classic", item.path)
            groups.setdefault(key, (item, []))[1].append(typed)
    return list(groups.values())


class _OneLevel:
    """SubsetLevels of a named PATH: that one level, holding the MHLs given."""

    def __init__(self, level: str, items: "Sequence[DiscoveredItem]") -> None:
        self._level = level
        self._items = list(items)

    def locate(self, typed: str) -> str:
        return os.path.abspath(typed)

    def levels(self, absolute: str) -> "Iterator[str]":
        yield self._level

    def mhls_at(self, level: str) -> "list[DiscoveredItem]":
        return self._items


def _merge_nested(groups: "list[tuple[DiscoveredItem, list[str]]]") -> "list[tuple[DiscoveredItem, list[str]]]":
    """
    `groups` with every History nested in an earlier group's History folded into
    it - that History assembles the nested one's records (spec 5.3.2/5.3.3) and
    a generate refreshes the parent's reference - unless the outer one ignores
    the nested root, which leaves it out.
    """
    kept: list[tuple[DiscoveredItem, list[str]]] = []
    for item, typed_paths in groups:
        outer = None
        if isinstance(item, AscmhlHistory):
            outer = next(
                (
                    pair
                    for pair in kept
                    if isinstance(pair[0], AscmhlHistory)
                    and pair[0].root in item.root.parents
                    and _folds(pair[0], item.root)
                ),
                None,
            )
        if outer is None:
            kept.append((item, typed_paths))
        else:
            outer[1].extend(typed_paths)
    return kept


def _folds(outer: AscmhlHistory, nested_root: Path) -> bool:
    """
    Whether `outer`'s History assembles the records of the History rooted at
    `nested_root`.
    """
    history = outer.try_history()
    if history is None:
        return False  # unreadable: it reports itself, the nested one runs on its own
    rel = relative_posix(os.fspath(nested_root), os.fspath(outer.root))
    matcher = IgnoreMatcher(history)
    return not any(matcher.match_file(d + "/") for d in (rel, *_ancestor_dirs(rel)) if d)


def _ancestor_dirs(rel: str) -> "Iterator[str]":
    while rel:
        rel = rel.rpartition("/")[0]
        yield rel


class _SubsetInference:
    """One inference pass over `levels`."""

    def __init__(self, levels: SubsetLevels) -> None:
        self._levels = levels
        self._items: dict[str, list[DiscoveredItem]] = {}
        self._recorded: dict[int, tuple[set[str], set[str]] | None] = {}

    def recording(
        self, absolute: str, typed: str, none: str = "is recorded in no MHL above it"
    ) -> list[DiscoveredItem]:
        """
        verify's rule: the closest level's recording MHLs, else the closest
        History holding the path; SubsetError `none` when there is neither.
        """
        for level in self._levels.levels(absolute):
            found = [item for item in self._mhls_at(level) if self._records(item, absolute)]
            if found:
                return found
        holding = self._closest_history(absolute)
        if holding is None:
            raise SubsetError(none, subject=typed)
        return [holding]

    def histories_holding(self, absolute: str, typed: str) -> list[DiscoveredItem]:
        """
        generate's and flatten's rule: the closest History whose folder holds
        the path.
        """
        holding = self._closest_history(absolute)
        if holding is None:
            raise SubsetError(
                "has no ASC MHL history above it",
                subject=typed,
                hint="A first generation records every file (spec 5.6.2): mhl generate <directory>",
            )
        return [holding]

    def _closest_history(self, absolute: str) -> "AscmhlHistory | None":
        for level in self._levels.levels(absolute):
            history = next((i for i in self._mhls_at(level) if isinstance(i, AscmhlHistory)), None)
            if history is not None:
                return history
        return None

    def _mhls_at(self, level: str) -> list[DiscoveredItem]:
        items = self._items.get(level)
        if items is None:
            items = self._items[level] = self._levels.mhls_at(level)
        return items

    def _records(self, item: DiscoveredItem, absolute: str) -> bool:
        """
        Whether `item` records `absolute` - the path, or something beneath it -
        byte-exact or by NFC identity. A History that cannot be loaded counts:
        its folder marks its scope, and verify reports what is wrong with it.
        """
        recorded = self._recorded_identities(item)
        if recorded is None:
            return True
        rel = relative_posix(absolute, os.fspath(item_root(item)))
        key = unicodedata.normalize("NFC", "" if rel == "." else rel)
        paths, leads = recorded
        return key in paths or key in leads

    def _recorded_identities(self, item: DiscoveredItem) -> "tuple[set[str], set[str]] | None":
        """
        The NFC identities of `item`'s recorded paths and of the directories
        above them; None when it cannot be read.
        """
        if id(item) not in self._recorded:
            if isinstance(item, ClassicManifest):
                parsed = item.try_parsed()
                recorded = None if parsed is None else [r.path for r in parsed.records]
            else:
                history = item.try_history()
                recorded = (
                    None if history is None else [r.path for r in collect_recorded(history, IgnoreMatcher(history))]
                )
            identities = None
            if recorded is not None:
                paths = {unicodedata.normalize("NFC", p) for p in recorded}
                identities = (paths, {a for p in paths for a in _ancestor_dirs(p)})
            self._recorded[id(item)] = identities
        return self._recorded[id(item)]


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
    findings, printed as they are.
    """
    return [RenderedLine(text, finding=True, verbatim=True) for text in texts if text]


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
    ExitCode.SCHEMA_NONCOMPLIANT: ("⚠️  Schema non-compliant: {target}", "error"),
}

_ASCMHL_VERIFY_RESULTS: dict[int, tuple[str, str]] = {
    ExitCode.OK: ("✅ ASC MHL verified: {target}", "success"),
    # The engine balked at the target - the notice lines carry the specifics.
    ExitCode.ERROR: ("🚨 ASC MHL verification error: {target}", "warning"),
    ExitCode.MISSING: ("❌ ASC MHL verification failed: {target}", "error"),
    ExitCode.HASH_MISMATCH: ("❌ ASC MHL verification failed: {target}", "error"),
    ExitCode.DIRECTORY_HASH_MISMATCH: ("⚠️  ASC MHL verified, with directory hash mismatches: {target}", "warning"),
    ExitCode.SINGLE_FILE_NOT_FOUND: ("❌ ASC MHL verification failed: {target}", "error"),
    ExitCode.NEW_FILES: ("⚠️  ASC MHL verified, with unknown files: {target}", "warning"),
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
        "⚠️  ASC MHL schema non-compliant: {target} does not match the ASC MHL schema.",
        "error",
    ),
    ExitCode.MALFORMED_XML: ("🚨 Malformed XML: {target} cannot be parsed.", "warning"),
}

_UNREADABLE_RESULTS: dict[int, tuple[str, str]] = {
    ExitCode.ERROR: ("🚨 Unreadable directory: {target}", "warning"),
}

_DIFF_RESULTS: dict[int, tuple[str, str]] = {
    ExitCode.OK: ("✅ No differences: {target}", "success"),
    ExitCode.ERROR: ("🚨 Cannot diff: {target}", "warning"),
    ExitCode.MISSING: ("❌ Differences found: {target}", "error"),
    ExitCode.SIZE_MISMATCH: ("❌ Differences found: {target}", "error"),
    ExitCode.NEW_FILES: ("⚠️  No differences, with unknown files: {target}", "warning"),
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
        subset=report.subset,
    )


def _target(label: str, report: VerifyReport) -> str:
    """
    What a status line names: the item, and for a subset run how many of its
    recorded files the subset covered.
    """
    scope = report.subset
    if scope is None:
        return label
    return f"{label} ({scope.label})"


def report_unreadable(item: UnreadableDirectory, emit: "Callable[[StatusLine], None] | None" = None) -> int:
    """Emit the StatusLine of an unreadable directory; returns its code."""
    _emit(emit, _UNREADABLE_RESULTS, ExitCode.ERROR, item.label, _findings([item.reason]))
    return ExitCode.ERROR


def verify_item(
    item: Found,
    verbose: bool,
    selection: "str | list[str] | None" = None,
    emit: "Callable[[StatusLine], None] | None" = None,
    on_bytes: "Callable[[int], None] | None" = None,
    directory_hashes: bool = False,
    subset: "Subset | None" = None,
    on_total: "Callable[[int], None] | None" = None,
) -> "tuple[int, ManifestResult | None]":
    """
    Verify one discovered item with the right dialect engine. Read-only: nothing
    is ever written.

    An ASC MHL History is verified as a flatten → Manifest Verify (spec
    5.6.7/5.6.4): the consolidated records are checked in memory, and the append
    duty of a History Verify does not arise. Recording a verification as a new
    generation is `generate`'s job. `selection` picks the recorded format(s) to
    check (None: the single fastest; VERIFY_ALL; or a list of names - a file
    recording none of them fails, never skipped). `emit`, if given, receives a
    StatusLine per manifest for the CLI to render; `on_bytes` advances a
    progress bar as each file is hashed (per chunk, possibly from worker
    threads). `directory_hashes` also compares an ASC MHL item's recorded
    directory hashes (classic MHLs record none). Validating against the XSDs is
    schema_check_file's job, file by file.

    `subset` narrows the verify to a select subset of the item's data set (spec
    5.6.4), paths relative to the item's root; a subset path that matches
    nothing raises SubsetError before any byte is read. `on_total`, if given,
    receives the byte volume about to be hashed, once the engine's checks have
    passed.

    Returns (exit_code, ManifestResult | None). ManifestResult is None when a
    classic item cannot be verified as a manifest at all (unreadable, not one,
    malformed XML, a standalone ASC MHL manifest met in a walk). An unreadable
    directory is 1, with a result that says so.
    """
    if isinstance(item, UnreadableDirectory):
        reason = str(item.error.strerror or item.error)
        return report_unreadable(item, emit), ManifestResult(item.path, "unreadable", reason)
    if isinstance(item, AscmhlHistory):
        return _verify_ascmhl_item(item, verbose, selection, emit, on_bytes, directory_hashes, subset, on_total)
    if isinstance(item, StandaloneManifest):
        return _verify_standalone_item(item, verbose, selection, emit, on_bytes, directory_hashes, subset, on_total)
    return _verify_classic_item(item, verbose, selection, emit, on_bytes, subset, on_total)


def item_root(item: DiscoveredItem) -> Path:
    """
    The media directory an item's records are relative to: what a subset of it
    is relative to.
    """
    return item.path.parent if isinstance(item, ClassicManifest) else item.root


def schema_check_file(path: Path, emit: "Callable[[StatusLine], None] | None", *, label: "str | None" = None) -> int:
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
    _emit(emit, table, code, label if label is not None else str(path), _findings(lines))
    return code


def _verify_classic_item(
    item: ClassicManifest,
    verbose: bool,
    selection: "str | list[str] | None",
    emit: "Callable[[StatusLine], None] | None",
    on_bytes: "Callable[[int], None] | None",
    subset: "Subset | None" = None,
    on_total: "Callable[[int], None] | None" = None,
) -> "tuple[int, ManifestResult | None]":
    """Classic manifest: verify via the shared engine."""
    try:
        report = verify_classic(
            str(item.path),
            algorithm=selection,
            on_progress=on_bytes,
            parsed=item.try_parsed(),
            subset=subset,
            on_total=on_total,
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
    _emit(emit, _CLASSICMHL_RESULTS, report.code, _target(item.label, report), render_verify_tagged(report, verbose))
    return report.code, _manifest_result(item, report, _CLASSICMHL_RESULTS)


def _verify_standalone_item(
    item: StandaloneManifest,
    verbose: bool,
    selection: "str | list[str] | None",
    emit: "Callable[[StatusLine], None] | None",
    on_bytes: "Callable[[int], None] | None",
    directory_hashes: bool = False,
    subset: "Subset | None" = None,
    on_total: "Callable[[int], None] | None" = None,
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
        subset=subset,
        on_total=on_total,
    )
    _emit(emit, _ASCMHL_VERIFY_RESULTS, report.code, _target(item.label, report), render_verify_tagged(report, verbose))
    return report.code, _manifest_result(item, report, _ASCMHL_VERIFY_RESULTS)


def _verify_ascmhl_item(
    item: AscmhlHistory,
    verbose: bool,
    selection: "str | list[str] | None",
    emit: "Callable[[StatusLine], None] | None",
    on_bytes: "Callable[[int], None] | None",
    directory_hashes: bool = False,
    subset: "Subset | None" = None,
    on_total: "Callable[[int], None] | None" = None,
) -> "tuple[int, ManifestResult | None]":
    """ASC MHL History: a flatten → Manifest Verify via the shared engine."""
    report = verify_ascmhl(
        item.root,
        selection=selection,
        on_progress=on_bytes,
        history=item.try_history(),
        directory_hashes=directory_hashes,
        subset=subset,
        on_total=on_total,
    )
    _emit(emit, _ASCMHL_VERIFY_RESULTS, report.code, _target(item.label, report), render_verify_tagged(report, verbose))
    return report.code, _manifest_result(item, report, _ASCMHL_VERIFY_RESULTS)


# What a verify or diff produced away from discovery stands for
# (mhl_suite.bucket): an ASC MHL History, a classic manifest, or a standalone
# ASC MHL manifest met where a classic one was expected - each with its
# discovered kind's table.
VerifiedKind = Literal["asc", "classic", "standalone"]
_KIND_TABLES: "dict[str, dict[int, tuple[str, str]]]" = {
    "asc": _ASCMHL_VERIFY_RESULTS,
    "classic": _CLASSICMHL_RESULTS,
    "standalone": _STANDALONE_ASC_RESULTS,
}
_DIFF_KIND_TABLES: "dict[str, dict[int, tuple[str, str]]]" = {
    "asc": _DIFF_RESULTS,
    "classic": _CLASSIC_DIFF_RESULTS,
    "standalone": _STANDALONE_ASC_DIFF_RESULTS,
}


def verify_status_line(report: VerifyReport, label: str, verbose: bool, kind: VerifiedKind = "asc") -> StatusLine:
    """
    The StatusLine of a verify whose report was produced away from discovery,
    rendered exactly as a discovered item of `kind` is.
    """
    return StatusLine(_KIND_TABLES[kind], report.code, _target(label, report), render_verify_tagged(report, verbose))


def diff_status_line(report: VerifyReport, label: str, verbose: bool, kind: VerifiedKind = "asc") -> StatusLine:
    """
    The StatusLine of a diff whose report was produced away from discovery,
    rendered exactly as a discovered item of `kind` is.
    """
    return StatusLine(_DIFF_KIND_TABLES[kind], report.code, label, render_diff_tagged(report, verbose))


# -----------------------------------------------------------------------------
# diff_item - per-item dispatch
# -----------------------------------------------------------------------------


def diff_item(
    item: Found,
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
    manifest records its own ignore patterns. An unreadable directory is 1.
    """
    if isinstance(item, UnreadableDirectory):
        return report_unreadable(item, emit)
    if isinstance(item, AscmhlHistory | StandaloneManifest):
        manifest = item.path if isinstance(item, StandaloneManifest) else None
        report = diff_ascmhl(item.root, history=item.try_history(), manifest=manifest)
        _emit(emit, _DIFF_RESULTS, report.code, item.label, render_diff_tagged(report, verbose))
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
    _emit(emit, _CLASSIC_DIFF_RESULTS, report.code, item.label, render_diff_tagged(report, verbose))
    return report.code
