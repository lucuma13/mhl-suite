"""
ASC MHL history reading: the native loader, the history model, and read-only
verification. Everything here only ever *reads* a History - the manifest writers
and the generation-appending engine live in mhl_suite.ascmhl_generate, the
remaining operations in mhl_suite.ascmhl_ops.

The suite owns the parsing end-to-end: load_history() reads a media directory's
`ascmhl/` folder - validating the chain file (each generation manifest's
recorded hash is recomputed - the history integrity gate of spec 5.4), parsing
every generation manifest, and descending into nested child histories;
load_history_from() runs the same gate over manifests already in memory (a
bucket's, mirrored as bytes) - and verify_ascmhl() reduces the loaded history to
the shared engine's FileRecords (original-generation hash and size per file,
`previousPath` renames resolved, ignore patterns applied) plus the ASC-only
policy the engine doesn't know about: new-file detection and the exit-code
precedence.

The ASC MHL specification (v1.0) is the authority for what verifying means here,
notably:
  * previousPath chains are resolved across any number of generations - files
    renamed "throughout the lifecycle" stay verifiable (5.3.3).
  * A hash entry labeled `original` or `verified` can vouch for a file; `failed`
    and unlabeled entries cannot (5.6.4).
  * A recorded file whose entries are all unusable is an unsuccessful
    verification, never an "unknown file".
  * Every history's recorded ignore patterns govern its own subtree, and the
    mandatory default set always applies (5.6.1.2).
  * A verify may cover a select subset: the files it covers, with missing and
    unknown files judged within it (5.6.4).

Where the spec is silent, behaviour stays interoperable with the reference
`ascmhl` tool: generation-file discovery, traversal/report order, and the
10/11/20/21/30-33 exit codes. The test suite pins both - spec conformance on
hand-written histories, interop on histories written by the reference library (a
dev dependency only). Never prints, never exits.
"""

import contextlib
import io
import os
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

import pathspec
from lxml import etree
from pathspec.patterns.gitignore.spec import GitIgnoreSpecPattern

from mhl_suite import hashing
from mhl_suite import verify as verify_core
from mhl_suite._exit_codes import ExitCode
from mhl_suite.algorithms import ASC_FORMATS, asc_check
from mhl_suite.ascmhl_dircheck import verify_directories
from mhl_suite.errors import MhlError
from mhl_suite.osutils import resolve_on_disk, unreadable_message, walk_tree
from mhl_suite.record import HashEntry, MediaRecord
from mhl_suite.sorting import sort_key
from mhl_suite.subset import NO_WHOLE_DIRECTORY_NOTICE
from mhl_suite.verify import (
    DiskIndex,
    FileRecord,
    Status,
    SubsetScope,
    VerifyEntry,
    VerifyReport,
    unusable_hash_entry,
)
from mhl_suite.xmlutil import is_asc_root, localname, release_processed, root_element

if TYPE_CHECKING:
    from collections.abc import Callable, Generator, Iterable, Iterator, Mapping
    from contextlib import AbstractContextManager
    from typing import BinaryIO

    from mhl_suite.hashing import Hasher
    from mhl_suite.osutils import TreeWalk
    from mhl_suite.subset import Subset
    from mhl_suite.verify import Digests

ASCMHL_FOLDER = "ascmhl"
CHAIN_FILENAME = "ascmhl_chain.xml"

# Generation manifest naming convention: 0001_name_date.mhl (the leading
# sequence number is what matters; ._ AppleDouble copies are skipped). Public:
# discovery applies the same rule when collecting a History's generations.
GENERATION_RE = re.compile(r"^(\d{4,})(?:_(.+))?$")

# The ASC MHL default ignore set is mandated by the specification to always
# apply - .DS_Store files and the ascmhl folders themselves mutate as a
# history is appended, so no records for them can exist and they must never be
# flagged as new.
DEFAULT_IGNORE_PATTERNS = (".DS_Store", "ascmhl", "ascmhl/")


def merged_ignore_patterns(*groups: "Iterable[str]") -> list[str]:
    """
    One ignore list from `groups` in order, de-duplicated, with the mandatory
    defaults always present - the list every generation the suite writes
    records, and every matcher applies.
    """
    return list(dict.fromkeys([*(p for group in groups for p in group), *DEFAULT_IGNORE_PATTERNS]))


def scope_path(prefix: str, rel: str) -> str:
    """Join a history's media-directory-relative prefix ('' at the root) and a history-relative posix path."""
    if not rel:
        return prefix
    return f"{prefix}/{rel}" if prefix else rel


# -----------------------------------------------------------------------------
# History-integrity errors (the 3x exit codes)
# -----------------------------------------------------------------------------


class HistoryError(MhlError):
    """A structural problem with the ASC MHL history itself; `code` is the pinned 3x exit code."""

    code = ExitCode.ERROR


class NoHistoryError(HistoryError):
    code = ExitCode.NO_HISTORY

    def __init__(self, path: "str | Path") -> None:
        super().__init__("has no ASC MHL history", subject=path)


class NoChainError(HistoryError):
    code = ExitCode.NO_CHAIN

    def __init__(self, folder: "str | Path") -> None:
        super().__init__("has no chain file", subject=folder)


class ModifiedManifestError(HistoryError):
    code = ExitCode.MODIFIED_MANIFEST

    def __init__(self, path: "str | Path") -> None:
        super().__init__("was modified after the chain recorded it", subject=path)


class MissingManifestError(HistoryError):
    code = ExitCode.MISSING_MANIFEST

    def __init__(self, path: "str | Path") -> None:
        super().__init__("is recorded in the chain but missing", subject=path)


class NotAscManifestError(HistoryError):
    """A file offered as a standalone ASC MHL manifest that is not one (wrong
    root, or a classic MHL)."""

    def __init__(self, path: "str | Path") -> None:
        super().__init__("is not an ASC MHL manifest", subject=path)


class MalformedHistoryError(HistoryError):
    """A file of the history - a generation manifest or the chain - is not well-formed XML."""

    code = ExitCode.MALFORMED_XML

    def __init__(self, path: "str | Path", reason: str) -> None:
        super().__init__(f"is not well-formed XML: {reason}", subject=path)
        self.reason = reason


class UnchainedManifestError(HistoryError):
    code = ExitCode.UNCHAINED_MANIFEST

    def __init__(self, path: "str | Path") -> None:
        super().__init__("is not recorded in the chain", subject=path)


# -----------------------------------------------------------------------------
# History model
# -----------------------------------------------------------------------------


# HashEntry and MediaRecord - the record IR every reader and writer exchanges -
# live in mhl_suite.record; the loader reads <hash>/<directoryhash> into them.


@dataclass
class Generation:
    """One parsed generation manifest (a NNNN_*.mhl file)."""

    number: int
    file_path: Path
    records: list[MediaRecord]
    ignore_patterns: list[str]  # recorded <ignore> patterns (may be empty)
    # Lookup by current name only, and by current-or-previous name - the two
    # queries rename resolution needs (first record in document order wins).
    by_path: dict[str, MediaRecord] = field(default_factory=dict)
    by_any_path: dict[str, MediaRecord] = field(default_factory=dict)
    root_hash: "tuple[list[HashEntry], list[HashEntry]] | None" = None

    def __post_init__(self) -> None:
        for rec in self.records:
            self.by_path.setdefault(rec.path, rec)
            if rec.previous_path is not None:
                self.by_any_path.setdefault(rec.previous_path, rec)
            self.by_any_path.setdefault(rec.path, rec)


@dataclass
class History:
    """
    A loaded ASC MHL History: its generations plus nested child histories.
    `root` is the media directory the manifests describe - absolute from
    load_history, relative to the mapping's root from load_history_from.
    """

    root: Path
    generations: list[Generation]
    children: "list[History]" = field(default_factory=list)
    chain: "list[tuple[str, str, str]]" = field(default_factory=list)

    def walk(self) -> "Iterator[tuple[str, History]]":
        """Yield (posix path prefix relative to this root, history) for self and every descendant."""
        yield "", self
        for child in self.children:
            prefix = child.root.relative_to(self.root).as_posix()
            for sub_prefix, sub in child.walk():
                yield scope_path(prefix, sub_prefix), sub

    def latest_ignore_patterns(self) -> list[str]:
        """The ignore patterns of the latest generation (empty when none were recorded)."""
        return self.generations[-1].ignore_patterns if self.generations else []


# -----------------------------------------------------------------------------
# Parsing
# -----------------------------------------------------------------------------


def _hash_entries(container: "etree._Element") -> "list[HashEntry]":
    """The recognised hash-format children of `container`, in document order."""
    entries: list[HashEntry] = []
    for child in container:
        name = localname(child.tag)
        if name in ASC_FORMATS and child.text:
            entries.append(HashEntry(name, child.text.strip(), child.get("action"), child.get("hashdate")))
    return entries


def _parse_media_element(element: "etree._Element", *, is_directory: bool) -> "MediaRecord | None":
    """
    Reduce one <hash> / <directoryhash> element to a MediaRecord (None without a
    <path>). Only direct children are read - a <metadata> block may contain
    arbitrary XML, including elements that happen to share hash-format names. A
    <directoryhash>'s content/structure entries are not verifiable file content;
    they are kept for record copying (rename, roothash reuse).
    """
    record = MediaRecord(path="", is_directory=is_directory)
    for child in element:
        name = localname(child.tag)
        if name == "path" and not record.path:
            if child.text:
                record.path = child.text.strip()
            size_text = (child.get("size") or "").strip()
            if size_text.isdecimal():
                record.size = int(size_text)
            record.creation_date = child.get("creationdate")
            record.last_modification_date = child.get("lastmodificationdate")
        elif name == "previousPath" and child.text:
            record.previous_path = child.text.strip()
        elif not is_directory and name in ASC_FORMATS and child.text:
            record.entries.append(HashEntry(name, child.text.strip(), child.get("action"), child.get("hashdate")))
        elif is_directory and name == "content":
            record.dir_content = _hash_entries(child)
        elif is_directory and name == "structure":
            record.dir_structure = _hash_entries(child)
    return record if record.path else None


def parse_generation_manifest(file_path: Path, number: int) -> Generation:
    """
    Parse one generation manifest (streaming iterparse) into a Generation:
    file and directory records with sizes/renames/hash entries, plus the
    recorded ignore patterns. The <roothash> block inside <processinfo>
    describes the root directory, not a file, and carries no <path> - it never
    becomes a record; its content/structure pair is kept on the Generation.
    """
    with open(file_path, "rb") as fh:
        return _parse_generation(fh, file_path, number)


def _parse_generation(source: "BinaryIO", file_path: Path, number: int) -> Generation:
    """
    parse_generation_manifest over an open stream; `file_path` is what the
    Generation records.
    """
    records: list[MediaRecord] = []
    ignore_patterns: list[str] = []
    root_hash: tuple[list[HashEntry], list[HashEntry]] | None = None
    tags = ("{*}hash", "{*}directoryhash", "{*}ignore", "{*}roothash")
    for _, element in etree.iterparse(source, events=("end",), tag=tags):
        name = localname(element.tag)
        if name == "ignore":
            ignore_patterns.extend(p.text.strip() for p in element.iterfind("{*}pattern") if p.text)
        elif name == "roothash":
            containers = {localname(child.tag): _hash_entries(child) for child in element}
            root_hash = (containers.get("content", []), containers.get("structure", []))
        else:
            record = _parse_media_element(element, is_directory=(name == "directoryhash"))
            if record is not None:
                records.append(record)
        release_processed(element)
    return Generation(
        number=number, file_path=file_path, records=records, ignore_patterns=ignore_patterns, root_hash=root_hash
    )


def parse_chain(chain_path: Path) -> "list[tuple[str, str, str]]":
    """
    Parse ascmhl_chain.xml into (manifest filename, hash format, digest)
    triples in document order. A missing chain file yields no entries (the
    caller decides whether that is an error).
    """
    if not chain_path.exists():
        return []
    with open(chain_path, "rb") as fh:
        return _chain_entries(fh)


def _chain_entries(source: "BinaryIO") -> "list[tuple[str, str, str]]":
    """parse_chain over an open stream."""
    entries: list[tuple[str, str, str]] = []
    for _, element in etree.iterparse(source, events=("end",), tag="{*}hashlist"):
        filename = ""
        hash_format = ""
        digest = ""
        for child in element:
            name = localname(child.tag)
            if name == "path" and child.text:
                filename = child.text.strip()
            elif name in ASC_FORMATS and child.text:
                hash_format = name
                digest = child.text.strip()
        if filename and hash_format:
            entries.append((filename, hash_format, digest))
        release_processed(element)
    return entries


# -----------------------------------------------------------------------------
# Loading: one gate over an ascmhl/ folder, on disk or in memory
# -----------------------------------------------------------------------------


class _Folder(Protocol):
    """
    One ascmhl/ folder as the loader reads it - on disk (`_DiskFolder`) or as
    bytes already in memory (`_BytesFolder`) - so the gate exists once.
    """

    def present(self) -> bool:
        """Whether the folder exists at all."""
        ...

    def names(self) -> "list[str]":
        """The entries the folder holds."""
        ...

    def where(self, name: str = "") -> "str | Path":
        """How an error names `name` - the folder itself when empty."""
        ...

    def source(self, name: str) -> "AbstractContextManager[BinaryIO]":
        """`name` open for iterparse."""
        ...

    def path(self, name: str) -> Path:
        """`name` as Generation.file_path records it."""
        ...

    def digest(self, name: str, factory: "Callable[[], Hasher]") -> str:
        """`name`'s digest under `factory`, for the chain gate."""
        ...


@dataclass(frozen=True)
class _DiskFolder:
    folder: Path

    def present(self) -> bool:
        return self.folder.is_dir()

    def names(self) -> "list[str]":
        return [entry.name for entry in self.folder.iterdir()] if self.folder.is_dir() else []

    def where(self, name: str = "") -> Path:
        return self.folder / name if name else self.folder

    @contextlib.contextmanager
    def source(self, name: str) -> "Generator[BinaryIO]":
        with open(self.folder / name, "rb") as fh:
            yield fh

    def path(self, name: str) -> Path:
        return self.folder / name

    def digest(self, name: str, factory: "Callable[[], Hasher]") -> str:
        return hashing.get_hashes(os.fspath(self.folder / name), [factory])[0]


@dataclass(frozen=True)
class _BytesFolder:
    files: "Mapping[str, bytes]"  # entry name -> content
    label: str  # how an error names the folder
    rel: Path  # the folder, relative to the mapping's root

    def present(self) -> bool:
        return bool(self.files)

    def names(self) -> "list[str]":
        return list(self.files)

    def where(self, name: str = "") -> str:
        return f"{self.label}/{name}" if name else self.label

    @contextlib.contextmanager
    def source(self, name: str) -> "Generator[BinaryIO]":
        yield io.BytesIO(self.files[name])

    def path(self, name: str) -> Path:
        return self.rel / name

    def digest(self, name: str, factory: "Callable[[], Hasher]") -> str:
        hasher = factory()
        hasher.update(self.files[name])
        return hasher.hexdigest()


def _chain_gate(folder: _Folder) -> "tuple[list[tuple[str, str, str]], set[str]]":
    """
    The history integrity gate (spec 5.4): the chain file must exist alongside
    the generation manifests, and every generation it references must be
    present with its recorded hash unchanged. Returns the chain's entries and
    the filenames it lists - the History's table of contents, which the caller
    holds the folder against.
    """
    if not folder.present():
        return [], set()
    names = set(folder.names())
    if CHAIN_FILENAME not in names:
        raise NoChainError(folder.where())
    try:
        with folder.source(CHAIN_FILENAME) as fh:
            chain = _chain_entries(fh)
    except etree.XMLSyntaxError as exc:
        raise MalformedHistoryError(folder.where(CHAIN_FILENAME), exc.msg or str(exc)) from exc
    listed: set[str] = set()
    for filename, hash_format, digest in chain:
        if filename not in names:
            raise MissingManifestError(folder.where(filename))
        check = asc_check(hash_format, digest)
        if not check.matches(folder.digest(filename, check.algorithm.factory)):
            raise ModifiedManifestError(folder.where(filename))
        listed.add(filename)
    return chain, listed


def _generations(folder: _Folder, root: "str | Path") -> "tuple[list[Generation], list[tuple[str, str, str]]]":
    """
    The folder's generations through the gate: the chain first, then every
    conforming generation file (NNNN_*.mhl; ._ copies and other names skipped)
    must be one the chain lists. Raises a HistoryError subclass for the
    history-integrity failures (missing history 30 / modified manifest 31 /
    missing chain 32 / missing manifest 33 / unchained manifest 34) and
    MalformedHistoryError (40) naming the file and libxml2's reason. No media
    files are read - only the (small) manifest files themselves are hashed.
    """
    chain, listed = _chain_gate(folder)
    numbered: list[tuple[int, str]] = []
    for name in folder.names():
        if name.startswith("._") or not name.endswith(".mhl"):
            continue
        match = GENERATION_RE.match(name[:-4])
        if match:  # non-conforming names are skipped
            numbered.append((int(match.group(1)), name))
    if not numbered:
        raise NoHistoryError(root)
    for _, name in sorted(numbered):
        if name not in listed:
            raise UnchainedManifestError(folder.where(name))
    generations: list[Generation] = []
    for number, name in sorted(numbered):
        try:
            with folder.source(name) as fh:
                generations.append(_parse_generation(fh, folder.path(name), number))
        except etree.XMLSyntaxError as exc:
            raise MalformedHistoryError(folder.where(name), exc.msg or str(exc)) from exc
    return generations, chain


def load_manifest(manifest_path: "str | Path", root_path: "str | Path") -> History:
    """
    Load one standalone ASC MHL Manifest - a flattened packing list (spec
    5.6.7), or a manifest created in place without a history (5.6.2). The
    manifest cannot say where its data set lives, so the caller names the root.
    Not an ASC MHL manifest (a classic MHL, a stray XML) is NotAscManifestError
    (1); unparsable XML is MalformedHistoryError (40), as for load_history.
    """
    root = Path(os.path.abspath(os.fspath(root_path)))
    manifest = Path(os.path.abspath(os.fspath(manifest_path)))
    try:
        top = root_element(manifest)
        if localname(top.tag) != "hashlist" or not is_asc_root(top):
            raise NotAscManifestError(manifest)
        return History(root=root, generations=[parse_generation_manifest(manifest, 1)])
    except etree.XMLSyntaxError as exc:
        raise MalformedHistoryError(manifest, exc.msg or str(exc)) from exc


def load_history(root_path: "str | Path") -> History:
    """
    Load the ASC MHL history rooted at `root_path`. Raises a HistoryError
    subclass for the history-integrity failures (see _generations) - unparsable
    XML anywhere in it is MalformedHistoryError (40), so every caller that
    handles HistoryError presents it; only OSError passes through.
    """
    root = Path(os.path.abspath(os.fspath(root_path)))
    generations, chain = _generations(_DiskFolder(root / ASCMHL_FOLDER), root)
    return History(root=root, generations=generations, children=nested_histories(root), chain=chain)


def load_history_from(files: "Mapping[str, bytes]", root_label: str) -> History:
    """
    Load the ASC MHL History `files` holds: the gate of load_history (chain
    present, every listed manifest present and unmodified, no unlisted
    generation, well-formed XML) over bytes already in memory. `files` maps
    posix paths relative to the History's root to their content; only the files
    of `ascmhl/` folders matter, anything else is ignored, and a nested
    `ascmhl/` folder is a child History. Roots are relative (`.` for the History
    itself, `sub` for a child), the generations' `file_path`s too; errors name
    files under `root_label` (`<root_label>/ascmhl/0001_….mhl`), so a cloud URL
    appears as such.
    """
    folders: dict[str, dict[str, bytes]] = {}
    for key, data in files.items():
        folder, _, name = key.rpartition("/")
        root, _, last = folder.rpartition("/")
        if last == ASCMHL_FOLDER and name:
            folders.setdefault(root, {})[name] = data
    return _history_from(folders, "", root_label)


def _history_from(folders: "dict[str, dict[str, bytes]]", rel: str, root_label: str) -> History:
    """The History rooted at `rel` of the mapping, its nearest nested ones as children."""
    label = scope_path(root_label, rel)
    folder = _BytesFolder(folders.get(rel, {}), scope_path(label, ASCMHL_FOLDER), Path(scope_path(rel, ASCMHL_FOLDER)))
    generations, chain = _generations(folder, label)
    below = [other for other in folders if other != rel and (not rel or other.startswith(rel + "/"))]
    children = [
        _history_from(folders, child, root_label)
        for child in sorted(below, key=sort_key)
        if not any(child.startswith(other + "/") for other in below)
    ]
    return History(root=Path(rel or "."), generations=generations, children=children, chain=chain)


def nested_histories(root: Path) -> "list[History]":
    """
    The child histories below `root`: every subdirectory carrying its own
    ascmhl/ folder, loaded (chain gate included). Such a directory owns
    everything beneath it, so the walk does not descend further there.
    """
    children: list[History] = []
    for dirpath, dirnames, _filenames in os.walk(root):
        if dirpath != str(root) and ASCMHL_FOLDER in dirnames:
            children.append(load_history(dirpath))
            dirnames.clear()
    return children


# -----------------------------------------------------------------------------
# Reducing a history to engine records
# -----------------------------------------------------------------------------


def final_names(history: History) -> "Iterator[str]":
    """
    Every recorded path's final name within one history, in recorded order,
    de-duplicated.

    A record's final name is found by applying the maps of every later
    generation in order. The walk follows previousPath whatever the record's
    action.
    """
    rename_steps = [
        {rec.previous_path: rec.path for rec in gen.records if rec.previous_path is not None}
        for gen in history.generations
    ]
    names: dict[str, None] = {}  # ordered de-dup, final names only
    for gen_index, gen in enumerate(history.generations):
        for rec in gen.records:
            name = rec.path
            for step in rename_steps[gen_index + 1 :]:
                name = step.get(name, name)
            names.setdefault(name, None)
    yield from names


@dataclass
class ResolvedFile:
    """
    One recorded path's records folded across the generations of one history.
    """

    path: str
    # The earliest usable entry per hash format, in first-recorded order.
    entries: "dict[str, HashEntry]"
    size: "int | None" = None
    creation_date: "str | None" = None
    last_modification_date: "str | None" = None
    previous_path: "str | None" = None
    is_directory: bool = False

    @property
    def original(self) -> "tuple[str, str] | None":
        """
        The single hash a default verify checks: among the file's usable
        entries, the fastest format - the same Algorithm.rank preference the
        classic path applies to a multi-hash record. None when the path is
        recorded but nothing usable was found.
        """
        if not self.entries:
            return None
        best = min(self.entries.values(), key=lambda e: ASC_FORMATS[e.fmt].rank)
        return best.fmt, best.digest

    @property
    def usable(self) -> "list[tuple[str, str]]":
        """One (format, digest) per usable format - the full set an `all`/selection verify checks."""
        return [(e.fmt, e.digest) for e in self.entries.values()]

    def record(self) -> MediaRecord:
        """
        The fold as one record to write: every usable entry, actions and
        hashdates preserved (spec 5.6.7).
        """
        return MediaRecord(
            path=self.path,
            size=self.size,
            previous_path=self.previous_path,
            is_directory=self.is_directory,
            creation_date=self.creation_date,
            last_modification_date=self.last_modification_date,
            entries=list(self.entries.values()),
        )


def resolve_file(history: History, rel_path: str) -> ResolvedFile:
    """
    Fold a recorded path to the records that describe it within one history.

    The current name is hopped back through recorded previousPath elements,
    newest generation first - each generation records at most one rename per
    file, so one hop per generation walks any A→B→C chain (and a back-and-forth
    rename) to the earliest name. The generations are then searched
    oldest-first, tracking the name forward through recorded renames.

    The fold keeps: - `entries`: the earliest usable entry per hash format, with
    its action
      and hashdate (spec 5.6.7)
    - path attributes: each from the most recent record that contributed a
      usable entry and actually carries it (since they are optional).
    """
    name = rel_path
    for gen in reversed(history.generations):
        rec = gen.by_path.get(name)
        if rec is not None and rec.previous_path:
            name = rec.previous_path

    found: list[MediaRecord] = []
    entries: dict[str, HashEntry] = {}
    vouching: list[MediaRecord] = []
    for gen in history.generations:
        rec = gen.by_any_path.get(name)
        if rec is None:
            continue
        if rec.previous_path == name:
            name = rec.path  # the rename this generation recorded
        found.append(rec)
        usable = [e for e in rec.entries if e.fmt in ASC_FORMATS and e.action in ("original", "verified")]
        if usable:
            vouching.append(rec)
        for entry in usable:
            entries.setdefault(entry.fmt, entry)

    return ResolvedFile(
        path=rel_path,
        entries=entries,
        size=next((r.size for r in reversed(vouching) if r.size is not None), None),
        creation_date=next((r.creation_date for r in reversed(vouching) if r.creation_date is not None), None),
        last_modification_date=next(
            (r.last_modification_date for r in reversed(vouching) if r.last_modification_date is not None), None
        ),
        previous_path=next((r.previous_path for r in reversed(vouching) if r.previous_path is not None), None),
        is_directory=found[0].is_directory,
    )


class IgnoreMatcher:
    """
    History-wide ignore matching for a verify run. The root history's latest
    recorded patterns apply to the whole tree, and each nested history's
    recorded patterns apply within its own subtree, matched against paths
    relative to that history's root - spec 5.6.1.2: a manifest's patterns
    govern operations on the data set *it* manages. The mandatory defaults are
    always appended (a foreign manifest that recorded custom patterns without
    them must not make verify descend into ascmhl/ and flag the manifests as
    unknown files). Paths are media-directory-relative posix; directories carry
    a trailing slash, as gitignore matching expects.
    """

    def __init__(self, history: History) -> None:
        # (subtree prefix, spec); the root spec (prefix "") is always present,
        # child specs only when that history recorded patterns of its own -
        # the mandatory defaults (.DS_Store, ascmhl) already match at every
        # depth through the root spec.
        self._specs: list[tuple[str, pathspec.PathSpec]] = []
        for prefix, sub in history.walk():
            recorded = sub.latest_ignore_patterns()
            if prefix and not recorded:
                continue
            merged = merged_ignore_patterns(recorded)
            # GitIgnoreSpecPattern, not the registered 'gitignore' (basic)
            # factory: it implements the gitignore dialect the spec's Appendix
            # C patterns are written in (and matches the reference tool's
            # 'gitwildmatch' behaviour).
            self._specs.append((prefix, pathspec.PathSpec.from_lines(GitIgnoreSpecPattern, merged)))

    def match_file(self, path: str) -> bool:
        for prefix, spec in self._specs:
            if not prefix:
                if spec.match_file(path):
                    return True
            elif path.startswith(prefix + "/") and spec.match_file(path[len(prefix) + 1 :]):
                return True
        return False


def rebase_ignore_patterns(patterns: "Iterable[str]", prefix: str) -> list[str]:
    """
    A history's ignore patterns re-expressed for the nested history: what
    propagating an ignore update into a nested history must record there, so
    that the nested history standing alone excludes beneath its root exactly
    what the outer one does.

    Order is preserved (a `!` negation applies to the patterns before it);
    duplicates collapse. Component matching is the dialect's own, so globs,
    classes and escapes behave exactly as the matcher reads them.
    """
    parts = prefix.split("/") if prefix else []
    if not parts:
        return list(dict.fromkeys(patterns))
    return list(dict.fromkeys(rebased for pattern in patterns for rebased in _rebase_pattern(pattern, parts)))


def _pattern_anatomy(pattern: str) -> "tuple[bool, bool, bool, list[str]]":
    """
    (negated, dir_only, anchored, components) of a gitignore pattern - anchored
    when a slash leads it or sits between components (Appendix C), in which case
    `components` are its path components; an unanchored pattern's components
    are its single name.
    """
    negated = pattern.startswith("!")
    body = pattern[1:] if negated else pattern
    dir_only = body.endswith("/")
    if dir_only:
        body = body[:-1]
    leading = body.startswith("/")
    if leading:
        body = body[1:]
    return negated, dir_only, leading or "/" in body, body.split("/")


_GLOB_CHARS = frozenset("*?[\\")


def anchored_within(pattern: str, prefix: str) -> bool:
    """
    Whether every path `pattern` can match lies under the nested history at
    `prefix`: it is anchored, its leading components spell `prefix` literally
    (no glob, no `**`) and more follows. Such a pattern has no business at the
    outer level - its matches are all in the nested history's scope - so a
    generate records it there alone. A pattern naming the nested root itself is
    the outer level's wholesale exclusion of it and stays there; a glob or `**`
    in the lead (`A0*/x`) is rebased into the nested histories it reaches.
    """
    _negated, _dir_only, anchored, components = _pattern_anatomy(pattern)
    parts = prefix.split("/") if prefix else []
    if not anchored or not parts or len(components) <= len(parts):
        return False
    lead = components[: len(parts)]
    return lead == parts and not any(set(c) & _GLOB_CHARS or c == "**" for c in lead)


def normalize_ignore_pattern(pattern: str) -> str:
    """
    The pattern with its anchoring spelled out: one anchored only by a slash
    between components gains the leading slash for readability - `A001/x` is
    recorded as `/A001/x`, `**/x` as `/**/x`. Unanchored patterns, and ones
    already leading with a slash, are returned as written; a `!` negation stays
    in front.
    """
    negated, _dir_only, anchored, _components = _pattern_anatomy(pattern)
    body = pattern[1:] if negated else pattern
    if not anchored or body.startswith("/"):
        return pattern
    return f"!/{body}" if negated else f"/{body}"


def _rebase_pattern(pattern: str, parts: "list[str]") -> list[str]:
    negated, dir_only, anchored, components = _pattern_anatomy(pattern)
    if not anchored:
        return [pattern]
    remainders: list[list[str]] = []
    states = [(0, 0)]
    seen: set[tuple[int, int]] = set()
    while states:
        state = states.pop()
        if state in seen:
            continue
        seen.add(state)
        i, j = state
        if j == len(parts):
            remainders.append(components[i:])
        elif i < len(components):
            if components[i] == "**":
                states.extend([(i, j + 1), (i + 1, j)])  # LIFO: the zero-component branch first
            elif _component_matches(components[i], parts[j]):
                states.append((i + 1, j + 1))
        # else: the pattern matched an ancestor of the nested root (whole scope)
    out = []
    for remainder in remainders:
        if not remainder:  # the pattern named the nested root itself (whole scope)
            continue
        rebased = "/" + "/".join(remainder) + ("/" if dir_only else "")
        out.append(f"!{rebased}" if negated else rebased)
    return out


def _component_matches(component: str, name: str) -> bool:
    """Whether one slash-free pattern component matches a directory name, in the dialect's own matching."""
    if not component:
        return False
    return pathspec.PathSpec.from_lines(GitIgnoreSpecPattern, ["/" + component]).match_file(name)


def collect_recorded(history: History, ignore: IgnoreMatcher) -> list[ResolvedFile]:
    """
    Every recorded path across the history and its nested children, resolved
    to media-directory-relative posix form (previous_path too) with renames
    applied and ignored paths dropped, in sorted-path order. Each history
    resolves its own paths (a nested history owns its subtree), deduplicated
    on the final name.
    """
    out: dict[str, ResolvedFile] = {}
    for prefix, sub in history.walk():
        for name in final_names(sub):
            top_rel = scope_path(prefix, name)
            if ignore.match_file(top_rel):
                continue
            resolved = resolve_file(sub, name)
            previous = resolved.previous_path
            out.setdefault(
                top_rel,
                replace(
                    resolved, path=top_rel, previous_path=None if previous is None else scope_path(prefix, previous)
                ),
            )
    return [out[path] for path in sorted(out, key=sort_key)]


def history_byte_total(history: History) -> int:
    """
    The recorded byte volume a full verify of `history` will hash-read (its
    verifiable files' original-generation sizes) - the History's progress-bar
    weight. Reads no media bytes itself.
    """
    ignore = IgnoreMatcher(history)
    return sum(r.size or 0 for r in collect_recorded(history, ignore) if r.original is not None and not r.is_directory)


# -----------------------------------------------------------------------------
# Disk traversal (new-file detection)
# -----------------------------------------------------------------------------


def scan_disk_files(
    root: Path,
    ignore: IgnoreMatcher,
    on_skip: "Callable[[str, str, bool], None] | None" = None,
) -> "Iterator[tuple[str, str, os.stat_result]]":
    """
    Yield (rel, abs_path, lstat) for every non-ignored file under `root` - the
    media-directory-relative posix path, the real on-disk absolute path, and the
    entry's stat. Ignore patterns see directories with a trailing slash, as
    gitignore matching expects.

    `on_skip`, if given, is called as on_skip(rel, reason, is_warning) for
    everything the walk passes over: an unreadable directory ('.' for the root
    itself; is_warning=True, the reason being the OS error) - a silently dropped
    directory would leave any unknown files inside it undetected, so the caller
    must be able to surface it.
    """
    tree = walk_tree(os.fspath(root), skip=_ignored_by(ignore), on_skip=on_skip)
    for abs_path, rel, stat_result in tree.ordered_files():
        yield rel, abs_path, stat_result


def _ignored_by(ignore: IgnoreMatcher, subset: "Subset | None" = None) -> "Callable[[str, str, bool], bool]":
    """
    The walk_tree skip rule of `ignore`: directories are matched with a trailing
    slash. With `subset`, whatever lies outside it is skipped as well.
    """

    def skip(_abs_path: str, rel: str, is_dir: bool) -> bool:
        if ignore.match_file(rel + "/" if is_dir else rel):
            return True
        return subset is not None and subset.prunes(rel, is_dir)

    return skip


class _DiskScan(DiskIndex):
    """
    One scandir pass over the managed data set, shared by the hash and
    completeness phases so a verify walks (and stats) the tree exactly once.
    Lookups are verify.DiskIndex's (literal bytes, then an unambiguous NFC
    match; a miss falls back to resolve_on_disk). `walk` is the walk seam
    (osutils.TreeWalk): the filesystem walk, or a bucket's listing. With
    `subset`, the pass enters only the directories leading into it and keeps
    only what it covers.
    """

    def __init__(
        self, root: Path, ignore: IgnoreMatcher, walk: "TreeWalk | None" = None, subset: "Subset | None" = None
    ) -> None:
        super().__init__()
        self.tree = (walk or walk_tree)(os.fspath(root), skip=_ignored_by(ignore, subset), on_skip=self.on_skip)
        for abs_path, rel, stat_result in self.tree.ordered_files():
            self.add(rel, abs_path, stat_result.st_size)
        self.dirs = {node.rel for node in self.tree.walk() if node.rel}
        if subset is not None:
            self.skipped = [(rel, reason) for rel, reason in self.skipped if subset.covers(rel)]


def _completeness_entries(
    root: Path, recorded: "list[ResolvedFile]", verifiable_paths: set[str], disk: _DiskScan
) -> list[VerifyEntry]:
    """
    The completeness pass over everything the hash phase didn't settle.

    Recorded paths outside the verifiable set must still exist (absent →
    missing); a recorded *file* among them has no usable hash entry (nothing
    labeled original or verified - spec 5.6.4), which is an unsuccessful
    verification, never an "unknown file" - spec 5.6.3 defines unknown files
    as those *not* recorded in the history. The disk scan then reports
    everything the history has no record for as unknown; a directory it could
    not scan is surfaced as an error, because unknown files inside it would
    otherwise go undetected without a trace.
    """
    entries: list[VerifyEntry] = []
    recorded_paths = {r.path for r in recorded}
    # NFC-equivalence matching is gated on unambiguity (see _DiskScan): a record
    # falls back only while no other record shares its identity, and a disk file
    # counts as recorded beyond an exact hit only while it and exactly one
    # record are the sole carriers of that identity. Ambiguity on either side
    # degrades to the plain byte-level facts: missing + unknown.
    recorded_identities = Counter(unicodedata.normalize("NFC", p) for p in recorded_paths)
    dir_index: dict[str, dict[str, str | None]] = {}
    for r in recorded:
        if r.path in verifiable_paths:
            continue
        allow_fallback = recorded_identities[unicodedata.normalize("NFC", r.path)] == 1
        # Directories never appear in the file scan, so the walked directories
        # are consulted first; a differently-cased recorded spelling can miss
        # either, which resolve_on_disk settles.
        if (
            not (r.is_directory and r.path in disk.dirs)
            and disk.resolve(r.path, allow_fallback) is None
            and resolve_on_disk(str(root), r.path.replace("/", os.sep), dir_index, allow_fallback) is None
        ):
            entries.append(VerifyEntry(path=r.path, status=Status.MISSING, is_directory=r.is_directory))
        elif not r.is_directory:
            entries.append(unusable_hash_entry(r.path))

    entries.extend(disk.unreadable)
    entries.extend(disk.unknown_files(recorded_paths, recorded_identities))
    return entries


# -----------------------------------------------------------------------------
# verify_ascmhl - the dialect entry point
# -----------------------------------------------------------------------------


def ascmhl_exit_code(entries: "list[VerifyEntry]") -> ExitCode:
    """
    The ASC MHL verification exit code for a set of per-file entries: every
    recorded file missing 20 beats missing files 10, which beats a hash
    mismatch 11; then the warnings, a directory hash mismatch 12 before unknown
    files 21.
    """
    files = [
        e
        for e in entries
        if e.status != Status.NEW and not (e.is_directory and e.status in (Status.OK, Status.MISMATCH))
    ]
    if files and all(e.status == Status.MISSING for e in files):
        return ExitCode.SINGLE_FILE_NOT_FOUND
    if any(e.status == Status.MISSING for e in entries):
        return ExitCode.MISSING
    if any(e.failed for e in entries):
        return ExitCode.HASH_MISMATCH
    if any(e.warning for e in entries):
        return ExitCode.DIRECTORY_HASH_MISMATCH
    if any(e.status == Status.NEW for e in entries):
        return ExitCode.NEW_FILES
    return ExitCode.OK


def verify_ascmhl(
    root_path: "str | Path",
    *,
    selection: "str | list[str] | None" = None,
    on_progress: "Callable[[int], None] | None" = None,
    history: "History | None" = None,
    manifest: "str | Path | None" = None,
    directory_hashes: bool = False,
    walk: "TreeWalk | None" = None,
    digests: "Digests | None" = None,
    subset: "Subset | None" = None,
    on_total: "Callable[[int], None] | None" = None,
) -> VerifyReport:
    """
    Verify the managed data set rooted at `root_path` (the media directory,
    parent of the `ascmhl/` folder) and return a structured VerifyReport. Never
    prints and never exits.

    Loading the history is the integrity gate: a broken chain, modified manifest
    or unparsable XML surfaces as its code (3x, or 40) with the reason as a
    notice, before any media is read. With `manifest`, the data set is verified
    against that standalone manifest (a Manifest Verify, spec 5.6.4) instead of
    the history on disk, which is not consulted. `selection` picks which
    recorded hash(es) to check: None checks a single hash per file, VERIFY_ALL
    checks every recorded format, and a list of format names checks exactly
    those (an unrecorded one is a hash-not-stored error). `on_progress` receives
    per-chunk byte counts from the engine's adaptive hasher and may fire from
    worker threads.

    `directory_hashes` also compares every recorded directory hash pair (spec
    6.5.2) with the pair computed from disk, and reports an empty directory the
    history does not record as unknown (see mhl_suite.ascmhl_dircheck).

    `subset` narrows the run to a select subset (spec 5.6.4): only the recorded
    files it covers are verified, only its part of the tree is walked, and
    missing and unknown files are judged within it. A subset path the run would
    not act on at all raises SubsetError before any byte is read. With
    `directory_hashes`, only the directories lying wholly inside the subset are
    compared. The report's `subset` says what it covered. `on_total`, if given,
    receives the recorded byte volume about to be hashed once those checks have
    passed.

    Report codes follow a fixed precedence (see ascmhl_exit_code).

    `history` lets a caller that already loaded the History (mhl_suite.
    discovery, for progress weights) hand it over instead of paying the load -
    and the chain gate - twice.
    """
    root = Path(os.path.abspath(os.fspath(root_path)))
    try:
        if history is None:
            history = load_history(root) if manifest is None else load_manifest(manifest, root)
    except HistoryError as err:
        return VerifyReport(code=err.code, notices=[str(err)])
    except OSError as err:
        unreadable = unreadable_message(root if manifest is None else manifest, err)
        return VerifyReport(code=ExitCode.ERROR, notices=[unreadable])

    ignore = IgnoreMatcher(history)
    recorded = collect_recorded(history, ignore)
    known: list[str] = []
    if subset is not None:
        known = [r.path for r in recorded if not r.is_directory]
        recorded = [r for r in recorded if subset.covers(r.path)]

    # Records the engine can verify: files with at least one usable hash entry.
    # Every usable format is handed over and the shared engine's _select_checks
    # applies `selection`.
    verifiable = [r for r in recorded if r.usable and not r.is_directory]
    file_records: list[FileRecord] = []
    for r in verifiable:
        checks = [asc_check(fmt, digest) for fmt, digest in r.usable]
        file_records.append(FileRecord(path=r.path, checks=checks, recorded_size=r.size))

    # One disk scan feeds both phases: the hash phase resolves paths and sizes
    # from it instead of stat-ing each record, and the completeness pass reuses
    # it instead of walking again.
    disk = _DiskScan(root, ignore, walk, subset)
    scope = None
    if subset is not None:
        selected = [r.path for r in recorded if not r.is_directory]
        subset.check(root, [*selected, *disk.files], ignored=ignore.match_file, known=lambda: known)
        scope = SubsetScope(subset.paths, selected=len(selected), total=len(known))
    if on_total is not None:
        on_total(sum(r.size or 0 for r in verifiable))
    entries = verify_core.verify_records(
        root,
        file_records,
        selection=selection,
        on_progress=on_progress,
        resolved=disk.resolve,
        digests=digests,
    )

    # --- ASC-only policy: completeness of the rest of the recorded set -------
    verifiable_paths = {r.path for r in verifiable}
    entries.extend(_completeness_entries(root, recorded, verifiable_paths, disk))

    notices: list[str] = []
    if directory_hashes:
        unreadable = {e.path for e in disk.unreadable}
        dir_entries = verify_directories(history, disk.tree, unreadable, entries, disk, on_progress, subset)
        entries.extend(sorted(dir_entries, key=lambda e: sort_key(e.path, is_dir=True)))
        if subset is not None and not any(subset.covers(node.rel) for node in disk.tree.walk() if node.rel):
            notices.append(NO_WHOLE_DIRECTORY_NOTICE)

    return VerifyReport(
        entries=entries, code=ascmhl_exit_code(entries), notices=notices, skipped=disk.skipped, subset=scope
    )
