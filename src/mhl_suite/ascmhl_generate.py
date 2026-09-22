"""
ASC MHL generation engine and manifest/chain writers.

One operation serves both `generate` and `verify`: hash every file in scope
(read-once across all requested formats, concurrency auto-tuned by
mhl_suite.hashing), label each computed hash against the loaded history -
`original` for unrecorded files, `verified`/`failed` against a recorded hash
(spec 5.6.4) - and append a new generation manifest to the history (spec
5.6.5), initiating the history (ascmhl/ folder, generation 0001, chain file)
when there is none (spec 5.6.2).

Nested histories are generated bottom-up in the same operation: every manifest
written shares the operation's UTC start timestamp (spec 6.3), each child's
new manifest is referenced from its parent (hashlistreference, spec 6.5.5),
and a nested root's directory hashes are taken from the child's fresh
roothash (spec 6.5.2 Note 1). Updates never propagate upward from here -
that rule belongs to the rename operation in mhl_suite.ascmhl_ops.

The writer half is shared with ascmhl_ops (rename and flatten write
manifests too): dataclasses describing one manifest's content and streaming
writers that emit spec/XSD-conformant XML - element order per ASCMHL.xsd,
UTF-8, NFC posix paths. Chain and collection files share one schema and one
writer (spec 7/8).

Argument and filesystem problems raise AscmhlGenerateError for the CLI to render;
history-integrity problems raise ascmhl_history.HistoryError with its pinned
3x code. This module never prints and never exits.
"""

import os
import unicodedata
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, BinaryIO

from lxml import etree

from mhl_suite import __version__, hashing
from mhl_suite import ascmhl_dirhash as dirhash
from mhl_suite._exit_codes import ExitCode
from mhl_suite.algorithms import ASC_FORMATS, ASC_NAMES, asc_check
from mhl_suite.ascmhl_history import (
    ASCMHL_FOLDER,
    CHAIN_FILENAME,
    DEFAULT_IGNORE_PATTERNS,
    Generation,
    History,
    Recorded,
    ascmhl_exit_code,
    build_ignore_spec,
    collect_recorded,
    load_history,
    parse_chain,
)
from mhl_suite.ignorelist import OS_JUNK_PATTERNS
from mhl_suite.osutils import (
    colliding_identity_groups,
    current_username,
    friendly_hostname,
    normalization_variant_on_disk,
    scan_directory,
    seal_context,
)
from mhl_suite.sorting import sort_key
from mhl_suite.verify import ErrorKind, HashComparison, Status, VerifyEntry, VerifyReport

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Sequence

# The hash-format element order inside HashType and the directory-hash
# containers - both are XSD <sequence>s, so emission order is normative.
FORMAT_ORDER = ("c4", "md5", "sha1", "xxh128", "xxh3", "xxh64")

MANIFEST_NAMESPACE = "urn:ASC:MHL:v2.0"
DIRECTORY_NAMESPACE = "urn:ASC:MHL:DIRECTORY:v2.0"


class AscmhlGenerateError(Exception):
    """The operation cannot proceed (bad arguments, unusable target). The message is CLI-ready stderr text."""


# -----------------------------------------------------------------------------
# Manifest description (what one generation records)
# -----------------------------------------------------------------------------


@dataclass(frozen=True)
class HashEntryOut:
    """One hash-format element to write (a HashFormatType instance)."""

    fmt: str
    digest: str
    action: "str | None" = None
    hashdate: "str | None" = None


@dataclass
class FileEntryOut:
    """One <hash> record to write."""

    path: str  # posix, relative to the manifest's scope, NFC
    entries: "list[HashEntryOut]"
    size: "int | None" = None
    creation_date: "str | None" = None
    last_modification_date: "str | None" = None
    previous_path: "str | None" = None


@dataclass
class DirEntryOut:
    """One <directoryhash> record to write."""

    path: str
    content: "list[HashEntryOut]"
    structure: "list[HashEntryOut]"
    creation_date: "str | None" = None
    last_modification_date: "str | None" = None
    previous_path: "str | None" = None


@dataclass
class ManifestOut:
    """Everything one generation manifest records."""

    creation_date: str  # ISO-8601 UTC; the operation's start instant
    process: str  # in-place | transfer | flatten
    ignore_patterns: "Sequence[str]" = ()
    # (content entries, structure entries) for the scope root, or None when
    # directory hashes were not computed.
    root_hash: "tuple[list[HashEntryOut], list[HashEntryOut]] | None" = None
    files: "list[FileEntryOut]" = field(default_factory=list)
    directories: "list[DirEntryOut]" = field(default_factory=list)
    references: "list[tuple[str, str]]" = field(default_factory=list)  # (rel path, c4)
    # osutils.seal_context of the source history's volume - recorded into the
    # hashlist <metadata> slot so the manifest carries where its byte-verbatim
    # paths came from (empty → the element is omitted).
    seal_context: "dict[str, str]" = field(default_factory=dict)
    # Free text for creatorinfo's optional <comment> (None → omitted): where
    # the recorded digests came from when this tool did not compute them.
    comment: "str | None" = None


# -----------------------------------------------------------------------------
# XML writers
# -----------------------------------------------------------------------------


def manifest_filename(number: int, folder_name: str, op_start: datetime) -> str:
    """The generation manifest name of spec 6.3: NNNN_<folder>_<date>_<time>Z.mhl."""
    return f"{number:04d}_{folder_name}_{op_start.strftime('%Y-%m-%d_%H%M%S')}Z.mhl"


def _iso(moment: datetime) -> str:
    return moment.astimezone().isoformat(timespec="seconds")


def _serialize(element: "etree._Element", indent: str = "  ") -> bytes:
    """One pretty-printed element, indented for its place inside the root."""
    text = etree.tostring(element, pretty_print=True, encoding="unicode")
    return "".join(f"{indent}{line}\n" for line in text.splitlines()).encode("utf-8")


def _format_sorted(entries: "Iterable[HashEntryOut]") -> "list[HashEntryOut]":
    """Hash-format elements in the XSD sequence order (unknown formats rejected)."""
    return sorted(entries, key=lambda e: FORMAT_ORDER.index(e.fmt))


def _hash_format_element(entry: HashEntryOut) -> "etree._Element":
    element = etree.Element(entry.fmt)
    element.text = entry.digest
    if entry.action is not None:
        element.set("action", entry.action)
    if entry.hashdate is not None:
        element.set("hashdate", entry.hashdate)
    return element


def _path_element(parent: "etree._Element", record: "FileEntryOut | DirEntryOut", size: "int | None" = None) -> None:
    path = etree.SubElement(parent, "path")
    path.text = record.path
    if size is not None:
        path.set("size", str(size))
    if record.creation_date is not None:
        path.set("creationdate", record.creation_date)
    if record.last_modification_date is not None:
        path.set("lastmodificationdate", record.last_modification_date)


def _creatorinfo_element(creation_date: str, comment: "str | None" = None) -> "etree._Element":
    """
    The <creatorinfo> block. Kept symmetric with simple-mhl's: creation date,
    hostname and tool (XSD-required) plus one plain author element carrying
    the username, and the optional <comment> last (XSD sequence order).
    """
    info = etree.Element("creatorinfo")
    etree.SubElement(info, "creationdate").text = creation_date
    etree.SubElement(info, "hostname").text = friendly_hostname()
    tool = etree.SubElement(info, "tool")
    tool.text = "advanced-mhl"
    tool.set("version", __version__)
    etree.SubElement(info, "author").text = current_username()
    if comment is not None:
        etree.SubElement(info, "comment").text = comment
    return info


# Our namespace for the hashlist-level <metadata> slot (MetadataType is an
# anyType wildcard - the schema's sanctioned extension point). Namespaced so it
# can never collide with another vendor's metadata, and validates where bare
# foreign elements (e.g. ShotPut's preIngestPath inside <hash>) do not.
_SEALCONTEXT_NS = "urn:mhl-suite:sealcontext:1"


def _metadata_element(context: "dict[str, str]") -> "etree._Element":
    """The <metadata> block: one mhls:sealcontext element, fields as attributes."""
    metadata = etree.Element("metadata")
    seal = etree.SubElement(metadata, f"{{{_SEALCONTEXT_NS}}}sealcontext", nsmap={"mhls": _SEALCONTEXT_NS})
    for key, value in context.items():
        seal.set(key, value)
    return metadata


def _processinfo_element(manifest: ManifestOut) -> "etree._Element":
    info = etree.Element("processinfo")
    etree.SubElement(info, "process").text = manifest.process
    if manifest.root_hash is not None:
        content_entries, structure_entries = manifest.root_hash
        roothash = etree.SubElement(info, "roothash")
        for tag, entries in (("content", content_entries), ("structure", structure_entries)):
            container = etree.SubElement(roothash, tag)
            for entry in _format_sorted(entries):
                container.append(_hash_format_element(entry))
    if manifest.ignore_patterns:
        ignore = etree.SubElement(info, "ignore")
        for pattern in manifest.ignore_patterns:
            etree.SubElement(ignore, "pattern").text = pattern
    return info


def _file_element(record: FileEntryOut) -> "etree._Element":
    element = etree.Element("hash")
    _path_element(element, record, size=record.size)
    for entry in _format_sorted(record.entries):
        element.append(_hash_format_element(entry))
    if record.previous_path is not None:
        etree.SubElement(element, "previousPath").text = record.previous_path
    return element


def _dir_element(record: DirEntryOut) -> "etree._Element":
    element = etree.Element("directoryhash")
    _path_element(element, record)
    for tag, entries in (("content", record.content), ("structure", record.structure)):
        container = etree.SubElement(element, tag)
        for entry in _format_sorted(entries):
            container.append(_hash_format_element(entry))
    if record.previous_path is not None:
        etree.SubElement(element, "previousPath").text = record.previous_path
    return element


def write_manifest(file_path: "str | Path", manifest: ManifestOut) -> None:
    """
    Stream one generation manifest to `file_path` (opened exclusively - a
    pre-existing file raises FileExistsError rather than being clobbered).
    Records are interleaved in path order inside <hashes>; hash-format
    children follow the XSD sequence order.
    """
    with open(file_path, "xb") as fh:
        fh.write(b'<?xml version="1.0" encoding="UTF-8"?>\n<hashlist version="2.0" xmlns="urn:ASC:MHL:v2.0">\n')
        fh.write(_serialize(_creatorinfo_element(manifest.creation_date, manifest.comment)))
        fh.write(_serialize(_processinfo_element(manifest)))
        _write_hashes(fh, manifest)
        if manifest.seal_context:
            fh.write(_serialize(_metadata_element(manifest.seal_context)))
        if manifest.references:
            fh.write(b"  <references>\n")
            for rel_path, c4_digest in manifest.references:
                ref = etree.Element("hashlistreference")
                etree.SubElement(ref, "path").text = rel_path
                etree.SubElement(ref, "c4").text = c4_digest
                fh.write(_serialize(ref, "    "))
            fh.write(b"  </references>\n")
        fh.write(b"</hashlist>\n")


def _write_hashes(fh: BinaryIO, manifest: ManifestOut) -> None:
    """
    The <hashes> block, omitted entirely when there is nothing to record.

    manifest.files already arrives in order (it is the order they were hashed
    in); this merges the <directoryhash> records into that same order, which is
    what puts each directory immediately ahead of its own subtree and ahead of
    its siblings' files.
    """
    records: list[FileEntryOut | DirEntryOut] = [*manifest.files, *manifest.directories]
    if not records:
        return
    fh.write(b"  <hashes>\n")
    for record in sorted(records, key=lambda r: sort_key(r.path, is_dir=isinstance(r, DirEntryOut))):
        element = _file_element(record) if isinstance(record, FileEntryOut) else _dir_element(record)
        fh.write(_serialize(element, "    "))
    fh.write(b"  </hashes>\n")


def write_directory_file(file_path: "str | Path", entries: "list[tuple[str, str, str]]") -> None:
    """
    Write an ASC MHL directory document - the chain file (spec 7) and the
    collection file (spec 8) share this schema. `entries` are
    (manifest path, hash format, digest) triples in order; sequencenr runs
    from 1 (spec 7.4.1).
    """
    with open(file_path, "wb") as fh:
        fh.write(b'<?xml version="1.0" encoding="UTF-8"?>\n<ascmhldirectory xmlns="urn:ASC:MHL:DIRECTORY:v2.0">\n')
        for number, (rel_path, fmt, digest) in enumerate(entries, start=1):
            element = etree.Element("hashlist")
            element.set("sequencenr", str(number))
            etree.SubElement(element, "path").text = rel_path
            etree.SubElement(element, fmt).text = digest
            fh.write(_serialize(element))
        fh.write(b"</ascmhldirectory>\n")


def append_directory_entry(file_path: Path, rel_path: str, fmt: str, digest: str) -> None:
    """Append one entry to a chain/collection file, creating it when absent (sequencenr stays continuous)."""
    existing = parse_chain(file_path) if file_path.exists() else []
    write_directory_file(file_path, [*existing, (rel_path, fmt, digest)])


# -----------------------------------------------------------------------------
# The generate/verify engine
# -----------------------------------------------------------------------------


DEFAULT_ALGORITHM = min(ASC_FORMATS, key=lambda name: ASC_FORMATS[name].rank)


@dataclass(frozen=True)
class GenerateOptions:
    """
    What a generate/verify-append operation computes and records. Empty
    `algorithms` means the history's own.
    """

    algorithms: "tuple[str, ...]" = ()
    directory_hashes: bool = True
    ignore_patterns: "tuple[str, ...]" = ()


@dataclass
class GenerateResult:
    """
    The outcome of one generate/verify operation. `report.code` carries the
    verify-semantics exit code (the pinned precedence, unknown files included);
    `generate_code` treats newly recorded files as the point of the operation
    rather than drift. `write_failures` lists manifests that could not be
    written (e.g. a read-only volume) - the hashing results stay valid.
    """

    report: VerifyReport
    generate_code: ExitCode
    manifests_written: "list[Path]" = field(default_factory=list)
    write_failures: "list[str]" = field(default_factory=list)


@dataclass
class _FileItem:
    """One on-disk file of a level's scope."""

    abs_path: str
    rel: str
    stat: os.stat_result
    recorded: "Recorded | None" = None
    formats: "list[str]" = field(default_factory=list)
    digests: "dict[str, str]" = field(default_factory=dict)
    hashdate: str = ""
    created: "str | None" = None
    modified: "str | None" = None


@dataclass
class _DirItem:
    """One on-disk directory of a level's scope (root included, rel='')."""

    rel: str
    stat: "os.stat_result | None"
    files: "list[_FileItem]" = field(default_factory=list)
    subdirs: "list[_DirItem]" = field(default_factory=list)
    child_history: "History | None" = None  # a nested history owns this subtree


@dataclass
class _Level:
    """One history level of the operation (the media directory root or a nested history)."""

    prefix: str  # media-directory-relative posix prefix ('' at the root)
    history: History
    merged_ignores: "list[str]"
    tree: _DirItem
    files: "list[_FileItem]"
    recorded: "list[Recorded]"
    children: "list[_Level]"
    unreadable: "list[tuple[str, str]]" = field(default_factory=list)  # (rel dir, os error)
    skipped: "list[tuple[str, str]]" = field(default_factory=list)  # (rel, reason): not a file, or vanished
    # Outcome, filled during assembly:
    roothash: "dict[str, tuple[str, str]] | None" = None
    manifest_path: "Path | None" = None
    manifest_c4: "str | None" = None


def _scope_path(prefix: str, rel: str) -> str:
    """Join a level prefix and a level-relative path into a media-directory-relative one."""
    if not rel:
        return prefix
    return f"{prefix}/{rel}" if prefix else rel


def _resolve_algorithms(algorithms: "Sequence[str]") -> "tuple[str, ...]":
    """Validate and de-duplicate the requested ASC hash formats (order kept)."""
    for name in algorithms:
        if name not in ASC_FORMATS:
            raise AscmhlGenerateError(f"'{name}' is not a supported algorithm (choose from {', '.join(ASC_NAMES)})")
    return tuple(dict.fromkeys(algorithms))


def _recorded_algorithms(history: History) -> "tuple[str, ...]":
    """
    The format an unqualified generate continues in: the top-ranked of the
    formats a default verify checks the recorded files in. One format, so a
    history recorded in several converges on the best of them rather than
    forking further; each recorded file is still verified in a format it has
    (see _scan_level). Empty for a fresh history.
    """
    recorded = collect_recorded(history, build_ignore_spec(history))
    formats = {r.original[0] for r in recorded if r.original is not None}
    if not formats:
        return ()
    return (min(formats, key=lambda name: ASC_FORMATS[name].rank),)


def _load_root_history(root: Path) -> History:
    """
    The history tree the operation appends to: the root's own history when one
    exists, else an uninitiated root level over any nested histories below
    (spec 5.6.2 Note 3 - a new history references pre-existing nested ones).
    """
    if (root / ASCMHL_FOLDER).is_dir():
        return load_history(root)
    children: list[History] = []
    for dirpath, dirnames, _filenames in os.walk(root):
        if dirpath != str(root) and ASCMHL_FOLDER in dirnames:
            children.append(load_history(dirpath))
            dirnames.clear()
    return History(root=root, generations=[], children=children)


def _inherited_ignores(history: History) -> "list[str]":
    """
    The patterns a generation starts from: the latest recorded list, or - for a
    history being initiated - the mandatory defaults plus the OS-junk names.
    """
    if history.generations:
        return history.latest_ignore_patterns()
    return [*DEFAULT_IGNORE_PATTERNS, *OS_JUNK_PATTERNS]


def _level_view(history: History, merged_ignores: "list[str]") -> History:
    """
    This level's records viewed in isolation (no children - nested histories
    are their own levels) with the operation's merged ignore patterns staged
    as a pending generation, so the loader's ignore matcher and record
    collector apply exactly what this operation will record.
    """
    pending = Generation(
        number=(history.generations[-1].number + 1 if history.generations else 1),
        file_path=history.root / ASCMHL_FOLDER / "pending",
        records=[],
        ignore_patterns=merged_ignores,
    )
    return History(root=history.root, generations=[*history.generations, pending])


def _reject_walked_collisions(prefix: str, tree: "_DirItem", files: "list[_FileItem]") -> None:
    """
    Abort the generate (AscmhlGenerateError) if any walked names - file or
    directory - share one NFC identity: such pairs cannot be told apart by
    verify's equivalence fallback or by normalizing tools, and they merge on
    the first copy to APFS/HFS+ (see colliding_identity_groups). Runs before
    any hashing.
    """
    walked_rels = [item.rel for item in files]
    stack = [tree]
    while stack:
        node = stack.pop()
        stack.extend(node.subdirs)
        if node.rel:
            walked_rels.append(node.rel)
    collisions = colliding_identity_groups(walked_rels)
    if not collisions:
        return
    lines = []
    for group in sorted(collisions, key=lambda g: sort_key(g[0])):
        scoped = [_scope_path(prefix, r) for r in group]
        lines.append(f"{len(group)} names are Unicode-equivalent forms of the same name:")
        lines.extend(f"    {r}  ({r.encode('utf-8')!r})" for r in scoped)
    lines.append("Rename the files so no two names are equivalent, and retry.")
    raise AscmhlGenerateError("\n".join(lines))


def _scan_level(prefix: str, history: History, options: GenerateOptions) -> _Level:
    """Walk one level's scope (stopping at nested history roots) and collect its recorded set."""
    merged = list(dict.fromkeys([*_inherited_ignores(history), *options.ignore_patterns, *DEFAULT_IGNORE_PATTERNS]))
    view = _level_view(history, merged)
    matcher = build_ignore_spec(view)
    recorded = collect_recorded(view, matcher)
    child_roots = {os.fspath(child.root): child for child in history.children}

    files: list[_FileItem] = []
    unreadable: list[tuple[str, str]] = []
    skipped: list[tuple[str, str]] = []

    def walk(abs_dir: str, rel: str, stat_result: "os.stat_result | None") -> _DirItem:
        node = _DirItem(rel=rel, stat=stat_result, child_history=child_roots.get(abs_dir))
        if node.child_history is not None:
            return node

        def on_skip(path: str, reason: str, is_warning: bool) -> None:
            if is_warning:
                unreadable.append((rel or ".", reason))
            else:
                skipped.append((_scope_path(rel, os.path.basename(path)), reason))

        subdirs, dir_files = scan_directory(abs_dir, on_skip)
        for entry, entry_stat in subdirs:
            entry_rel = _scope_path(rel, entry.name)
            if not matcher.match_file(entry_rel + "/"):
                node.subdirs.append(walk(entry.path, entry_rel, entry_stat))
        for entry, entry_stat in dir_files:
            entry_rel = _scope_path(rel, entry.name)
            if not matcher.match_file(entry_rel):
                item = _FileItem(abs_path=entry.path, rel=entry_rel, stat=entry_stat)
                node.files.append(item)
                files.append(item)
        return node

    tree = walk(os.fspath(history.root), "", _stat_or_none(history.root))

    # The walk runs in filesystem order; this is where the level's hashing order
    # is decided, before _hash_all consumes the list, so hashing order and
    # manifest order are the same one. Everything else that reaches the report
    # (unreadable, skipped) is sorted once after the levels merge. The _DirItem
    # tree stays unsorted: its only consumer is the directory hash, which sorts
    # its own child digests.
    files.sort(key=lambda item: sort_key(item.rel))

    _reject_walked_collisions(prefix, tree, files)

    recorded_by_path = {r.path: r for r in recorded}
    # Equivalence fallback for records whose byte form differs from the walk
    # (another tool's form, or a name whose form drifted in a round-trip): match
    # on NFC identity, but only while exactly one record carries that identity -
    # two records sharing it map to None and the file gets a fresh original
    # instead of a guessed lineage. The walked side is collision-free per the
    # guard above.
    recorded_by_identity: dict[str, Recorded | None] = {}
    for r in recorded:
        identity = unicodedata.normalize("NFC", r.path)
        recorded_by_identity[identity] = None if identity in recorded_by_identity else r
    for item in files:
        item.recorded = recorded_by_path.get(item.rel)
        if item.recorded is None:
            item.recorded = recorded_by_identity.get(unicodedata.normalize("NFC", item.rel))
        # A recorded file must be verified against a recorded digest. When none
        # of the requested formats is recorded for it, the original's format has
        # computed as well to be compared.
        known, extra = item.recorded, ()
        if (
            known is not None
            and known.original is not None
            and not any(fmt in options.algorithms for fmt, _digest in known.usable)
        ):
            extra = (known.original[0],)
        item.formats = list(dict.fromkeys([*options.algorithms, *extra]))

    children = [
        _scan_level(_scope_path(prefix, child.root.relative_to(history.root).as_posix()), child, options)
        for child in history.children
    ]
    return _Level(
        prefix=prefix,
        history=history,
        merged_ignores=merged,
        tree=tree,
        files=files,
        recorded=recorded,
        children=children,
        unreadable=unreadable,
        skipped=skipped,
    )


def _stat_or_none(path: Path) -> "os.stat_result | None":
    try:
        return path.stat()
    except OSError:
        return None


def _flatten_levels(level: _Level) -> "list[_Level]":
    out = [level]
    for child in level.children:
        out.extend(_flatten_levels(child))
    return out


def _hash_all(
    levels: "list[_Level]",
    options: GenerateOptions,
    on_progress: "Callable[[int], None] | None",
    on_total: "Callable[[int], None] | None" = None,
) -> None:
    """
    Hash every file of every level in one adaptive run (read-once across each
    file's formats, per Implementation Guidelines 2.3), stamping a per-file
    hashdate the moment its digests are computed.

    `on_total`, if given, is called once with the byte volume about to be hashed
    (every file on disk, recorded or new) before hashing starts - the true
    progress weight for the append path, which the recorded-bytes estimate can
    undercount when new files are present. Sizes come from the scan's cached
    stats, so this reads nothing extra.
    """
    items = [item for level in levels for item in level.files]
    if not items:
        return
    if on_total is not None:
        on_total(sum(item.stat.st_size for item in items))

    def make_job(item: _FileItem) -> "hashing.HashJob[tuple[list[str], str]]":
        factories = [ASC_FORMATS[fmt].factory for fmt in item.formats]

        def job(mon: "Callable[[int], None]") -> "tuple[list[str], str]":
            progress = hashing.chain_progress(mon, on_progress) if on_progress is not None else mon
            return hashing.get_hashes(item.abs_path, factories, on_progress=progress), _iso(datetime.now(UTC))

        return job

    jobs = [make_job(item) for item in items]
    calibrate_factories = [ASC_FORMATS[fmt].factory for fmt in options.algorithms]
    results = hashing.run_hash_jobs(
        [i.abs_path for i in items],
        [i.stat.st_size for i in items],
        jobs,
        lambda: hashing.calibrate_hash_bandwidth(calibrate_factories),
    )
    for item, (digests, hashdate) in zip(items, results, strict=True):
        item.digests = dict(zip(item.formats, digests, strict=True))
        item.hashdate = hashdate


def _file_dates(stat_result: os.stat_result) -> "tuple[str | None, str]":
    """(creationdate or None where the platform has no birth time, lastmodificationdate)."""
    birthtime = getattr(stat_result, "st_birthtime", None)
    created = _iso(datetime.fromtimestamp(birthtime, UTC)) if birthtime is not None else None
    return created, _iso(datetime.fromtimestamp(stat_result.st_mtime, UTC))


def _label_files(level: _Level, entries: "list[VerifyEntry]") -> "list[FileEntryOut]":
    """
    Reduce a level's on-disk files to manifest records and report entries.
    Unrecorded files record `original` hashes. A recorded file is verified
    against every computed format the history holds a usable digest for; a
    computed format with no recorded digest takes the file's verdict, since it
    was computed from the bytes that verdict describes (spec 5.6.4/6.5.1). Any
    failed comparison fails the file.
    """
    out: list[FileEntryOut] = []
    for item in level.files:
        scope_path = _scope_path(level.prefix, item.rel)
        recorded = item.recorded
        original = recorded.original if recorded is not None else None
        if recorded is not None and original is None:
            # Recorded, but nothing usable to verify against (spec 5.6.4):
            # an unsuccessful verification, and no new record is written.
            entries.append(
                VerifyEntry(
                    path=scope_path,
                    status=Status.ERROR,
                    error=ErrorKind.UNUSABLE_HASH,
                    detail="no hash entry labeled original or verified",
                )
            )
            continue
        actions: dict[str, str] = {}
        if recorded is None or original is None:
            verdict = "original"
            entries.append(VerifyEntry(path=scope_path, status=Status.NEW, actual_size=item.stat.st_size))
        else:
            expected_by_format = dict(recorded.usable)
            comparisons = []
            for fmt in item.formats:
                expected = expected_by_format.get(fmt)
                if expected is None:
                    continue
                check = asc_check(fmt, expected)
                ok = check is not None and check.matches(item.digests[fmt])
                comparisons.append(HashComparison(tag=fmt, expected=expected, computed=item.digests[fmt], ok=ok))
                actions[fmt] = "verified" if ok else "failed"
            matched = all(c.ok for c in comparisons)
            verdict = "verified" if matched else "failed"
            entries.append(
                VerifyEntry(
                    path=scope_path,
                    status=Status.OK if matched else Status.MISMATCH,
                    hashes=comparisons,
                    recorded_size=recorded.size,
                    actual_size=item.stat.st_size,
                )
            )
        created, modified = _file_dates(item.stat)
        out.append(
            FileEntryOut(
                path=item.rel,
                entries=[
                    HashEntryOut(fmt, item.digests[fmt], actions.get(fmt, verdict), item.hashdate)
                    for fmt in item.formats
                ],
                size=item.stat.st_size,
                creation_date=item.created or created,
                last_modification_date=item.modified or modified,
            )
        )
    return out


def _completeness(level: _Level, entries: "list[VerifyEntry]") -> None:
    """Recorded paths absent from the scanned scope are missing (spec 5.6.4)."""
    present_files = {item.rel for item in level.files}
    present_dirs: set[str] = set()

    def collect_dirs(node: _DirItem) -> None:
        if node.rel:
            present_dirs.add(node.rel)
        for sub in node.subdirs:
            collect_dirs(sub)

    collect_dirs(level.tree)
    # NFC-equivalence fallback, gated like _scan_level's record matching: a
    # record whose byte form drifted still counts as present while exactly one
    # record carries its identity (the walked side is collision-free per the
    # seal guard). Two records sharing an identity stay byte-exact facts.
    file_identities = {unicodedata.normalize("NFC", rel) for rel in present_files}
    dir_identities = {unicodedata.normalize("NFC", rel) for rel in present_dirs}
    recorded_identities = Counter(unicodedata.normalize("NFC", r.path) for r in level.recorded)
    for r in level.recorded:
        pool, identities = (present_dirs, dir_identities) if r.is_directory else (present_files, file_identities)
        identity = unicodedata.normalize("NFC", r.path)
        present = r.path in pool or (recorded_identities[identity] == 1 and identity in identities)
        if not present:
            entries.append(VerifyEntry(path=_scope_path(level.prefix, r.path), status=Status.MISSING))
    for rel_dir, error_text in level.unreadable:
        entries.append(
            VerifyEntry(
                path=_scope_path(level.prefix, rel_dir),
                status=Status.ERROR,
                error=ErrorKind.IO,
                detail=f"cannot scan directory: {error_text}",
            )
        )


def latest_dir_entries(history: History, rel: str) -> "tuple[dict[str, str], dict[str, str]]":
    """The most recent recorded (content, structure) digests per format for a directory path."""
    content: dict[str, str] = {}
    structure: dict[str, str] = {}
    for gen in reversed(history.generations):
        rec = gen.by_path.get(rel)
        if rec is None or not rec.is_directory:
            continue
        for target, recorded_entries in ((content, rec.dir_content), (structure, rec.dir_structure)):
            for entry in recorded_entries:
                if entry.action != "failed":
                    target.setdefault(entry.fmt, entry.digest)
    return content, structure


def _directory_hashes(
    level: _Level, options: GenerateOptions, records: "list[DirEntryOut]"
) -> "dict[str, tuple[str, str]]":
    """
    Compute content/structure hashes bottom-up for every directory of the
    level's scope (spec 6.5.2 + Appendix G), taking a nested history root's pair
    from that child's fresh roothash (spec 6.5.2 Note 1). Returns the scope
    root's pair per format.

    Directory hashes are recorded, not compared: a directory's pair is a pure
    function of the file hashes and names beneath it, so it changes whenever a
    file is added, removed, renamed or fails. No action attribute is written.
    """

    def compute(node: _DirItem) -> "dict[str, tuple[str, str]]":
        if node.child_history is not None:
            # A nested history root: its pair is the child's fresh roothash
            # (spec 6.5.2 Note 1), recorded here like any other directory.
            child_level = next(c for c in level.children if c.history is node.child_history)
            pair = child_level.roothash or {}
        else:
            sub_hashes = [(sub, compute(sub)) for sub in node.subdirs]
            pair = {}
            for fmt in options.algorithms:
                content = dirhash.content_hash(
                    fmt,
                    [item.digests[fmt] for item in node.files] + [h[fmt][0] for _sub, h in sub_hashes if fmt in h],
                )
                structure = dirhash.structure_hash(
                    fmt,
                    [(os.path.basename(item.rel), item.digests[fmt]) for item in node.files]
                    + [(os.path.basename(sub.rel), h[fmt][1]) for sub, h in sub_hashes if fmt in h],
                )
                pair[fmt] = (content, structure)
        if node.rel:  # the scope root is recorded as <roothash>, not a record
            created, modified = (None, None) if node.stat is None else _file_dates(node.stat)
            records.append(
                DirEntryOut(
                    path=node.rel,
                    content=[HashEntryOut(fmt, content) for fmt, (content, _structure) in pair.items()],
                    structure=[HashEntryOut(fmt, structure) for fmt, (_content, structure) in pair.items()],
                    creation_date=created,
                    last_modification_date=modified,
                )
            )
        return pair

    return compute(level.tree)


def _write_generation(level: _Level, manifest: ManifestOut, op_start: datetime, result: GenerateResult) -> None:
    """Write the level's new manifest and chain entry; a write failure is reported, never fatal here."""
    ascmhl_dir = level.history.root / ASCMHL_FOLDER
    number = level.history.generations[-1].number + 1 if level.history.generations else 1
    name = manifest_filename(number, level.history.root.name, op_start)
    manifest_path = ascmhl_dir / name
    try:
        ascmhl_dir.mkdir(exist_ok=True)
        write_manifest(manifest_path, manifest)
        c4_digest = hashing.get_hashes(os.fspath(manifest_path), [ASC_FORMATS["c4"].factory])[0]
        append_directory_entry(ascmhl_dir / CHAIN_FILENAME, name, "c4", c4_digest)
    except OSError as exc:
        manifest_path.unlink(missing_ok=True)
        result.write_failures.append(f"cannot write new generation {manifest_path}: {exc.strerror or exc}")
        return
    level.manifest_path = manifest_path
    level.manifest_c4 = c4_digest
    result.manifests_written.append(manifest_path)


def _assemble_level(
    level: _Level, options: GenerateOptions, op_start: datetime, result: GenerateResult, entries: "list[VerifyEntry]"
) -> None:
    """Generate one level bottom-up (children first)."""
    for child in level.children:
        _assemble_level(child, options, op_start, result, entries)

    files = _label_files(level, entries)
    _completeness(level, entries)

    dir_records: list[DirEntryOut] = []
    root_hash = None
    if options.directory_hashes:
        roothash = _directory_hashes(level, options, dir_records)
        level.roothash = roothash
        root_hash = (
            [HashEntryOut(fmt, pair[0]) for fmt, pair in roothash.items()],
            [HashEntryOut(fmt, pair[1]) for fmt, pair in roothash.items()],
        )

    references = []
    for child in level.children:
        if child.manifest_path is not None and child.manifest_c4 is not None:
            rel = child.manifest_path.relative_to(level.history.root).as_posix()
            references.append((rel, child.manifest_c4))

    manifest = ManifestOut(
        creation_date=_iso(op_start),
        process="in-place",
        ignore_patterns=level.merged_ignores,
        root_hash=root_hash,
        files=files,
        directories=dir_records,
        references=references,
        seal_context=seal_context(os.fspath(level.history.root)),
    )
    _write_generation(level, manifest, op_start, result)


def generate_ascmhl(
    root: "str | Path",
    options: "GenerateOptions | None" = None,
    *,
    on_progress: "Callable[[int], None] | None" = None,
    on_total: "Callable[[int], None] | None" = None,
) -> GenerateResult:
    """
    Generate a new generation for (or verify-append) the directory `root` as an ASC MHL managed data
    set: initiate or append one generation per history level, bottom-up, all
    sharing this operation's UTC start timestamp. Never prints, never exits.

    Raises AscmhlGenerateError for unusable arguments and lets
    ascmhl_history.HistoryError propagate for a broken existing history (the
    chain gate runs before any media is read). Manifest write failures (e.g.
    a read-only volume, Implementation Guidelines 2.7) are reported in
    `write_failures` while the verification outcome stands.

    `on_progress` receives per-chunk byte counts as files hash; `on_total`, if
    given, receives the total byte volume to be hashed once, before hashing -
    letting a caller correct a progress bar whose weight excluded new files.
    """
    options = options or GenerateOptions()
    algorithms = _resolve_algorithms(options.algorithms)

    root = Path(os.path.abspath(os.fspath(root)))
    if not root.is_dir():
        msg = f"'{root}' is not a directory"
        variant = normalization_variant_on_disk(os.fspath(root))
        if variant is not None and os.path.isdir(variant):
            msg += f"\n  A directory with a different Unicode normalization exists - did you mean:\n    {variant}"
        raise AscmhlGenerateError(msg)

    op_start = datetime.now(UTC)
    history = _load_root_history(root)
    if not algorithms:
        algorithms = _recorded_algorithms(history) or (DEFAULT_ALGORITHM,)
    options = GenerateOptions(algorithms, options.directory_hashes, tuple(options.ignore_patterns))
    top = _scan_level("", history, options)
    levels = _flatten_levels(top)
    _hash_all(levels, options, on_progress, on_total)

    result = GenerateResult(report=VerifyReport(), generate_code=ExitCode.OK)
    entries: list[VerifyEntry] = []
    _assemble_level(top, options, op_start, result, entries)

    entries.sort(key=lambda e: sort_key(e.path))
    result.report.entries = entries
    skipped = [(_scope_path(level.prefix, rel), reason) for level in levels for rel, reason in level.skipped]
    result.report.skipped = sorted(skipped, key=lambda u: sort_key(u[0]))
    result.report.code = ascmhl_exit_code(entries)
    result.generate_code = _generate_exit_code(entries)
    result.report.notices.extend(f"[WARNING] {failure}" for failure in result.write_failures)
    return result


def _generate_exit_code(entries: "list[VerifyEntry]") -> ExitCode:
    """
    The generate-semantics exit code: recording new files is the operation's
    purpose, so Status.NEW never fails a generate; failures and absences do.
    """
    if any(e.status in (Status.MISMATCH, Status.ERROR) for e in entries):
        return ExitCode.HASH_MISMATCH
    if any(e.status == Status.MISSING for e in entries):
        return ExitCode.MISSING
    return ExitCode.OK


# -----------------------------------------------------------------------------
# Initiate a history from digests obtained elsewhere
# -----------------------------------------------------------------------------


@dataclass(frozen=True)
class RecordIn:
    """
    One file to record without hashing it: its digests were computed by another
    tool (e.g. refactored from an offload tool's transfer report). `rel_path` is
    posix, relative to the root; `digests` maps ASC hash formats to values;
    `stat` supplies the size the path attributes carry, and the dates unless
    `created`/`modified` carry the other tool's.
    """

    rel_path: str
    stat: os.stat_result
    digests: "dict[str, str]"
    hashdate: str
    created: "str | None" = None
    modified: "str | None" = None


def initiate_from_records(
    root: "str | Path",
    records: "list[RecordIn]",
    *,
    algorithms: "Sequence[str]",
    directories: "Sequence[str]" = (),
    directory_hashes: bool = True,
    comment: "str | None" = None,
    process: str = "transfer",
) -> Path:
    """
    Initiate an ASC MHL history for `root` from pre-computed records, reading no
    media: generation 0001 records every file's digests as `original`, and -
    unless `directory_hashes` is off - the directory hashes derived from them,
    with `directories` naming the directories of the scope so empty ones take
    part in their parent's structure hash exactly as a walk would find them.
    Returns the manifest path. Never prints, never exits.

    Raises AscmhlGenerateError for an unusable root, an existing history (a
    refactored generation must not masquerade as a verification - `generate` is
    the verify-and-append operation), a record lacking one of `algorithms`, or a
    write failure.
    """
    algorithms = _resolve_algorithms(algorithms)
    if not algorithms:
        raise AscmhlGenerateError("no algorithm given")
    root = Path(os.path.abspath(os.fspath(root)))
    if not root.is_dir():
        raise AscmhlGenerateError(f"'{root}' is not a directory")
    if (root / ASCMHL_FOLDER).exists():
        raise AscmhlGenerateError(
            f"'{root}' already has an ASC MHL history\n  Use `generate` to verify it and append a new generation."
        )

    history = History(root=root, generations=[])
    merged_ignores = _inherited_ignores(history)
    matcher = build_ignore_spec(_level_view(history, merged_ignores))

    # The directory tree the directory hashes fold over, built from the
    # recorded paths (files and explicit directories).
    tree = _DirItem(rel="", stat=_stat_or_none(root))
    nodes: dict[str, _DirItem] = {"": tree}

    def node_for(rel: str) -> _DirItem:
        node = nodes.get(rel)
        if node is None:
            node = _DirItem(rel=rel, stat=_stat_or_none(root / rel))
            nodes[rel] = node
            node_for(os.path.dirname(rel)).subdirs.append(node)
        return node

    for rel in directories:
        if rel and not matcher.match_file(rel + "/"):
            node_for(rel)

    files: list[_FileItem] = []
    for record in sorted(records, key=lambda r: sort_key(r.rel_path)):
        if matcher.match_file(record.rel_path):
            continue
        absent = [fmt for fmt in algorithms if fmt not in record.digests]
        if absent:
            raise AscmhlGenerateError(f"'{record.rel_path}' has no {', '.join(absent)} digest recorded")
        item = _FileItem(
            abs_path=os.fspath(root / record.rel_path),
            rel=record.rel_path,
            stat=record.stat,
            formats=list(algorithms),
            digests={fmt: record.digests[fmt] for fmt in algorithms},
            hashdate=record.hashdate,
            created=record.created,
            modified=record.modified,
        )
        node_for(os.path.dirname(record.rel_path)).files.append(item)
        files.append(item)
    if not files:
        raise AscmhlGenerateError("nothing to record")

    level = _Level(
        prefix="", history=history, merged_ignores=merged_ignores, tree=tree, files=files, recorded=[], children=[]
    )
    _reject_walked_collisions("", tree, files)

    op_start = datetime.now(UTC)
    entries: list[VerifyEntry] = []
    file_records = _label_files(level, entries)
    dir_records: list[DirEntryOut] = []
    root_hash = None
    if directory_hashes:
        options = GenerateOptions(algorithms, True, ())
        roothash = _directory_hashes(level, options, dir_records)
        root_hash = (
            [HashEntryOut(fmt, pair[0]) for fmt, pair in roothash.items()],
            [HashEntryOut(fmt, pair[1]) for fmt, pair in roothash.items()],
        )

    manifest = ManifestOut(
        creation_date=_iso(op_start),
        process=process,
        ignore_patterns=merged_ignores,
        root_hash=root_hash,
        files=file_records,
        directories=dir_records,
        seal_context=seal_context(os.fspath(root)),
        comment=comment,
    )
    result = GenerateResult(report=VerifyReport(), generate_code=ExitCode.OK)
    _write_generation(level, manifest, op_start, result)
    if result.write_failures:
        raise AscmhlGenerateError(str(result.write_failures[0]))
    return result.manifests_written[0]
