"""
ASC MHL generation engine and manifest/chain writers.

One operation serves both `generate` and `verify`: hash every file in scope
(read-once across all requested formats, concurrency auto-tuned by
mhl_suite.hashing), label each computed hash against the loaded history -
`original` for unrecorded files, `verified`/`failed` against a recorded hash
(spec 5.6.4) - and append a new generation manifest to the history (spec 5.6.5),
initiating the history (ascmhl/ folder, generation 0001, chain file) when there
is none (spec 5.6.2).

Nested histories are generated bottom-up in the same operation: every manifest
written shares the operation's UTC start timestamp (spec 6.3), each child's new
manifest is referenced from its parent (hashlistreference, spec 6.5.5), and a
nested root's directory hashes are taken from the child's fresh roothash (spec
6.5.2 Note 1). Ignore patterns propagate downward with their scope rebased, a
new pattern that can only match inside one nested history is recorded in that
closest history alone, and a nested history the parent ignores is left alone.
Updates never propagate upward from here - that rule belongs to the rename
operation in mhl_suite.ascmhl_ops.

A run on an existing history may be narrowed to a select subset (spec 5.6.5):
only the files it covers are hashed and recorded, each in its closest history.

The writer half is shared with ascmhl_ops (rename and flatten write manifests
too): ManifestOut describes one manifest's content as MediaRecords
(mhl_suite.record - the same shape the loader reads, so a record copied forward
needs no translation) and streaming writers emit spec/XSD-conformant XML -
element order per ASCMHL.xsd, UTF-8, verbatim posix paths. Chain and collection
files share one schema and one writer (spec 7/8).

Argument and filesystem problems raise AscmhlGenerateError for the CLI to
render; history-integrity problems raise ascmhl_history.HistoryError with its
pinned 3x code. This module never prints and never exits: it streams each file's
line through the caller's `on_line` sink as that file is labelled, and the rest
of the report - notices, missing files, failures - is rendered once the run ends
(GenerateResult.lines).
"""

import contextlib
import os
import shlex
import unicodedata
from collections import Counter
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from lxml import etree

from mhl_suite import __version__, hashing
from mhl_suite._exit_codes import ExitCode
from mhl_suite.algorithms import ASC_FORMATS, FORMAT_ORDER, asc_check
from mhl_suite.ascmhl_dircheck import (
    ROOT_PATH,
    compare_pair,
    new_directory_entry,
    pair_of,
    recorded_dir_pair,
    recorded_root_pair,
    records_directory,
)
from mhl_suite.ascmhl_history import (
    ASCMHL_FOLDER,
    CHAIN_FILENAME,
    DEFAULT_IGNORE_PATTERNS,
    Generation,
    History,
    IgnoreMatcher,
    ResolvedFile,
    anchored_within,
    ascmhl_exit_code,
    collect_recorded,
    load_history,
    merged_ignore_patterns,
    nested_histories,
    normalize_ignore_pattern,
    parse_chain,
    rebase_ignore_patterns,
    scope_path,
)
from mhl_suite.errors import MhlError
from mhl_suite.ignorelist import OS_JUNK_PATTERNS
from mhl_suite.osutils import (
    DirNode,
    TerminalLine,
    colliding_identity_groups,
    current_username,
    discard,
    escape_unrecordable,
    filename_timestamp,
    friendly_hostname,
    normalization_hint,
    replace_file,
    seal_context,
    sync_to_disk,
    unrecordable,
    unrecordable_names,
    unrecordable_names_refusal,
    walk_tree,
)
from mhl_suite.record import HashEntry, MediaRecord, compute_entries, file_dates, iso_timestamp
from mhl_suite.sorting import sort_key
from mhl_suite.subset import NO_WHOLE_DIRECTORY_NOTICE, SubsetError
from mhl_suite.verify import (
    HashComparison,
    OnLine,
    Status,
    VerifyEntry,
    VerifyReport,
    progress_line,
    render_generate_lines,
    unscannable_directory_entry,
    unusable_hash_entry,
    verify_exit_code,
)
from mhl_suite.xmlutil import serialize

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence

    from mhl_suite.osutils import TreeWalk
    from mhl_suite.subset import Subset


class AscmhlGenerateError(MhlError):
    """The operation cannot proceed (bad arguments, unusable target)."""


# -----------------------------------------------------------------------------
# Manifest description (what one generation records)
# -----------------------------------------------------------------------------


@dataclass
class ManifestOut:
    """Everything one generation manifest records."""

    creation_date: str  # ISO-8601 UTC; the operation's start instant
    process: str  # in-place | transfer | flatten
    ignore_patterns: "Sequence[str]" = ()
    # (content entries, structure entries) for the scope root, or None when
    # directory hashes were not computed.
    root_hash: "tuple[list[HashEntry], list[HashEntry]] | None" = None
    # The <hash> and <directoryhash> records, in any order (the writer sorts).
    records: "list[MediaRecord]" = field(default_factory=list)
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
    return f"{number:04d}_{folder_name}_{filename_timestamp(op_start)}.mhl"


def _format_sorted(entries: "Iterable[HashEntry]") -> "list[HashEntry]":
    """Hash-format elements in the XSD sequence order (unknown formats rejected)."""
    return sorted(entries, key=lambda e: FORMAT_ORDER.index(e.fmt))


def _hash_format_element(entry: HashEntry) -> "etree._Element":
    element = etree.Element(entry.fmt)
    element.text = entry.digest
    if entry.action is not None:
        element.set("action", entry.action)
    if entry.hashdate is not None:
        element.set("hashdate", entry.hashdate)
    return element


def _path_element(parent: "etree._Element", record: MediaRecord) -> None:
    path = etree.SubElement(parent, "path")
    path.text = record.path
    if record.size is not None and not record.is_directory:
        path.set("size", str(record.size))
    if record.creation_date is not None:
        path.set("creationdate", record.creation_date)
    if record.last_modification_date is not None:
        path.set("lastmodificationdate", record.last_modification_date)


def _creatorinfo_element(creation_date: str, comment: "str | None" = None) -> "etree._Element":
    """
    The <creatorinfo> block. Kept symmetric with the classic seal's: creation date,
    hostname and tool (XSD-required) plus one plain author element carrying
    the username, and the optional <comment> last (XSD sequence order). Host,
    user and comment come from outside and are free text: what XML cannot carry
    goes in escaped.
    """
    info = etree.Element("creatorinfo")
    etree.SubElement(info, "creationdate").text = creation_date
    etree.SubElement(info, "hostname").text = escape_unrecordable(friendly_hostname())
    tool = etree.SubElement(info, "tool")
    tool.text = "mhl-suite"
    tool.set("version", __version__)
    etree.SubElement(info, "author").text = escape_unrecordable(current_username())
    if comment is not None:
        etree.SubElement(info, "comment").text = escape_unrecordable(comment)
    return info


# Our namespace for the hashlist-level <metadata> slot (MetadataType is an
# anyType wildcard - the schema's sanctioned extension point). Namespaced so it
# can never collide with another vendor's metadata, and validates where bare
# foreign elements (e.g. ShotPut's preIngestPath inside <hash>) do not.
_SEALCONTEXT_NS = "urn:mhl-suite:sealcontext:1"


def _metadata_element(context: "dict[str, str]") -> "etree._Element":
    """
    The <metadata> block: one mhls:sealcontext element, fields as attributes,
    their values free text like creatorinfo's.
    """
    metadata = etree.Element("metadata")
    seal = etree.SubElement(metadata, f"{{{_SEALCONTEXT_NS}}}sealcontext", nsmap={"mhls": _SEALCONTEXT_NS})
    for key, value in context.items():
        seal.set(key, escape_unrecordable(value))
    return metadata


def _directory_hash_containers(
    parent: "etree._Element", content: "list[HashEntry]", structure: "list[HashEntry]"
) -> None:
    """
    The <content> and <structure> containers of a DirectoryHashType (roothash
    and directoryhash alike).
    """
    for tag, entries in (("content", content), ("structure", structure)):
        container = etree.SubElement(parent, tag)
        for entry in _format_sorted(entries):
            container.append(_hash_format_element(entry))


def _processinfo_element(manifest: ManifestOut) -> "etree._Element":
    info = etree.Element("processinfo")
    etree.SubElement(info, "process").text = manifest.process
    if manifest.root_hash is not None:
        _directory_hash_containers(etree.SubElement(info, "roothash"), *manifest.root_hash)
    if manifest.ignore_patterns:
        ignore = etree.SubElement(info, "ignore")
        for pattern in manifest.ignore_patterns:
            etree.SubElement(ignore, "pattern").text = pattern
    return info


def _record_element(record: MediaRecord) -> "etree._Element":
    """One <hash> (file) or <directoryhash> element."""
    if record.is_directory:
        element = etree.Element("directoryhash")
        _path_element(element, record)
        _directory_hash_containers(element, record.dir_content, record.dir_structure)
    else:
        element = etree.Element("hash")
        _path_element(element, record)
        for entry in _format_sorted(record.entries):
            element.append(_hash_format_element(entry))
    if record.previous_path is not None:
        etree.SubElement(element, "previousPath").text = record.previous_path
    return element


def write_manifest(file_path: "str | Path", manifest: ManifestOut) -> None:
    """
    Stream one generation manifest to `file_path` (opened exclusively - a
    pre-existing file raises FileExistsError rather than being clobbered).
    """
    created = False
    try:
        with open(file_path, "xb") as fh:
            created = True
            fh.writelines(_manifest_parts(manifest))
            sync_to_disk(fh)
    except BaseException:
        if created:  # never remove a file this call did not create
            discard(file_path)
        raise


def manifest_bytes(manifest: ManifestOut) -> bytes:
    """One generation manifest as bytes, exactly as write_manifest writes it."""
    return b"".join(_manifest_parts(manifest))


def _manifest_parts(manifest: ManifestOut) -> "Iterator[bytes]":
    """
    The manifest document piece by piece. Records are interleaved in path order
    inside <hashes>; hash-format children follow the XSD sequence order.
    """
    yield b'<?xml version="1.0" encoding="UTF-8"?>\n<hashlist version="2.0" xmlns="urn:ASC:MHL:v2.0">\n'
    yield serialize(_creatorinfo_element(manifest.creation_date, manifest.comment))
    yield serialize(_processinfo_element(manifest))
    yield from _hashes_parts(manifest)
    if manifest.seal_context:
        yield serialize(_metadata_element(manifest.seal_context))
    if manifest.references:
        yield b"  <references>\n"
        for rel_path, c4_digest in manifest.references:
            ref = etree.Element("hashlistreference")
            etree.SubElement(ref, "path").text = rel_path
            etree.SubElement(ref, "c4").text = c4_digest
            yield serialize(ref, level=2)
        yield b"  </references>\n"
    yield b"</hashlist>\n"


def _hashes_parts(manifest: ManifestOut) -> "Iterator[bytes]":
    """
    The <hashes> block, omitted entirely when there is nothing to record.

    Files and directories are merged into one mhl_suite.sorting order, which
    puts each directory immediately ahead of its own subtree and ahead of its
    siblings' files.
    """
    if not manifest.records:
        return
    ordered = sorted(manifest.records, key=lambda r: sort_key(r.path, is_dir=r.is_directory))
    yield b"  <hashes>\n"
    yield from (serialize(_record_element(record), level=2) for record in ordered)
    yield b"  </hashes>\n"


def write_directory_file(file_path: "str | Path", entries: "list[tuple[str, str, str]]") -> None:
    """
    Write an ASC MHL directory document - the chain file (spec 7) and the
    collection file (spec 8) share this schema. `entries` are (manifest path,
    hash format, digest) triples in order; sequencenr runs from 1 (spec 7.4.1).
    The document indexes a whole history or collection, so it is replaced
    atomically.
    """
    replace_file(file_path, directory_file_bytes(entries))


def directory_file_bytes(entries: "list[tuple[str, str, str]]") -> bytes:
    """The directory document write_directory_file writes, as bytes."""
    parts = [b'<?xml version="1.0" encoding="UTF-8"?>\n<ascmhldirectory xmlns="urn:ASC:MHL:DIRECTORY:v2.0">\n']
    for number, (rel_path, fmt, digest) in enumerate(entries, start=1):
        element = etree.Element("hashlist")
        element.set("sequencenr", str(number))
        etree.SubElement(element, "path").text = rel_path
        etree.SubElement(element, fmt).text = digest
        parts.append(serialize(element))
    parts.append(b"</ascmhldirectory>\n")
    return b"".join(parts)


def append_directory_entry(file_path: Path, rel_path: str, fmt: str, digest: str) -> None:
    """Append one entry to a chain/collection file, creating it when absent (sequencenr stays continuous)."""
    existing = parse_chain(file_path) if file_path.exists() else []
    write_directory_file(file_path, [*existing, (rel_path, fmt, digest)])


def record_in_directory_file(directory_file: Path, manifest_path: Path) -> str:
    """
    Hash a written manifest (C4, the chain's format) and append it to
    `directory_file`; returns the digest.
    """
    c4_digest = hashing.get_hashes(os.fspath(manifest_path), [ASC_FORMATS["c4"].factory])[0]
    append_directory_entry(directory_file, manifest_path.name, "c4", c4_digest)
    return c4_digest


def _next_number(history: History) -> int:
    return history.generations[-1].number + 1 if history.generations else 1


def next_generation_path(history: History, op_start: datetime) -> Path:
    """
    Where `history`'s next generation manifest goes: its ascmhl/ folder, next
    sequence number, spec 6.3 naming.
    """
    return history.root / ASCMHL_FOLDER / manifest_filename(_next_number(history), history.root.name, op_start)


@dataclass(frozen=True)
class NextGeneration:
    """
    The next generation of a History as bytes for a caller storing it elsewhere.
    """

    filename: str  # the manifest's name in ascmhl/
    manifest: bytes
    c4: str  # the manifest's digest, as the chain records it
    chain: bytes  # the chain extended by the manifest


def next_generation(
    history: History, manifest: ManifestOut, op_start: datetime, *, folder_name: "str | None" = None
) -> NextGeneration:
    """
    Assemble `history`'s next generation without writing it: the manifest named
    by spec 6.3 (`folder_name` when the History's root does not carry the
    folder's name), its C4, and the History's chain extended by it. Pure; the
    caller stores both where its History lives.
    """
    number = _next_number(history)
    filename = manifest_filename(number, history.root.name if folder_name is None else folder_name, op_start)
    data = manifest_bytes(manifest)
    hasher = ASC_FORMATS["c4"].factory()
    hasher.update(data)
    c4 = hasher.hexdigest()
    return NextGeneration(filename, data, c4, directory_file_bytes([*history.chain, (filename, "c4", c4)]))


def append_generation(history: History, manifest: ManifestOut, op_start: datetime) -> "tuple[Path, str]":
    """
    Write the next generation manifest of `history` (the ascmhl/ folder created
    when initiating) and extend its chain. Returns (manifest path, its C4
    digest). OSError propagates: the caller decides whether a write failure is
    fatal.
    """
    manifest_path = next_generation_path(history, op_start)
    manifest_path.parent.mkdir(exist_ok=True)
    write_manifest(manifest_path, manifest)
    return manifest_path, record_in_directory_file(manifest_path.parent / CHAIN_FILENAME, manifest_path)


# -----------------------------------------------------------------------------
# The generate/verify engine
# -----------------------------------------------------------------------------


DEFAULT_ALGORITHM = min(ASC_FORMATS, key=lambda name: ASC_FORMATS[name].rank)


@dataclass(frozen=True)
class GenerateOptions:
    """
    What a generate/verify-append operation computes and records. Empty
    `algorithms` means the history's own. `directory_hashes` records directory
    hashes and compares them against the history's. `process` is the
    generation's processinfo (spec 5.6.2; `transfer` when a transfer tool
    records what it read back at the destination), `comment` its creatorinfo
    comment. `seal_context`, when given, is recorded as the manifest's
    sealcontext instead of the root's own volume facts (osutils.seal_context) -
    for a tree that is not on the volume it is read from, e.g. a bucket's
    objects compared through a mirror of their History.
    """

    algorithms: "tuple[str, ...]" = ()
    directory_hashes: bool = False
    ignore_patterns: "tuple[str, ...]" = ()
    process: str = "in-place"
    comment: "str | None" = None
    seal_context: "Mapping[str, str] | None" = None


@dataclass
class GenerateResult:
    """
    The outcome of one generate/verify operation. `report.code` carries the
    verify-semantics exit code (the pinned precedence, unknown files included);
    `generate_code` treats newly recorded files as the point of the operation
    rather than drift, and a clean verification whose generation could not be
    written as ERROR. `write_failures` lists the manifests that could not be
    written (e.g. a read-only volume); the hashing results stay valid.
    """

    report: VerifyReport
    generate_code: ExitCode
    manifests_written: "list[Path]" = field(default_factory=list)
    write_failures: "list[TerminalLine]" = field(default_factory=list)
    # Whether the per-file lines already reached an `on_line` sink as the run
    # produced them, so `lines` does not repeat them.
    streamed: bool = False

    def lines(self, verbose: bool) -> list[str]:
        """
        The terminal lines a generate front end prints once the run is over: the
        report - minus whatever was streamed live - then (verbose) each manifest
        written.
        """
        out = render_generate_lines(self.report, verbose, streamed=self.streamed)
        if verbose:
            out.extend(f"Created new generation: {m}" for m in self.manifests_written)
        return out


@dataclass
class _FileItem:
    """
    One file of a level's scope on its way into the manifest: the record being
    built (path, size and dates known from the walk or the caller; entries
    filled once hashed and labelled), where to read it, what the history already
    says about it, and which formats to compute.
    """

    abs_path: str
    record: MediaRecord
    recorded: "ResolvedFile | None" = None
    formats: "list[str]" = field(default_factory=list)
    hashed: "list[HashEntry]" = field(default_factory=list)  # compute_entries' result, unlabelled

    @property
    def rel(self) -> str:
        return self.record.path

    @property
    def digests(self) -> "dict[str, str]":
        return {e.fmt: e.digest for e in self.hashed}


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
    recorded: "list[ResolvedFile]"
    children: "list[_Level]"
    unreadable: "list[tuple[str, str]]" = field(default_factory=list)  # (rel dir, os error)
    skipped: "list[tuple[str, str]]" = field(default_factory=list)  # (rel, reason): not a file, or vanished
    # Whether a generation here would hold anything a manifest may carry - a
    # hash or directory-hash record, a reference to a child's new generation,
    # or, for an existing history only, an ignore pattern new to it.
    records_something: bool = True
    records: "list[MediaRecord]" = field(default_factory=list)
    # Outcome, filled during assembly:
    roothash: "dict[str, tuple[str, str]] | None" = None
    manifest_path: "Path | None" = None
    manifest_c4: "str | None" = None


def _history_root(root: "str | Path") -> Path:
    """
    `root` absolute, or AscmhlGenerateError when it cannot take a generation: it
    is absent (with the normalization hint), a file, or a directory no
    generation can be named after (reject_unrecordable_root).
    """
    root = Path(os.path.abspath(os.fspath(root)))
    if not root.exists():
        raise AscmhlGenerateError("not found", subject=root, hint=normalization_hint(root))
    if not root.is_dir():
        raise AscmhlGenerateError("is not a directory", subject=root)
    reject_unrecordable_root(root)
    return root


def reject_unrecordable_root(root: Path) -> None:
    """
    AscmhlGenerateError for a history root whose own name no manifest can record
    (osutils.unrecordable): each generation is named after its directory, and
    the chain file records that name.
    """
    if (reason := unrecordable(root.name)) is not None:
        raise AscmhlGenerateError(
            f"cannot take a generation: its name cannot be recorded in an MHL ({reason})",
            subject=root,
            hint="Each generation is named after its directory, and the chain file records that name: rename it.",
        )


def _recorded_algorithms(history: History) -> "tuple[str, ...]":
    """
    The format an unqualified generate continues in: the top-ranked of the
    formats a default verify checks the recorded files in. One format, so a
    history recorded in several converges on the best of them rather than
    forking further; each recorded file is still verified in a format it has
    (see _scan_level). Empty for a fresh history.
    """
    recorded = collect_recorded(history, IgnoreMatcher(history))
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
    return History(root=root, generations=[], children=nested_histories(root))


def _inherited_ignores(history: History) -> "list[str]":
    """
    The patterns a generation starts from: the latest recorded list, or - for a
    history being initiated - the mandatory defaults plus the OS-junk names.
    """
    if history.generations:
        return history.latest_ignore_patterns()
    return [*DEFAULT_IGNORE_PATTERNS, *OS_JUNK_PATTERNS]


def _level_view(history: History, effective: "list[str]") -> History:
    """
    This level's records viewed in isolation (no children - nested histories
    are their own levels) with the ignore patterns in force for this operation
    staged as a pending generation, so the loader's ignore matcher and record
    collector apply exactly what governs this run at this level.
    """
    pending = Generation(
        number=(history.generations[-1].number + 1 if history.generations else 1),
        file_path=history.root / ASCMHL_FOLDER / "pending",
        records=[],
        ignore_patterns=effective,
    )
    return History(root=history.root, generations=[*history.generations, pending])


def _reject_unsealable_names(prefix: str, tree: "_DirItem", files: "list[_FileItem]") -> None:
    """
    Abort the generate (AscmhlGenerateError) over walked names - file or
    directory - a manifest cannot hold: first those XML cannot record at all,
    then those that share one NFC identity - such pairs cannot be told apart by
    verify's equivalence fallback or by normalizing tools, and they merge on the
    first copy to APFS/HFS+ (see colliding_identity_groups). Runs before any
    hashing.
    """
    walked_rels = [item.rel for item in files]
    stack = [tree]
    while stack:
        node = stack.pop()
        stack.extend(node.subdirs)
        if node.rel:
            walked_rels.append(node.rel)
    if names := unrecordable_names(scope_path(prefix, rel) for rel in walked_rels):
        message, hint = unrecordable_names_refusal(names)
        raise AscmhlGenerateError(message, hint=hint)
    collisions = colliding_identity_groups(walked_rels)
    if not collisions:
        return
    lines = []
    for group in sorted(collisions, key=lambda g: sort_key(g[0])):
        scoped = [scope_path(prefix, r) for r in group]
        lines.append(f"{len(group)} names are Unicode-equivalent forms of the same name:")
        lines.extend(f"    {r}  ({r.encode('utf-8')!r})" for r in scoped)
    raise AscmhlGenerateError(lines, hint="Rename the files so no two names are equivalent, and retry.")


def _reject_unrecordable_patterns(patterns: "Iterable[str]") -> None:
    """
    Abort the generate (AscmhlGenerateError) over an ignore pattern a manifest
    cannot record: a generation records its patterns, and every later run
    applies them as recorded.
    """
    for pattern in patterns:
        if (reason := unrecordable(pattern)) is not None:
            raise AscmhlGenerateError(
                f"ignore pattern {os.fsencode(pattern)!r} cannot be recorded in an MHL ({reason})",
                hint="A generation records its ignore patterns: write ? in place of each character it cannot record.",
            )


def _walk_skip(matcher: IgnoreMatcher, prefix: str, subset: "Subset | None") -> "Callable[[str, str, bool], bool]":
    """
    A level walk's skip rule: what its ignore patterns exclude (directories
    matched with a trailing slash) and, with `subset`, whatever lies outside it.
    """

    def skip(_abs_path: str, rel: str, is_dir: bool) -> bool:
        if matcher.match_file(rel + "/" if is_dir else rel):
            return True
        return subset is not None and subset.prunes(scope_path(prefix, rel), is_dir)

    return skip


def _narrowed(
    subset: "Subset", prefix: str, recorded: "list[ResolvedFile]", skipped: "list[tuple[str, str]]"
) -> "tuple[list[ResolvedFile], list[tuple[str, str]]]":
    """
    A level's recorded set and walk skips narrowed to what `subset` covers: so
    its completeness is judged within the subset, and the entries a directory
    listed on the way into it reports beside it are no concern of the run.
    """
    return (
        [r for r in recorded if subset.covers(scope_path(prefix, r.path))],
        [(rel, reason) for rel, reason in skipped if subset.covers(scope_path(prefix, rel))],
    )


def _supplied_digests(
    precomputed: "Mapping[str, Sequence[HashEntry]]", prefix: str, files: "list[_FileItem]"
) -> "dict[str, Sequence[HashEntry]]":
    """
    The supplied digests of a level's walked files, by the files' level-relative
    paths: looked up by the walked bytes first, then by NFC identity while
    exactly one key carries it.
    """
    by_identity: dict[str, str | None] = {}
    for key in precomputed:
        identity = unicodedata.normalize("NFC", key)
        by_identity[identity] = None if identity in by_identity else key
    supplied: dict[str, Sequence[HashEntry]] = {}
    missing: list[str] = []
    for item in files:
        scoped = scope_path(prefix, item.rel)
        key = scoped if scoped in precomputed else by_identity.get(unicodedata.normalize("NFC", scoped))
        if key is None:
            missing.append(scoped)
        else:
            supplied[item.rel] = precomputed[key]
    if missing:
        raise AscmhlGenerateError(
            f"no digest was supplied for {len(missing)} {'file' if len(missing) == 1 else 'files'} in scope: "
            + ", ".join(sorted(missing, key=sort_key)),
            hint="Supplied digests must cover every file the walk finds; narrow the run with a subset.",
        )
    return supplied


def _scan_level(
    prefix: str,
    history: History,
    options: GenerateOptions,
    propagated: "Sequence[str]",
    precomputed: "Mapping[str, Sequence[HashEntry]] | None" = None,
    walk: "TreeWalk | None" = None,
    subset: "Subset | None" = None,
) -> _Level:
    """
    Walk one level's scope (stopping at nested history roots) and collect its
    recorded set. `propagated` are the patterns this level receives from above:
    the operation's own at the top, and at a nested level the parent's effective
    list rebased into the child's scope - so a pattern naming a path inside the
    child means that path in the child's manifest too, and one naming a path
    outside it does not reach the child at all. `walk` is the walk seam
    (osutils.TreeWalk), handed down to every nested level.

    `subset` narrows the level to a select subset: the walk enters only what
    leads into it, the recorded set keeps only what it covers, and a nested
    history it does not reach is left out altogether.
    """
    inherited = _inherited_ignores(history)
    effective = merged_ignore_patterns(inherited, propagated)
    view = _level_view(history, effective)
    matcher = IgnoreMatcher(view)
    recorded = collect_recorded(view, matcher)
    child_roots = {os.fspath(child.root): child for child in history.children}

    files: list[_FileItem] = []
    unreadable: list[tuple[str, str]] = []
    skipped: list[tuple[str, str]] = []
    root_abs = os.fspath(history.root)

    def on_skip(rel: str, reason: str, is_warning: bool) -> None:
        (unreadable if is_warning else skipped).append((rel, reason))

    def to_item(node: DirNode) -> _DirItem:
        item = _DirItem(rel=node.rel, stat=node.stat, child_history=child_roots.get(node.abs_path))
        for abs_path, rel, entry_stat in node.files:
            created, modified = file_dates(entry_stat)
            record = MediaRecord(rel, size=entry_stat.st_size, creation_date=created, last_modification_date=modified)
            file_item = _FileItem(abs_path=abs_path, record=record)
            item.files.append(file_item)
            files.append(file_item)
        item.subdirs = [to_item(sub) for sub in node.subdirs]
        return item

    # walk_tree resolved at call time (module global) so test monkeypatches bite.
    skip = _walk_skip(matcher, prefix, subset)
    tree = to_item((walk or walk_tree)(root_abs, skip=skip, stop_at=child_roots, on_skip=on_skip))
    if subset is not None:
        recorded, skipped = _narrowed(subset, prefix, recorded, skipped)

    # The walk runs in filesystem order and stays that way: _hash_and_label
    # orders every level's files together, which is what fixes hashing, manifest
    # and report order alike. Everything else that reaches the report
    # (unreadable, skipped) is sorted once after the levels merge, and the
    # _DirItem tree needs no order at all - its only consumer is the directory
    # hash, which sorts its own child digests.
    _reject_unsealable_names(prefix, tree, files)
    supplied = None if precomputed is None else _supplied_digests(precomputed, prefix, files)

    recorded_by_path = {r.path: r for r in recorded}
    # Equivalence fallback for records whose byte form differs from the walk
    # (another tool's form, or a name whose form drifted in a round-trip): match
    # on NFC identity, but only while exactly one record carries that identity -
    # two records sharing it map to None and the file gets a fresh original
    # instead of a guessed lineage. The walked side is collision-free per the
    # guard above.
    recorded_by_identity: dict[str, ResolvedFile | None] = {}
    for r in recorded:
        identity = unicodedata.normalize("NFC", r.path)
        recorded_by_identity[identity] = None if identity in recorded_by_identity else r
    for item in files:
        item.recorded = recorded_by_path.get(item.rel)
        if item.recorded is None:
            item.recorded = recorded_by_identity.get(unicodedata.normalize("NFC", item.rel))
        if supplied is not None:  # checked elsewhere against the bytes read: nothing to hash
            item.hashed = [replace(e, action=None) for e in supplied[item.rel]]
            item.formats = [e.fmt for e in item.hashed]
            continue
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

    children = []
    child_rels = []
    for child in history.children:
        child_rel = child.root.relative_to(history.root).as_posix()
        if subset is not None and not subset.reaches(scope_path(prefix, child_rel)):
            continue
        if matcher.match_file(child_rel + "/"):
            skipped.append((child_rel, "ignored, nested history left as is"))
            continue
        child_rels.append(child_rel)
        children.append(
            _scan_level(
                scope_path(prefix, child_rel),
                child,
                options,
                rebase_ignore_patterns(effective, child_rel),
                precomputed,
                walk,
                subset,
            )
        )
    kept = [p for p in propagated if not any(anchored_within(p, rel) for rel in child_rels)]
    recorded_patterns = merged_ignore_patterns(inherited, kept)
    new_patterns = set(recorded_patterns) - set(merged_ignore_patterns(inherited))
    return _Level(
        prefix=prefix,
        history=history,
        merged_ignores=recorded_patterns,
        tree=tree,
        files=files,
        recorded=recorded,
        children=children,
        unreadable=unreadable,
        skipped=skipped,
        records_something=bool(
            files
            or any(child.records_something for child in children)
            or (options.directory_hashes and _covered_directories(tree, prefix, subset))
            or (history.generations and new_patterns and (subset is None or bool(options.ignore_patterns)))
        ),
    )


def _covered_directories(tree: _DirItem, prefix: str, subset: "Subset | None") -> bool:
    """
    Whether the walked tree holds a directory a directory-hash record may be
    written for: any, or with `subset` one it covers wholly.
    """
    pending = list(tree.subdirs)
    while pending:
        node = pending.pop()
        if subset is None or subset.covers(scope_path(prefix, node.rel)):
            return True
        pending.extend(node.subdirs)
    return False


def _flatten_levels(level: _Level) -> "list[_Level]":
    out = [level]
    for child in level.children:
        out.extend(_flatten_levels(child))
    return out


def _hash_and_label(
    levels: "list[_Level]",
    options: GenerateOptions,
    entries: "list[VerifyEntry]",
    *,
    precomputed: "Mapping[str, Sequence[HashEntry]] | None" = None,
    on_progress: "Callable[[int], None] | None" = None,
    on_total: "Callable[[int], None] | None" = None,
    on_line: "OnLine | None" = None,
) -> None:
    """
    Hash every file of every level in one adaptive run (record.compute_entries:
    read-once across each file's formats, per Implementation Guidelines 2.3,
    hashdate stamped per file) and label each one the moment its digests land -
    its report entry appended to `entries`, its record to the owning level, and
    its line handed to `on_line` while the rest of the run is still hashing. The
    requested formats drive the parallelism decision.

    `on_total`, if given, is called once with the byte volume about to be hashed
    (every file on disk, recorded or new) before hashing starts. Sizes come from
    the scan's cached stats, so this reads nothing extra.
    """
    items = sorted(
        ((level, item) for level in levels for item in level.files),
        key=lambda pair: sort_key(scope_path(pair[0].prefix, pair[1].rel)),
    )
    if not items:
        return
    if precomputed is not None:
        for level, item in items:
            _label(level, item, entries, on_line)
        return
    sizes = [item.record.size or 0 for _level, item in items]
    if on_total is not None:
        on_total(sum(sizes))
    hashed = compute_entries(
        [item.abs_path for _level, item in items],
        sizes,
        [item.formats for _level, item in items],
        calibrate=options.algorithms,
        on_progress=on_progress,
    )
    for (level, item), computed in zip(items, hashed, strict=True):
        item.hashed = computed
        _label(level, item, entries, on_line)


def _label(level: _Level, item: _FileItem, entries: "list[VerifyEntry]", on_line: "OnLine | None") -> None:
    """
    File one hashed file's outcome: its report entry, its record on the level
    (unless nothing may be recorded for it), and its line to the sink.
    """
    entry, record = _label_file(level.prefix, item)
    entries.append(entry)
    if record is not None:
        level.records.append(record)
    if on_line is not None and (line := progress_line(entry)) is not None:
        on_line(line)


def _label_file(prefix: str, item: _FileItem) -> "tuple[VerifyEntry, MediaRecord | None]":
    """
    Label one hashed file: the report entry it produces and the record to write,
    or None when nothing may be recorded for it. An unrecorded file records
    `original` hashes. A recorded file is verified against every computed format
    the history holds a usable digest for; a computed format with no recorded
    digest takes the file's verdict, since it was computed from the bytes that
    verdict describes (spec 5.6.4/6.5.1). Any failed comparison fails the file.
    """
    item_path = scope_path(prefix, item.rel)
    recorded = item.recorded
    original = recorded.original if recorded is not None else None
    if recorded is not None and original is None:
        # Recorded, but nothing usable to verify against (spec 5.6.4): an
        # unsuccessful verification, and no new record is written.
        return unusable_hash_entry(item_path), None

    actions: dict[str, str] = {}
    comparisons = []
    expected_by_format = dict(recorded.usable) if recorded is not None else {}
    for fmt, computed in item.digests.items():
        expected = expected_by_format.get(fmt)
        if expected is None:
            continue
        ok = asc_check(fmt, expected).matches(computed)
        comparisons.append(HashComparison(tag=fmt, expected=expected, computed=computed, ok=ok))
        actions[fmt] = "verified" if ok else "failed"
    if recorded is None or not comparisons:
        # Unrecorded - or, with precomputed digests only, recorded in none of
        # the formats checked (a recorded file above always gets one computed).
        verdict = "original"
        entry = VerifyEntry(path=item_path, status=Status.NEW, actual_size=item.record.size)
    else:
        matched = all(c.ok for c in comparisons)
        verdict = "verified" if matched else "failed"
        entry = VerifyEntry(
            path=item_path,
            status=Status.OK if matched else Status.MISMATCH,
            hashes=comparisons,
            recorded_size=recorded.size,
            actual_size=item.record.size,
        )
    item.record.entries = [replace(e, action=actions.get(e.fmt, verdict)) for e in item.hashed]
    return entry, item.record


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
            entries.append(
                VerifyEntry(path=scope_path(level.prefix, r.path), status=Status.MISSING, is_directory=r.is_directory)
            )
    entries.extend(
        unscannable_directory_entry(scope_path(level.prefix, rel_dir), reason) for rel_dir, reason in level.unreadable
    )


def _pair_entries(pairs: "dict[str, tuple[str, str]]") -> "tuple[list[HashEntry], list[HashEntry]]":
    """
    A directory's per-format (content, structure) digest pairs as its (content
    entries, structure entries).
    """
    return (
        [HashEntry(fmt, content) for fmt, (content, _structure) in pairs.items()],
        [HashEntry(fmt, structure) for fmt, (_content, structure) in pairs.items()],
    )


def _directory_hashes(
    level: _Level,
    options: GenerateOptions,
    records: "list[MediaRecord]",
    entries: "list[VerifyEntry]",
    subset: "Subset | None" = None,
) -> "dict[str, tuple[str, str]]":
    """
    Compute content/structure hashes bottom-up for every directory of the
    level's scope (spec 6.5.2 + Appendix G), taking a nested history root's pair
    from that child's fresh roothash (spec 6.5.2 Note 1). Returns the scope
    root's pair per format - empty when the root is not wholly inside `subset`.

    Each pair is also compared against the newest usable pair the history
    records for that directory (mhl_suite.ascmhl_dircheck) and an empty
    directory the history does not record is reported as new. A directory with
    an unreadable directory beneath it is recorded but not compared: its pair
    left out whatever could not be listed. With `subset`, a directory it only
    partly covers folds a pruned walk, so it is neither recorded nor compared.
    """
    unreadable = {rel for rel, _reason in level.unreadable}

    def compute(node: _DirItem) -> "tuple[dict[str, tuple[str, str]], bool]":
        """The node's pair per format, and whether everything beneath it was read."""
        covered = subset is None or subset.covers(scope_path(level.prefix, node.rel))
        if node.child_history is not None:
            # A nested history root: its pair is the child's fresh roothash
            # (spec 6.5.2 Note 1), recorded here like any other directory - or
            # nothing, when the child's own root was only partly covered.
            child_level = next(c for c in level.children if c.history is node.child_history)
            pair, complete = child_level.roothash or {}, not child_level.unreadable
            covered = covered and bool(pair)
        else:
            sub_hashes = [(sub, *compute(sub)) for sub in node.subdirs]
            complete = (node.rel or ".") not in unreadable and all(ok for _sub, _h, ok in sub_hashes)
            if not covered:
                return {}, complete
            pair = {
                fmt: pair_of(
                    fmt,
                    [(os.path.basename(item.rel), item.digests[fmt]) for item in node.files],
                    [(os.path.basename(sub.rel), h[fmt]) for sub, h, _ok in sub_hashes],
                )
                for fmt in options.algorithms
            }
        if not covered:
            return {}, complete
        _check_directory(level, node, pair, complete, entries)
        if node.rel:  # the scope root is recorded as <roothash>, not a record
            created, modified = (None, None) if node.stat is None else file_dates(node.stat)
            content_entries, structure_entries = _pair_entries(pair)
            records.append(
                MediaRecord(
                    path=node.rel,
                    is_directory=True,
                    creation_date=created,
                    last_modification_date=modified,
                    dir_content=content_entries,
                    dir_structure=structure_entries,
                )
            )
        return pair, complete

    return compute(level.tree)[0]


def _check_directory(
    level: _Level, node: _DirItem, pair: "dict[str, tuple[str, str]]", complete: bool, entries: "list[VerifyEntry]"
) -> None:
    """
    File one directory's comparison against the history: a match or mismatch
    entry, or a new-directory entry for an empty directory the history does not
    record.
    """
    if not node.rel:
        recorded = recorded_root_pair(level.history) if not level.prefix else None
    else:
        recorded = recorded_dir_pair(level.history, node.rel)
        empty = not node.files and not node.subdirs and node.child_history is None
        if recorded is None and empty and complete and not records_directory(level.history, node.rel):
            entries.append(new_directory_entry(scope_path(level.prefix, node.rel)))
    if recorded is not None and complete:
        path = scope_path(level.prefix, node.rel) if node.rel else ROOT_PATH
        if (entry := compare_pair(path, pair, recorded)) is not None:
            entries.append(entry)


def _write_generation(level: _Level, manifest: ManifestOut, op_start: datetime, result: GenerateResult) -> None:
    """Write the level's new manifest and chain entry; a write failure is reported, never fatal here."""
    manifest_path = next_generation_path(level.history, op_start)
    try:
        _, c4_digest = append_generation(level.history, manifest, op_start)
    except OSError as exc:
        # A manifest written but not chained would load as unchained (34):
        # leave nothing behind.
        discard(manifest_path)
        result.write_failures.append(
            TerminalLine(f"cannot write new generation {manifest_path}: ", str(exc.strerror or exc))
        )
        return
    level.manifest_path = manifest_path
    level.manifest_c4 = c4_digest
    result.manifests_written.append(manifest_path)


def _assemble_level(
    level: _Level,
    options: GenerateOptions,
    op_start: datetime,
    result: GenerateResult,
    entries: "list[VerifyEntry]",
    *,
    subset: "Subset | None" = None,
) -> None:
    """Generate one level bottom-up (children first)."""
    for child in level.children:
        _assemble_level(child, options, op_start, result, entries, subset=subset)

    records = level.records  # labelled as each file was hashed
    _completeness(level, entries)

    root_hash = None
    if options.directory_hashes:
        level.roothash = _directory_hashes(level, options, records, entries, subset)
        # A <roothash> "represents the entire managed data set" (spec 6.4.3):
        # a subset generation whose root is only partly covered carries none.
        root_hash = _pair_entries(level.roothash) if level.roothash else None

    references = []
    for child in level.children:
        if child.manifest_path is not None and child.manifest_c4 is not None:
            rel = child.manifest_path.relative_to(level.history.root).as_posix()
            references.append((rel, child.manifest_c4))

    if not level.records_something:
        result.report.notices.append(f"[NOTICE] {level.prefix or '.'}: nothing to record, no generation written")
        return

    manifest = ManifestOut(
        creation_date=iso_timestamp(op_start),
        process=options.process,
        ignore_patterns=level.merged_ignores,
        root_hash=root_hash,
        records=records,
        references=references,
        seal_context=(
            dict(options.seal_context)
            if options.seal_context is not None
            else seal_context(os.fspath(level.history.root))
        ),
        comment=options.comment,
    )
    _write_generation(level, manifest, op_start, result)


def generate_ascmhl(
    root: "str | Path",
    options: "GenerateOptions | None" = None,
    *,
    precomputed: "Mapping[str, Sequence[HashEntry]] | None" = None,
    walk: "TreeWalk | None" = None,
    on_progress: "Callable[[int], None] | None" = None,
    on_total: "Callable[[int], None] | None" = None,
    on_line: "OnLine | None" = None,
    subset: "Subset | None" = None,
) -> GenerateResult:
    """
    Generate a new generation for (or verify-append) the directory `root` as an
    ASC MHL managed data set: initiate or append one generation per history
    level, bottom-up, all sharing this operation's UTC start timestamp. Never
    prints, never exits.

    Raises AscmhlGenerateError for unusable arguments and lets
    ascmhl_history.HistoryError propagate for a broken existing history (the
    chain gate runs before any media is read). Manifest write failures (e.g. a
    read-only volume, Implementation Guidelines 2.7) are reported in
    `write_failures` while the verification outcome stands. A file that cannot
    be read ends the run before anything is written, with an MhlError naming
    it.

    `precomputed`, if given, holds digests already checked against the files'
    bytes elsewhere (a transfer's read, a bucket's object metadata), by path
    relative to `root` as walked, and only supplies them: nothing is read, and
    what gets recorded is still the whole scope.

    `subset`, if given, narrows the run to a select subset of an existing
    history. Only the files it covers are hashed and recorded. Opt-in directory
    hashes are compared and recorded for the directories lying wholly inside the
    subset only.

    `walk` is the walk seam (osutils.TreeWalk) every level is scanned with; the
    default reads the filesystem.

    `on_progress` receives per-chunk byte counts as files hash; `on_total`, if
    given, receives the total byte volume to be hashed once, before hashing.
    `on_line`, if given, receives each file's line as it is labelled, so a long
    run reports live rather than at the end; the remaining lines (notices,
    missing files, failures) are then rendered from the result.
    """
    options = options or GenerateOptions()
    algorithms = tuple(dict.fromkeys(options.algorithms))
    if precomputed is not None and options.directory_hashes:
        raise AscmhlGenerateError("directory hashes need every file of the tree hashed, not precomputed digests")

    root = _history_root(root)

    op_start = datetime.now(UTC)
    history = _load_root_history(root)
    if subset is not None and not history.generations:
        raise SubsetError(
            "has no ASC MHL history to append a subset to",
            subject=root,
            hint="Its first generation records every file (spec 5.6.2): run generate without --subset.",
        )
    if not algorithms:
        algorithms = _recorded_algorithms(history) or (DEFAULT_ALGORITHM,)
    patterns = tuple(normalize_ignore_pattern(p) for p in options.ignore_patterns)
    _reject_unrecordable_patterns(patterns)
    options = replace(options, algorithms=algorithms, ignore_patterns=patterns)
    if subset is not None:
        recorded_patterns = merged_ignore_patterns(_inherited_ignores(history))
        _check_patterns_reach(history, "", [p for p in patterns if p not in recorded_patterns], subset)
    top = _scan_level("", history, options, patterns, precomputed, walk, subset)
    levels = _flatten_levels(top)
    if subset is not None:
        _check_subset(subset, root, history, levels, patterns)
    # An existing history is never refused for emptiness: the run reports its
    # verdict and appends only when there is something to append.
    if (
        not history.generations
        and not top.records_something
        and not any(level.recorded or level.unreadable for level in levels)
    ):
        raise AscmhlGenerateError(
            "nothing to record",
            subject=root,
            hint="No file in scope, no nested history, no directory to hash: nothing to initiate a history with.",
        )

    result = GenerateResult(report=VerifyReport(), generate_code=ExitCode.OK, streamed=on_line is not None)
    skipped = [(scope_path(level.prefix, rel), reason) for level in levels for rel, reason in level.skipped]
    result.report.skipped = sorted(skipped, key=lambda u: sort_key(u[0]))
    if on_line is not None:  # what the walk passed over, before the first digest
        for rel, reason in result.report.skipped:
            on_line(f"[SKIP] {rel} ({reason})")

    entries: list[VerifyEntry] = []
    _hash_and_label(
        levels, options, entries, precomputed=precomputed, on_progress=on_progress, on_total=on_total, on_line=on_line
    )
    _assemble_level(top, options, op_start, result, entries, subset=subset)
    if subset is not None:
        count = sum(len(level.files) for level in levels)
        noun = "file" if count == 1 else "files"
        done = (
            f"{noun} recorded from supplied digests, nothing read"
            if precomputed
            else f"{noun} hashed, nothing else read"
        )
        result.report.notices.insert(0, f"[NOTICE] subset: {count} {done}")
        if options.directory_hashes and not any(
            _covered_directories(level.tree, level.prefix, subset) for level in levels
        ):
            result.report.notices.append(NO_WHOLE_DIRECTORY_NOTICE)

    entries.sort(key=lambda e: sort_key(e.path, is_dir=e.is_directory))
    result.report.entries = entries
    result.report.code = ascmhl_exit_code(entries)
    # Generate semantics: recording new files is the operation's purpose, so
    # Status.NEW never fails a generate; failures and absences do - and so does
    # an otherwise clean run that could not record its results.
    result.generate_code = verify_exit_code(entries)
    if result.write_failures:
        result.report.notices.extend(failure.after("[WARNING] ") for failure in result.write_failures)
        if result.generate_code == ExitCode.OK:
            result.generate_code = ExitCode.ERROR
    return result


def _effective_view(history: History, patterns: "Sequence[str]") -> History:
    """
    `history` with the run's new ignore patterns staged as a pending generation
    at its top - children kept, so a matcher over it applies what governs this
    run at every level.
    """
    view = _level_view(history, merged_ignore_patterns(_inherited_ignores(history), patterns))
    return History(root=view.root, generations=view.generations, children=history.children, chain=history.chain)


def _check_patterns_reach(history: History, prefix: str, patterns: "list[str]", subset: "Subset") -> None:
    """
    SubsetError when one of the run's new ignore patterns would be recorded in,
    or rebased into, a nested history the subset does not reach. A pattern
    naming the unreached root itself stays the parent's wholesale exclusion, and
    one anchored elsewhere never reaches it; a nested history the effective
    patterns ignore is out of scope either way.
    """
    if not patterns:
        return
    matcher = IgnoreMatcher(_level_view(history, merged_ignore_patterns(_inherited_ignores(history), patterns)))
    for child in history.children:
        rel = child.root.relative_to(history.root).as_posix()
        if matcher.match_file(rel + "/"):
            continue
        scoped = scope_path(prefix, rel)
        reaching = [p for p in patterns if rebase_ignore_patterns([p], rel)]
        if subset.reaches(scoped):
            _check_patterns_reach(child, scoped, rebase_ignore_patterns(patterns, rel), subset)
        elif reaching:
            flags = " ".join(f"-e {shlex.quote(p)}" for p in reaching)
            raise SubsetError(
                f"{flags} also applies to the nested history at '{scoped}', which the subset does not reach",
                hint=f"Add '{scoped}' to the subset, or run without --subset.",
            )


def _check_subset(
    subset: "Subset", root: Path, history: History, levels: "list[_Level]", patterns: "Sequence[str]" = ()
) -> None:
    """
    SubsetError naming every subset path that matched no file of the run before
    any byte is read.
    """
    matched = [scope_path(level.prefix, r.path) for level in levels for r in level.recorded if not r.is_directory]
    matched += [scope_path(level.prefix, item.rel) for level in levels for item in level.files]
    ignore = IgnoreMatcher(_effective_view(history, patterns))

    def known() -> "list[str]":
        return [r.path for r in collect_recorded(history, ignore) if not r.is_directory]

    subset.check(root, matched, ignored=ignore.match_file, known=known)


# -----------------------------------------------------------------------------
# Initiate a history from digests obtained elsewhere
# -----------------------------------------------------------------------------


def initiate_from_records(
    root: "str | Path",
    records: "list[MediaRecord]",
    *,
    algorithms: "Sequence[str]",
    comment: "str | None" = None,
    on_line: "OnLine | None" = None,
) -> Path:
    """
    Initiate an ASC MHL history for `root` from pre-computed records, as a
    "transfer" generation.
    """
    algorithms = tuple(dict.fromkeys(algorithms))
    picked = [
        replace(record, entries=[{e.fmt: e for e in record.entries}[fmt] for fmt in algorithms]) for record in records
    ]
    (manifest,), _entries = initiate_from_generations(
        root, [RefactoredGeneration(picked, comment=comment, process="transfer")], on_line=on_line
    )
    return manifest


@dataclass
class RefactoredGeneration:
    """One generation to initiate from digests obtained elsewhere."""

    records: "list[MediaRecord]"
    comment: "str | None" = None
    process: str = "in-place"


def initiate_from_generations(
    root: "str | Path",
    generations: "Sequence[RefactoredGeneration]",
    *,
    on_line: "OnLine | None" = None,
) -> "tuple[list[Path], list[VerifyEntry]]":
    """
    Initiate an ASC MHL history for `root` from pre-computed records, reading no
    media: one generation per entry of `generations`, in order. Returns the
    manifest paths and every record's report entry. Never prints, never exits.
    """
    root = _history_root(root)
    if (root / ASCMHL_FOLDER).exists():
        raise AscmhlGenerateError(
            "already has an ASC MHL history",
            subject=root,
            hint="Use `generate` to verify it and append a new generation.",
        )

    history = History(root=root, generations=[])
    merged_ignores = _inherited_ignores(history)
    op_start = datetime.now(UTC)
    written: list[Path] = []
    entries: list[VerifyEntry] = []
    try:
        for generation in generations:
            level = _refactored_level(history, merged_ignores, generation.records)
            for item in level.files:
                entry, record = _label_refactored(item)
                entries.append(entry)
                level.records.append(record)
                if on_line is not None and (line := progress_line(entry)) is not None:
                    on_line(line)
            manifest = ManifestOut(
                creation_date=iso_timestamp(op_start),
                process=generation.process,
                ignore_patterns=merged_ignores,
                records=level.records,
                seal_context=seal_context(os.fspath(root)),
                comment=generation.comment,
            )
            result = GenerateResult(report=VerifyReport(), generate_code=ExitCode.OK)
            _write_generation(level, manifest, op_start, result)
            if result.write_failures:
                raise AscmhlGenerateError(str(result.write_failures[0]))
            written.append(result.manifests_written[0])
            recorded = Generation(
                number=len(history.generations) + 1,
                file_path=written[-1],
                records=level.records,
                ignore_patterns=merged_ignores,
            )
            history = History(root=root, generations=[*history.generations, recorded])
    except BaseException:
        _remove_initiated(root, written)
        raise
    return written, entries


def _refactored_level(history: History, merged_ignores: "list[str]", records: "list[MediaRecord]") -> _Level:
    """
    The level one refactored generation assembles: its records as file items,
    each with what the history so far records of it, over the directory tree the
    collision guard folds over.
    """
    view = _level_view(history, merged_ignores)
    matcher = IgnoreMatcher(view)
    recorded = {r.path: r for r in collect_recorded(view, matcher)}
    tree = _DirItem(rel="", stat=None)
    nodes: dict[str, _DirItem] = {"": tree}

    def node_for(rel: str) -> _DirItem:
        node = nodes.get(rel)
        if node is None:
            node = _DirItem(rel=rel, stat=None)
            nodes[rel] = node
            node_for(os.path.dirname(rel)).subdirs.append(node)
        return node

    files: list[_FileItem] = []
    for record in sorted(records, key=lambda r: sort_key(r.path)):
        if matcher.match_file(record.path):
            continue
        item = _FileItem(
            abs_path=os.fspath(history.root / record.path),
            record=replace(record, entries=[]),
            recorded=recorded.get(record.path),
            formats=[e.fmt for e in record.entries],
            hashed=[replace(e, action=None) for e in record.entries],
        )
        node_for(os.path.dirname(record.path))
        files.append(item)
    if not files:
        raise AscmhlGenerateError("nothing to record")
    _reject_unsealable_names("", tree, files)
    return _Level(
        prefix="", history=history, merged_ignores=merged_ignores, tree=tree, files=files, recorded=[], children=[]
    )


def _label_refactored(item: _FileItem) -> "tuple[VerifyEntry, MediaRecord]":
    """
    Label one refactored file against what the history so far records of it: its
    report entry and the record to write.
    """
    expected_by_format = dict(item.recorded.usable) if item.recorded is not None else {}
    comparisons = [
        HashComparison(tag=fmt, expected=expected, computed=digest, ok=asc_check(fmt, expected).matches(digest))
        for fmt, digest in item.digests.items()
        if (expected := expected_by_format.get(fmt)) is not None
    ]
    if not comparisons:
        verdict, actions = "original", {}
        entry = VerifyEntry(path=item.rel, status=Status.NEW, actual_size=item.record.size)
    else:
        matched = all(c.ok for c in comparisons)
        verdict = "verified" if matched else "failed"
        actions = {c.tag: "verified" if c.ok else "failed" for c in comparisons}
        entry = VerifyEntry(
            path=item.rel,
            status=Status.OK if matched else Status.MISMATCH,
            hashes=comparisons,
            recorded_size=item.recorded.size if item.recorded is not None else None,
            actual_size=item.record.size,
        )
    item.record.entries = [replace(e, action=actions.get(e.fmt, verdict)) for e in item.hashed]
    return entry, item.record


def _remove_initiated(root: Path, written: "list[Path]") -> None:
    """Undo a failed initiate."""
    folder = root / ASCMHL_FOLDER
    for path in [*written, folder / CHAIN_FILENAME]:
        discard(path)
    with contextlib.suppress(OSError):
        folder.rmdir()
