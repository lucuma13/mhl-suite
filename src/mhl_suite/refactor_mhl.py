"""
The refactor engine for MHL sources: an MHL rewritten in the other dialect from
its recorded digests, reading no media.

`refactor asc` takes classic MHLs and standalone ASC MHL manifests describing
one directory, and initiates an ASC MHL history there: one generation per
manifest, oldest first. `refactor classic` takes an ASC MHL history or a
standalone manifest and writes one classic MHL of it, each file folded across
the generations by the resolver flatten and verify use.

What is taken from a source: paths, digests, sizes, dates and hashdates, as
recorded. Disk is consulted only to check that every listed file is there with
its latest recorded size - and, for a classic MHL, whose schema requires them,
for a size or modification date the source lacks, disclosed in <log>. Only files
are carried over, the new manifest records no directory hashes.

A classic <xxhash64> or <xxhash> digest is not carried into an ASC MHL: the
classic schema calls <xxhash64> little-endian, but tools have written either
byte order under it (verify accepts both), and <xxhash> may be 32-bit. With no
media read, its ASC <xxh64> form cannot be known; <xxhash64be> can.
"""

import os
import stat
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from lxml import etree

from mhl_suite._exit_codes import ExitCode
from mhl_suite.algorithms import ALGORITHMS, CLASSIC_NAMES
from mhl_suite.ascmhl_generate import RefactoredGeneration, initiate_from_generations
from mhl_suite.ascmhl_history import (
    ASCMHL_FOLDER,
    History,
    IgnoreMatcher,
    collect_recorded,
    load_history,
    load_manifest,
)
from mhl_suite.classic_seal import SealResult, exclude_spec, exclusion_note, is_excluded, seal_classic_records
from mhl_suite.classic_verify import AscManifestError, MalformedManifestError, NotManifestError, UnreadableManifestError
from mhl_suite.discovery import AscmhlHistory, classify, is_chain_file
from mhl_suite.errors import MhlError
from mhl_suite.ignorelist import is_os_junk
from mhl_suite.osutils import normalization_variant_on_disk, relative_posix
from mhl_suite.record import HashEntry, MediaRecord, file_dates
from mhl_suite.refactor_report import FROM_DISK
from mhl_suite.sorting import sort_key
from mhl_suite.verify import Status, VerifyEntry
from mhl_suite.xmlutil import is_asc_root, iterparse, localname, parser_reason, release_processed, root_element

if TYPE_CHECKING:
    from collections.abc import Sequence

    from mhl_suite.verify import OnLine


class MhlSourceError(MhlError):
    """
    The MHL cannot be refactored (wrong kind for the dialect, malformed record,
    files it cannot carry).
    """


# -----------------------------------------------------------------------------
# What a named source is
# -----------------------------------------------------------------------------

REPORT = "transfer report"
CLASSIC = "classic MHL"
ASC_MANIFEST = "ASC MHL manifest"
ASC_HISTORY = "ASC MHL history"


@dataclass(frozen=True)
class SourceKind:
    """
    What a path named to `refactor` is; `root` is a history's media directory.
    """

    path: str
    kind: str
    root: "str | None" = None


def source_kind(path: str) -> SourceKind:
    """
    Sniff what `path` holds, by content: an ASC MHL history, a standalone ASC
    MHL manifest, a classic MHL or a transfer report. A `.mhl` that is none of
    them raises the classic parser's error for it.
    """
    p = Path(os.path.abspath(path))
    if p.is_dir():
        folder = p if p.name == ASCMHL_FOLDER else p / ASCMHL_FOLDER
        if not folder.is_dir():
            raise MhlSourceError("has no ASC MHL history", subject=path)
        return SourceKind(path, ASC_HISTORY, os.fspath(folder.parent))
    if is_chain_file(p):
        return SourceKind(path, ASC_HISTORY, os.fspath(p.parent.parent))
    is_mhl = p.suffix.lower() == ".mhl"
    if is_mhl and isinstance(item := classify(p), AscmhlHistory):
        return SourceKind(path, ASC_HISTORY, os.fspath(item.root))
    try:
        top = root_element(p)
        if localname(top.tag) == "hashlist":
            return SourceKind(path, ASC_MANIFEST if is_asc_root(top) else CLASSIC)
        error: MhlError = NotManifestError(path)
    except etree.XMLSyntaxError as exc:
        error = MalformedManifestError(path, parser_reason(exc))
    except OSError as exc:
        error = UnreadableManifestError(path, exc)
    if is_mhl:
        raise error
    return SourceKind(path, REPORT)  # its reader says what is wrong with it


# -----------------------------------------------------------------------------
# Reading a source
# -----------------------------------------------------------------------------


@dataclass
class SourceMhl:
    """
    One source MHL read into file records: root-relative posix paths, entries in
    canonical formats, every other field as recorded.
    """

    path: str  # as named; a history's media directory
    kind: str
    tool: "str | None"
    created: datetime  # when the source was made (its own record of it, else its file's mtime)
    records: "list[MediaRecord]"
    # (element name, why) of the classic digests no ASC MHL can take, where a
    # record carries nothing better
    unsupported: "list[tuple[str, str]]" = field(default_factory=list)
    unusable: "list[str]" = field(default_factory=list)  # recorded files with no usable hash entry
    hashdates_filled: bool = False  # some hashdate is its generation's creation date

    @property
    def description(self) -> str:
        """The source as the new manifest's provenance names it."""
        name = os.path.basename(os.path.normpath(self.path))
        if self.kind == ASC_HISTORY:
            name = f"{name}/{ASCMHL_FOLDER}"
        return f"{self.kind} {name}" + (f" ({self.tool})" if self.tool else "")


# Classic digest elements by the ASC MHL format they are.
_CLASSIC_DIGESTS = {"md5": "md5", "sha1": "sha1", "xxhash64be": "xxh64"}
# Classic digest elements with no certain ASC MHL form (see module docstring).
_CLASSIC_UNRECORDABLE = {
    "xxhash64": "byte order not certain",
    "xxhash": "32- or 64-bit, byte order not certain",
}
_CLASSIC_FIELDS = frozenset({"file", "size", "creationdate", "lastmodificationdate", "hashdate", "null"})


def read_classic_mhl(path: str) -> SourceMhl:
    """
    Read a classic MHL's records. Raises the classic parser's errors for a file
    that is unreadable, malformed XML, not a manifest or an ASC MHL one, and
    MhlSourceError for a record it cannot carry.
    """
    info: dict[str, str] = {}
    records: list[MediaRecord] = []
    unsupported: list[tuple[str, str]] = []
    try:
        top = root_element(path)
        if localname(top.tag) != "hashlist":
            raise NotManifestError(path)
        if is_asc_root(top):
            raise AscManifestError(path)
        for _, element in iterparse(path, events=("end",), tag=("{*}creatorinfo", "{*}hash")):
            if localname(element.tag) == "creatorinfo":
                info = {localname(child.tag): (child.text or "").strip() for child in element}
            elif (record := _classic_record(path, element, unsupported)) is not None:
                records.append(record)
            release_processed(element)
    except etree.XMLSyntaxError as exc:
        raise MalformedManifestError(path, parser_reason(exc)) from exc
    except OSError as exc:
        raise UnreadableManifestError(path, exc) from exc
    created = _moment(info.get("startdate")) or _moment(info.get("finishdate")) or _mtime(path)
    return SourceMhl(path, CLASSIC, info.get("tool") or None, created, records, unsupported)


def _classic_record(path: str, element: "etree._Element", unsupported: "list[tuple[str, str]]") -> "MediaRecord | None":
    """One classic <hash> as a record (None without a <file>)."""
    fields: dict[str, str] = {}
    digests: list[tuple[str, str, str]] = []  # (format, digest, element name)
    unrecordable: list[str] = []
    for child in element:
        name = localname(child.tag).lower()
        text = child.text or ""
        if name != "file":
            text = text.strip()
        if name in _CLASSIC_FIELDS:
            fields.setdefault(name, text)
        elif name in _CLASSIC_DIGESTS:
            digests.append((_CLASSIC_DIGESTS[name], text, name))
        elif name in _CLASSIC_UNRECORDABLE:
            unrecordable.append(name)
    rel = fields.get("file")
    if not rel:
        return None
    if rel.startswith("/") or ".." in rel.split("/"):
        raise MhlSourceError(f"records '{rel}' outside its directory", subject=path)
    size = fields.get("size")
    if size is not None and not size.isdecimal():
        raise MhlSourceError(f"records a malformed size for '{rel}'", subject=path)
    hashdate = fields.get("hashdate") or None
    entries: list[HashEntry] = []
    for fmt, digest, name in digests:
        if not ALGORITHMS[fmt].well_formed(digest):
            raise MhlSourceError(f"has a malformed {name} digest {digest!r} for '{rel}'", subject=path)
        if all(e.fmt != fmt for e in entries):
            entries.append(HashEntry(fmt, digest, hashdate=hashdate))
    if all(e.fmt != "xxh64" for e in entries):
        for name in unrecordable:
            if (name, _CLASSIC_UNRECORDABLE[name]) not in unsupported:
                unsupported.append((name, _CLASSIC_UNRECORDABLE[name]))
    return MediaRecord(
        path=rel,
        size=int(size) if size is not None else None,
        creation_date=fields.get("creationdate") or None,
        last_modification_date=fields.get("lastmodificationdate") or None,
        entries=entries,
    )


def read_asc_manifest(path: str, root: str, *, fill_hashdates: bool = False) -> SourceMhl:
    """
    Read a standalone ASC MHL manifest describing `root`: each recorded file
    folded as flatten folds it (usable entries only). `fill_hashdates` stamps an
    entry recorded without a hashdate with the manifest's creation date (a
    classic MHL requires one).
    """
    history = load_manifest(path, root)
    tool, created = _asc_creatorinfo(path)
    filled = _fill_hashdates(history) if fill_hashdates else False
    records, unusable = _files_of(history)
    return SourceMhl(
        path, ASC_MANIFEST, tool, _moment(created) or _mtime(path), records, unusable=unusable, hashdates_filled=filled
    )


def read_asc_history(root: str, *, fill_hashdates: bool = False) -> SourceMhl:
    """Read the ASC MHL history of `root`, nested histories included."""
    history = load_history(root)  # chain gate; HistoryError propagates
    filled = _fill_hashdates(history) if fill_hashdates else False
    records, unusable = _files_of(history)
    created = _mtime(history.root / ASCMHL_FOLDER)
    return SourceMhl(root, ASC_HISTORY, None, created, records, unusable=unusable, hashdates_filled=filled)


def _asc_creatorinfo(path: "str | Path") -> "tuple[str | None, str | None]":
    """
    (tool with its version, creation date) from an ASC MHL manifest's
    <creatorinfo>.
    """
    for _, element in iterparse(path, events=("end",), tag="{*}creatorinfo"):
        tool_element = element.find("{*}tool")
        tool = None
        if tool_element is not None and tool_element.text:
            version = tool_element.get("version")
            tool = f"{tool_element.text.strip()} {version}" if version else tool_element.text.strip()
        return tool, element.findtext("{*}creationdate")
    return None, None


def _fill_hashdates(history: History) -> bool:
    """
    Stamp every entry recorded without a hashdate with its generation's creation
    date, across nested histories too; whether any was.
    """
    filled = False
    for _prefix, sub in history.walk():
        for generation in sub.generations:
            created = None
            for record in generation.records:
                if all(e.hashdate for e in record.entries):
                    continue
                if created is None:
                    created = _asc_creatorinfo(generation.file_path)[1] or ""
                if created:
                    record.entries = [e if e.hashdate else replace(e, hashdate=created) for e in record.entries]
                    filled = True
    return filled


def _files_of(history: History) -> "tuple[list[MediaRecord], list[str]]":
    """
    (every recorded file folded to one record, the recorded files with no usable
    entry left). A fold's previousPath is dropped: it names a rename within the
    source, not the new manifest.
    """
    records: list[MediaRecord] = []
    unusable: list[str] = []
    for resolved in collect_recorded(history, IgnoreMatcher(history)):
        if resolved.is_directory:
            continue
        if not resolved.entries:
            unusable.append(resolved.path)
            continue
        records.append(replace(resolved.record(), previous_path=None))
    return records, unusable


def _moment(text: "str | None") -> "datetime | None":
    """An ISO-8601 date as recorded, aware (a naive one is taken as local time);
    None if unreadable."""
    if not text:
        return None
    try:
        moment = datetime.fromisoformat(text.strip())
    except ValueError:
        return None
    return moment if moment.tzinfo is not None else moment.astimezone()


def _mtime(path: "str | Path") -> datetime:
    return datetime.fromtimestamp(os.stat(path).st_mtime, UTC)


# -----------------------------------------------------------------------------
# Loading the sources of either dialect
# -----------------------------------------------------------------------------


def load_asc_sources(paths: "Sequence[str]", root: "str | None") -> "tuple[str, list[SourceMhl]]":
    """
    (the directory, its sources oldest first) for `refactor asc`: classic MHLs
    and standalone ASC MHL manifests, each named once. A classic MHL describes
    its own folder, so without `root` every one must sit in the same folder; a
    standalone manifest needs `root`. An ASC MHL history is refused.
    """
    seen: set[str] = set()
    sources: list[SourceMhl] = []
    folders: list[str] = []
    for path in paths:
        real = os.path.realpath(path)
        if real in seen:
            continue
        seen.add(real)
        kind = source_kind(path).kind
        if kind == ASC_HISTORY:
            raise MhlSourceError(
                "is an ASC MHL history already",
                subject=path,
                hint="refactor asc takes classic MHLs and standalone ASC MHL manifests.",
            )
        if kind == ASC_MANIFEST:
            if root is None:
                raise _root_needed(path)
            sources.append(read_asc_manifest(path, root))
        elif kind == CLASSIC:
            sources.append(read_classic_mhl(path))
            if (folder := os.path.dirname(os.path.abspath(path))) not in folders:
                folders.append(folder)
        else:
            raise MhlSourceError("is not an MHL", subject=path)
    if root is None:
        if len(folders) > 1:
            raise MhlSourceError(
                f"the MHLs describe different directories: {', '.join(folders)}",
                hint="Name one directory's MHLs, or pass --root.",
            )
        root = folders[0]
    sources.sort(key=lambda s: s.created)  # stable: equal dates keep the order given
    return os.path.normpath(os.path.abspath(root)), sources


def load_classic_source(path: str, root: "str | None") -> "tuple[str, SourceMhl]":
    """
    (the directory, the source) for `refactor classic`: an ASC MHL history, or a
    standalone ASC MHL manifest with the `root` it describes. A classic MHL is
    refused, as is `root` for a history, which knows its own.
    """
    kind = source_kind(path)
    if kind.kind == CLASSIC:
        raise MhlSourceError(
            "is a classic MHL already",
            subject=path,
            hint="refactor classic takes ASC MHL histories and standalone ASC MHL manifests.",
        )
    if kind.kind == ASC_HISTORY and kind.root is not None:
        if root is not None:
            raise MhlSourceError(
                "is not a standalone ASC MHL manifest",
                subject=path,
                hint="--root pairs one with the directory it describes",
            )
        return kind.root, read_asc_history(kind.root, fill_hashdates=True)
    if kind.kind == ASC_MANIFEST:
        if root is None:
            raise _root_needed(path)
        return os.path.normpath(os.path.abspath(root)), read_asc_manifest(path, root, fill_hashdates=True)
    raise MhlSourceError("is not an MHL", subject=path)


def _root_needed(path: str) -> MhlSourceError:
    """
    A standalone manifest cannot say where its data set lives: the caller names
    it.
    """
    return MhlSourceError(
        "is a standalone ASC MHL manifest", subject=path, hint="Pass --root with the directory it describes."
    )


# -----------------------------------------------------------------------------
# Resolution against disk
# -----------------------------------------------------------------------------


@dataclass
class ResolvedSources:
    """
    The sources' records checked against the directory they describe, one list
    per source: paths spelled as found on disk, OS metadata and excluded paths
    left out (`skipped`), absent files in `missing`, files whose size on disk
    differs from the latest source listing them in `size_mismatches`.
    """

    root: str
    generations: "list[list[MediaRecord]]"
    skipped: "list[tuple[str, str]]"
    missing: "list[str]"
    size_mismatches: "list[VerifyEntry]"
    from_disk: "list[str]"  # the fields filled from disk, as the provenance names them
    exclude_patterns: "list[str]" = field(default_factory=list)

    @property
    def code(self) -> ExitCode:
        """A size mismatch (13) beats a missing file (10), as for diff."""
        if self.size_mismatches:
            return ExitCode.SIZE_MISMATCH
        return ExitCode.MISSING if self.missing else ExitCode.OK


def resolve_sources(
    sources: "Sequence[SourceMhl]",
    root: str,
    *,
    exclude_patterns: "Sequence[str]" = (),
    fill_from_disk: bool = False,
) -> ResolvedSources:
    """
    Check every source's records against `root`. `fill_from_disk` fills a size
    or modification date the record lacks from the file's stat.
    """
    patterns = list(dict.fromkeys(exclude_patterns))
    spec = exclude_spec(patterns)
    latest = {record.path: index for index, source in enumerate(sources) for record in source.records}
    skipped: dict[str, str] = {}
    missing: set[str] = set()
    mismatches: dict[str, VerifyEntry] = {}
    from_disk: set[str] = set()
    generations: list[list[MediaRecord]] = []
    for index, source in enumerate(sources):
        kept: list[MediaRecord] = []
        for record in source.records:
            rel = record.path
            if is_excluded(spec, rel):
                skipped[rel] = "excluded"
                continue
            if is_os_junk(os.path.basename(rel)):
                skipped[rel] = "OS metadata"
                continue
            found = _on_disk(root, rel)
            if found is None:
                missing.add(rel)
                continue
            disk_rel, stat_result = found
            if latest[rel] == index and record.size is not None and record.size != stat_result.st_size:
                mismatches[disk_rel] = VerifyEntry(
                    path=disk_rel, status=Status.MISMATCH, recorded_size=record.size, actual_size=stat_result.st_size
                )
            record = replace(record, path=disk_rel)  # noqa: PLW2901 - the record as it will be written
            if fill_from_disk and record.size is None:
                record.size = stat_result.st_size
                from_disk.add("size")
            if fill_from_disk and record.last_modification_date is None:
                record.last_modification_date = file_dates(stat_result)[1]
                from_disk.add("lastmodificationdate")
            kept.append(record)
        generations.append(sorted(kept, key=lambda r: sort_key(r.path)))
    return ResolvedSources(
        root=root,
        generations=generations,
        skipped=sorted(skipped.items(), key=lambda s: sort_key(s[0])),
        missing=sorted(missing, key=sort_key),
        size_mismatches=[mismatches[p] for p in sorted(mismatches, key=sort_key)],
        from_disk=[f for f in ("size", "lastmodificationdate") if f in from_disk],
        exclude_patterns=patterns,
    )


def _on_disk(root: str, rel: str) -> "tuple[str, os.stat_result] | None":
    """
    (the path as spelled on disk, its stat) for a regular file at `rel` under
    `root`, else None.
    """
    abs_path = os.path.join(root, rel)
    if not os.path.lexists(abs_path):
        variant = normalization_variant_on_disk(abs_path)
        if variant is None:
            return None
        abs_path = variant
    try:
        stat_result = os.stat(abs_path)
    except OSError:
        return None
    if not stat.S_ISREG(stat_result.st_mode):
        return None
    return relative_posix(abs_path, root), stat_result


# -----------------------------------------------------------------------------
# Writing
# -----------------------------------------------------------------------------


def write_ascmhl_from_sources(
    sources: "Sequence[SourceMhl]", resolved: ResolvedSources, *, on_line: "OnLine | None" = None
) -> "tuple[list[Path], list[VerifyEntry]]":
    """
    Initiate the ASC MHL history of the resolved root: one generation per
    source, in order, its provenance in creatorinfo's <comment>. Returns the
    manifest paths and every record's report entry. A source with no file left
    to record, or with files carrying no digest an ASC MHL can hold, is refused
    before anything is written.
    """
    generations: list[RefactoredGeneration] = []
    for source, records in zip(sources, resolved.generations, strict=True):
        _require_digests(source, records, "an ASC MHL", ())
        generations.append(RefactoredGeneration(records, comment=f"digests refactored from {source.description}"))
    return initiate_from_generations(resolved.root, generations, on_line=on_line)


def write_classic_from_source(
    source: SourceMhl,
    resolved: ResolvedSources,
    *,
    output_dir: "str | None" = None,
    on_line: "OnLine | None" = None,
    on_warning: "OnLine | None" = None,
) -> SealResult:
    """
    Write a classic MHL of the resolved root from the source's records, its
    provenance in <log>. Digests a classic MHL cannot record are dropped, one
    `on_warning` line per format.
    """
    (records,) = resolved.generations
    unrecordable = (e.fmt for r in records for e in r.entries if not ALGORITHMS[e.fmt].classic_representable)
    if on_warning is not None:
        for fmt in dict.fromkeys(unrecordable):
            on_warning(f"[WARNING] {fmt} digests cannot be recorded in a classic MHL; ignored")
    records = [replace(r, entries=[e for e in r.entries if ALGORITHMS[e.fmt].classic_representable]) for r in records]
    _require_digests(source, records, "a classic MHL", sorted(CLASSIC_NAMES))
    clauses = [f"digests refactored from {source.description}"]
    clauses.extend(f"{name} {FROM_DISK}" for name in resolved.from_disk)
    if source.hashdates_filled:
        clauses.append("hashdate is the generation's creation date where none was recorded")
    clauses.append(exclusion_note(resolved.exclude_patterns))
    return seal_classic_records(
        resolved.root, records, log="; ".join(filter(None, clauses)), output_dir=output_dir, on_line=on_line
    )


def _require_digests(source: SourceMhl, records: "list[MediaRecord]", dialect: str, names: "Sequence[str]") -> None:
    """
    Refuse a source with no file to record, or files with no digest `dialect`
    can record (`names`, when it takes only some) - classic output can exclude
    those.
    """
    if not records:
        raise MhlSourceError("lists no files to record", subject=source.path)
    empty = [r.path for r in records if not r.entries]
    if not empty:
        return
    can = f"no digest {dialect} can record" + (f" ({', '.join(names)})" if names else "")
    if len(empty) == len(records):
        raise MhlSourceError(f"records {can}", subject=source.path)
    raise MhlSourceError(
        "\n".join(f"'{rel}' has {can}" for rel in empty), hint="Exclude them with -e." if names else None
    )
