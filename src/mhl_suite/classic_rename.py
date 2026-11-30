"""
Classic MHL rename: move a file or directory on disk and rewrite the <file>
paths of every classic manifest that records it.

The edit is minimal: each affected <file> text is replaced and the creatorinfo
<log> gains one note line. The one gate is a stat per recorded file (exists,
size matches).

A manifest the rename rewrites may itself be recorded by another manifest above
it. That record is refreshed too: the rewritten bytes are hashed in each
recorded format and the record's size, digests, <hashdate> and
<lastmodificationdate> updated.
"""

import contextlib
import os
import re
import unicodedata
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING
from xml.sax.saxutils import escape

from lxml import etree

from mhl_suite import __version__
from mhl_suite._exit_codes import ExitCode
from mhl_suite.algorithms import HashCheck, classic_check
from mhl_suite.classic_verify import NotManifestError, ParsedManifest, parse_classic_manifest
from mhl_suite.errors import MhlError
from mhl_suite.ignorelist import is_os_junk
from mhl_suite.osutils import (
    discard,
    normalization_hint,
    rename_target_taken,
    replace_file,
    stage_replacement,
    unrecordable_names,
    unrecordable_names_refusal,
)
from mhl_suite.record import iso_timestamp
from mhl_suite.verify import HashComparison, Status, VerifyEntry, VerifyReport, verify_exit_code, verify_records
from mhl_suite.xmlutil import localname

if TYPE_CHECKING:
    from collections.abc import Callable

# A <file> element, optionally namespace-prefixed, and its raw text bytes.
_FILE_ELEMENT = re.compile(rb"<((?:[A-Za-z_][\w.-]*:)?file)(?:\s[^>]*)?>(.*?)</\1\s*>", re.DOTALL)

# The header block and its <log>.
_CREATORINFO = re.compile(rb"<((?:[A-Za-z_][\w.-]*:)?creatorinfo)(?:\s[^>]*)?>(.*?)</\1\s*>", re.DOTALL)
_LOG = re.compile(rb"<((?:[A-Za-z_][\w.-]*:)?log)(\s[^>]*)?(?:/>|>(.*?)</\1\s*>)", re.DOTALL)

# A <hash> record.
_HASH_ELEMENT = re.compile(rb"<((?:[A-Za-z_][\w.-]*:)?hash)(?:\s[^>]*)?>(.*?)</\1\s*>", re.DOTALL)

# The <log> line a rename leaves.
RENAME_NOTE = "some files renamed by mhl-suite"


@dataclass
class ManifestEdit:
    """
    One manifest to rewrite: its path, bytes before and after, entries
    renamed, and records of other rewritten manifests re-hashed.
    """

    path: str
    original: bytes
    edited: bytes
    renamed: int
    rehashed: int = 0


# -----------------------------------------------------------------------------
# Validation and discovery
# -----------------------------------------------------------------------------


def _is_manifest_name(name: str) -> bool:
    return name.lower().endswith(".mhl")


def _validate(old: str, new: str) -> None:
    if not os.path.lexists(old):
        raise MhlError("not found", subject=old, hint=normalization_hint(old))
    if old == new:
        raise MhlError("old and new path are identical")
    if rename_target_taken(old, new):
        raise MhlError("already exists", subject=new)
    if not os.path.isdir(os.path.dirname(new)):
        raise MhlError("is not a directory", subject=os.path.dirname(new))
    if os.path.isfile(old) and (_is_manifest_name(old) or _is_manifest_name(new)):
        raise MhlError("rename moves media, not MHL manifests", subject=old if _is_manifest_name(old) else new)
    if os.path.isdir(old) and new.startswith(old + os.sep):
        raise MhlError("cannot move a directory into itself", subject=new)


def _ancestors(start: str) -> "list[str]":
    """`start` and each parent above it, stopping at the volume's mount point."""
    chain = []
    current = start
    while True:
        chain.append(current)
        parent = os.path.dirname(current)
        if os.path.ismount(current) or parent == current:
            return chain
        current = parent


def _manifests_in(directory: str) -> "list[str]":
    """The .mhl files directly in `directory` (case-insensitive, OS junk skipped), sorted."""
    try:
        names = os.listdir(directory)
    except OSError:
        return []
    return sorted(
        os.path.join(directory, name)
        for name in names
        if _is_manifest_name(name) and not is_os_junk(name) and os.path.isfile(os.path.join(directory, name))
    )


# -----------------------------------------------------------------------------
# Path mapping
# -----------------------------------------------------------------------------


def _nfc_parts(path: str) -> "list[str]":
    return [unicodedata.normalize("NFC", p) for p in _parts(path)]


def _parts(path: str) -> "list[str]":
    return [p for p in path.split("/") if p not in ("", ".")]


def _touches(recorded: str, old_parts: "list[str]") -> bool:
    """
    Whether the rename moves `recorded`: the path itself, or one beneath it.
    Components compare NFC-equivalent, since the recorded form and the typed
    form of one name may differ.
    """
    head = _parts(recorded)[: len(old_parts)]
    return [unicodedata.normalize("NFC", p) for p in head] == old_parts


def _moved_path(recorded: str, old_parts: "list[str]", new_rel: str) -> "str | None":
    """
    The recorded path after the rename, or None when the rename does not touch
    it. The untouched tail keeps its recorded bytes; the renamed head takes the
    new name as given.
    """
    if not _touches(recorded, old_parts):
        return None
    return "/".join([new_rel, *_parts(recorded)[len(old_parts) :]])


def _rel_posix(path: str, base: str) -> str:
    return os.path.relpath(path, base).replace(os.sep, "/")


# -----------------------------------------------------------------------------
# The byte-level edit
# -----------------------------------------------------------------------------


def _file_spans(manifest: str, data: bytes) -> "list[tuple[int, int, str]]":
    """
    (start, end, text) of every <file> element's text in `data`, in document
    order. The regex's reading must agree with the XML parser's - same count,
    same decoded text - or the manifest is refused as not safely editable.
    """
    root = etree.fromstring(data, etree.XMLParser(resolve_entities=False, huge_tree=True))
    encoding = root.getroottree().docinfo.encoding or "UTF-8"
    if encoding.lower() not in ("utf-8", "utf8"):
        raise MhlError(f"cannot be edited safely: {encoding} encoding", subject=manifest, code=ExitCode.ERROR)
    parsed = [el.text or "" for el in root.iter() if localname(el.tag) == "file"]

    found: list[tuple[int, int, str | None]] = []
    for match in _FILE_ELEMENT.finditer(data):
        try:
            text = etree.fromstring(b"<f>" + match.group(2) + b"</f>").text or ""
        except etree.XMLSyntaxError:
            text = None
        found.append((match.start(2), match.end(2), text))
    if [text for _, _, text in found] != parsed:
        raise MhlError("cannot be edited safely: unexpected <file> markup", subject=manifest, code=ExitCode.ERROR)
    return [(start, end, text) for start, end, text in found if text is not None]


def _edit(manifest: str, data: bytes, old_parts: "list[str]", new_rel: str) -> "tuple[bytes, int]":
    """
    `data` with each affected <file> text replaced; the count of entries
    renamed. A carriage return in the new path goes in as a character reference:
    a literal one reads back as a newline (XML line-end normalization).
    """
    out = bytearray()
    at = 0
    renamed = 0
    for start, end, text in _file_spans(manifest, data):
        moved = _moved_path(text, old_parts, new_rel)
        if moved is None:
            continue
        out += data[at:start] + escape(moved, {"\r": "&#13;"}).encode("utf-8")
        at = end
        renamed += 1
    out += data[at:]
    return bytes(out), renamed


def _note_rename(manifest: str, data: bytes) -> bytes:
    """
    `data` with the rename noted in the creatorinfo <log>: the line "some files
    renamed by mhl-suite <version>" when the log has no such line (appended to
    the log's text, or as a new <log> element closing the block). Raw-byte only,
    so the existing text is never re-escaped; indentation and line endings
    follow the file's own. A manifest without a creatorinfo block is left as it
    is.
    """
    root = etree.fromstring(data, etree.XMLParser(resolve_entities=False, huge_tree=True))
    blocks = [el for el in root if localname(el.tag) == "creatorinfo"]
    found = list(_CREATORINFO.finditer(data))
    if not blocks and not found:
        return data
    logs = list(_LOG.finditer(data, found[0].start(2), found[0].end(2))) if len(found) == 1 else []
    if len(blocks) != 1 or len(found) != 1 or len(logs) != sum(localname(el.tag) == "log" for el in blocks[0]):
        raise MhlError(
            "cannot be edited safely: unexpected <creatorinfo> markup", subject=manifest, code=ExitCode.ERROR
        )

    version = __version__
    eol = b"\r\n" if b"\r\n" in data else b"\n"
    note = escape(f"{RENAME_NOTE} {version}").encode("utf-8")
    if logs:
        log = logs[-1]
        if log.group(3) is None:  # <log/>: give it the note as its text
            opening = b"<" + log.group(1) + (log.group(2) or b"") + b">"
            return data[: log.start()] + opening + note + b"</" + log.group(1) + b">" + data[log.end() :]
        raw = log.group(3)
        at = raw.find(RENAME_NOTE.encode("ascii"))
        if at < 0:  # a log of its own: the note goes on a line after its text
            end = log.start(3) + len(raw.rstrip())
            sep = eol if raw.strip() else b""
            return data[:end] + sep + note + data[end:]
        line_end = raw.find(b"\n", at)
        line_end = len(raw) if line_end < 0 else line_end
        if raw[line_end - 1 : line_end] == b"\r":
            line_end -= 1
        listed = raw[at + len(RENAME_NOTE) : line_end].decode("utf-8", "replace").split(",")
        if version in (v.strip() for v in listed):
            return data
        end = log.start(3) + line_end
        return data[:end] + b", " + escape(version).encode("utf-8") + data[end:]

    # No <log>: a new element closing the block, indented like its siblings.
    info = found[0]
    tag = info.group(1)[: -len(b"creatorinfo")] + b"log"
    body = info.group(2)
    body_end = info.start(2) + len(body.rstrip())
    indent = body[: len(body) - len(body.lstrip())].rsplit(b"\n", 1)[-1]  # the first child's
    sep = eol + indent if b"\n" in data[body_end : info.end(2)] else b""
    element = b"<" + tag + b">" + note + b"</" + tag + b">"
    return data[:body_end] + sep + element + data[body_end:]


# -----------------------------------------------------------------------------
# Refreshing the record of a rewritten manifest
# -----------------------------------------------------------------------------


def _hash_spans(manifest: str, data: bytes) -> "list[tuple[re.Match[bytes], etree._Element]]":
    """
    Each <hash> record's regex match paired with the parser's element for it.
    The regex's reading must agree with the XML parser's - same count, same
    <file> text - or the manifest is refused as not safely editable.
    """
    root = etree.fromstring(data, etree.XMLParser(resolve_entities=False, huge_tree=True))
    elements = [el for el in root if localname(el.tag) == "hash"]
    matches = list(_HASH_ELEMENT.finditer(data))
    files = [None if m is None else m.group(2) for m in (_FILE_ELEMENT.search(match.group(2)) for match in matches)]
    parsed = [next((c.text or "" for c in el if localname(c.tag) == "file"), None) for el in elements]
    try:
        decoded = [None if f is None else etree.fromstring(b"<f>" + f + b"</f>").text or "" for f in files]
    except etree.XMLSyntaxError:  # the regex matched markup the parser skips, e.g. inside a comment
        decoded = None
    if len(matches) != len(elements) or decoded != parsed:
        raise MhlError("cannot be edited safely: unexpected <hash> markup", subject=manifest, code=ExitCode.ERROR)
    return list(zip(matches, elements, strict=True))


def _digest(check: HashCheck, data: bytes) -> str:
    """`data`'s digest (hex) in the check's algorithm."""
    hasher = check.algorithm.factory()
    hasher.update(data)
    return hasher.hexdigest()


def _stored_form(check: HashCheck, computed: str) -> str:
    """The value to record for `computed`."""
    return str(int(computed, 16)) if check.algorithm.name == "xxh32" else computed


def _refresh_record(
    manifest: str, data: bytes, rel_parts: "list[str]", nested: ManifestEdit, stamp: str
) -> "tuple[bytes, VerifyEntry | None]":
    """
    `data` with every record of the rewritten manifest `nested` made accurate
    for its new bytes, plus the verification entry of the refresh.
    """
    out = data
    entry: VerifyEntry | None = None
    for match, element in reversed(_hash_spans(manifest, data)):
        recorded = next((c.text or "" for c in element if localname(c.tag) == "file"), "")
        if _nfc_parts(recorded) != rel_parts:
            continue
        size_text = next(((c.text or "").strip() for c in element if localname(c.tag) == "size"), None)
        recorded_size = int(size_text) if size_text is not None and size_text.isdecimal() else None
        checks = [
            (localname(c.tag), check)
            for c in element
            if (check := classic_check(localname(c.tag), c.text or "")) is not None
        ]
        new_size = len(nested.edited)
        new_digests = {tag: _digest(check, nested.edited) for tag, check in checks}
        if (recorded_size in (None, new_size)) and all(check.matches(new_digests[tag]) for tag, check in checks):
            continue  # already accurate

        comparisons = []
        for tag, check in checks:
            computed = _digest(check, nested.original)
            comparisons.append(
                HashComparison(tag=tag, expected=check.expected, computed=computed, ok=check.matches(computed))
            )
        size_ok = recorded_size in (None, len(nested.original))
        ok = size_ok and all(c.ok for c in comparisons)
        entry = VerifyEntry(
            path=recorded,
            status=Status.OK if ok else Status.MISMATCH,
            hashes=comparisons if size_ok else [],
            recorded_size=recorded_size,
            actual_size=len(nested.original),
        )
        if not ok:
            return data, entry

        values = {"size": str(new_size), "hashdate": stamp, "lastmodificationdate": stamp}
        values.update({tag: _stored_form(check, new_digests[tag]) for tag, check in checks})
        body_start = match.start(2)
        body = match.group(2)
        for tag, value in values.items():
            pattern = rb"<((?:[A-Za-z_][\w.-]*:)?" + re.escape(tag.encode("utf-8")) + rb")(?:\s[^>]*)?>(.*?)</\1\s*>"
            child = re.search(pattern, body, re.DOTALL)
            if child is None:
                continue  # not recorded: nothing to refresh
            body = body[: child.start(2)] + value.encode("ascii") + body[child.end(2) :]
        out = out[:body_start] + body + out[match.end(2) :]
    return out, entry


def _refresh_nested(
    edits: "dict[str, ManifestEdit]", scanned: "list[tuple[str, str, ParsedManifest]]", stamp: str
) -> "list[VerifyEntry]":
    """
    Make every record of a rewritten manifest accurate, cascading: refreshing
    a record rewrites the manifest holding it, whose own record above may then
    need the same. Stops when a pass changes nothing.
    """
    entries: list[VerifyEntry] = []
    for _ in range(len(scanned) + 1):
        changed = False
        for directory, manifest, parsed in scanned:
            for nested in list(edits.values()):
                if nested.path == manifest or not nested.path.startswith(directory + os.sep):
                    continue
                parts = _nfc_parts(_rel_posix(nested.path, directory))
                if not any(_nfc_parts(r.path) == parts for r in parsed.records):
                    continue
                holder = edits.get(manifest)
                if holder is None:
                    with open(manifest, "rb") as fh:
                        original = fh.read()
                    holder = ManifestEdit(manifest, original, original, 0)
                refreshed, entry = _refresh_record(manifest, holder.edited, parts, nested, stamp)
                if entry is None:
                    continue
                entries.append(entry)
                if entry.status != Status.OK:
                    return entries
                holder.edited = _note_rename(manifest, refreshed)
                holder.rehashed += 1
                edits[manifest] = holder
                changed = True
        if not changed:
            return entries
    raise MhlError("cannot be updated: MHLs above it record each other in a loop", subject=scanned[0][1])


# -----------------------------------------------------------------------------
# Committing
# -----------------------------------------------------------------------------


def _restore(edit: ManifestEdit) -> None:
    """Put a manifest's original bytes back (best effort, during a rollback)."""
    with contextlib.suppress(OSError):
        replace_file(edit.path, edit.original)


def commit_rename_classic(
    plan: "ClassicRenamePlan",
    *,
    after_move: "Callable[[], None] | None" = None,
    undo_after_move: "Callable[[], None] | None" = None,
) -> None:
    """
    Carry out a planned rename: stage every edited manifest, move the media,
    run `after_move` (another dialect's own write, e.g. the ASC MHL rename
    generation), then swap the manifests in. Any failure puts everything back
    - `after_move` cleans up its own partial writes before raising, and
    `undo_after_move` reverses a completed one - and raises MhlError, so the
    rename happens in full or not at all.
    """
    old, new, edits = plan.old, plan.new, plan.edits
    mtime = plan.moment.timestamp()
    temps: list[str] = []
    try:
        temps.extend(stage_replacement(edit.path, edit.edited, mtime=mtime) for edit in edits)
        os.rename(old, new)
    except OSError as exc:
        for tmp in temps:
            discard(tmp)
        raise MhlError(f"cannot be renamed: {exc.strerror or exc}", subject=old, code=ExitCode.ERROR) from exc

    if after_move is not None:
        try:
            after_move()
        except (OSError, MhlError) as exc:
            for tmp in temps:
                discard(tmp)
            os.rename(new, old)
            reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else exc
            raise MhlError(
                f"cannot be recorded: {reason}; the rename was undone", subject=old, code=ExitCode.ERROR
            ) from exc

    replaced: list[ManifestEdit] = []
    for edit, tmp in zip(edits, temps, strict=True):
        try:
            os.replace(tmp, edit.path)
        except OSError as exc:
            for done in replaced:
                _restore(done)
            for leftover in temps[len(replaced) :]:
                discard(leftover)
            if undo_after_move is not None:
                undo_after_move()
            os.rename(new, old)
            raise MhlError(
                f"cannot be updated: {exc.strerror or exc}; the rename was undone",
                subject=edit.path,
                code=ExitCode.ERROR,
            ) from exc
        replaced.append(edit)


# -----------------------------------------------------------------------------
# Entry points
# -----------------------------------------------------------------------------


@dataclass
class ClassicRenamePlan:
    """
    A rename worked out but not yet carried out: the gate's report, the
    manifests to rewrite (empty when none records the item, or when the gate
    failed), and every classic manifest found above the item as (directory,
    path, parsed) - what a caller renaming in another dialect alongside checks
    against.
    """

    old: str
    new: str
    report: VerifyReport
    edits: list[ManifestEdit]
    scanned: "list[tuple[str, str, ParsedManifest]]"
    moment: datetime

    @property
    def aborted(self) -> bool:
        """Whether the gate failed: nothing may be moved or written."""
        return self.report.code != ExitCode.OK

    @property
    def recorded(self) -> bool:
        """Whether any classic manifest above the item records it."""
        return bool(self.edits)


def plan_rename_classic(old_path: "str | os.PathLike[str]", new_path: "str | os.PathLike[str]") -> ClassicRenamePlan:
    """
    Work out the rename of `old_path` to `new_path` without changing anything:
    every classic manifest above the item that records it with its edited bytes,
    the refreshed records of the manifests above those, and the gate over it
    all. `plan.edits` is empty when no classic manifest records the item.

    Raises MhlError when the rename cannot be attempted: bad arguments, the new
    path would leave the folder of a manifest that records the item or is one it
    cannot record, or a manifest above it cannot be edited safely. A malformed
    or unreadable manifest above the item raises too.
    """
    old = os.path.abspath(os.fspath(old_path))
    new = os.path.abspath(os.fspath(new_path))
    _validate(old, new)

    edits: list[ManifestEdit] = []
    entries: list[VerifyEntry] = []
    scanned: list[tuple[str, str, ParsedManifest]] = []
    for directory in _ancestors(os.path.dirname(old)):
        for manifest in _manifests_in(directory):
            try:
                parsed = parse_classic_manifest(manifest)
            except NotManifestError:
                continue  # not a classic manifest (ASC packing list, other XML)
            scanned.append((directory, manifest, parsed))
            old_parts = _nfc_parts(_rel_posix(old, directory))
            records = [r for r in parsed.records if _touches(r.path, old_parts)]
            if not records:
                continue
            new_rel = _rel_posix(new, directory)
            if new_rel == ".." or new_rel.startswith("../"):
                raise MhlError(f"is outside the folder of {manifest}", subject=new)
            if names := unrecordable_names([new_rel]):
                raise MhlError(unrecordable_names_refusal(names)[0])
            entries += verify_records(directory, records, size_only=True)
            with open(manifest, "rb") as fh:
                data = fh.read()
            edited, renamed = _edit(manifest, data, old_parts, new_rel)
            edits.append(ManifestEdit(manifest, data, _note_rename(manifest, edited), renamed))

    moment = datetime.now(UTC).replace(microsecond=0)
    if not edits:
        return ClassicRenamePlan(old, new, VerifyReport(size_only_mode=True), [], scanned, moment)

    by_path = {edit.path: edit for edit in edits}
    nested_entries = _refresh_nested(by_path, scanned, iso_timestamp(moment))
    entries += nested_entries

    if any(e.status != Status.OK for e in nested_entries):
        code, check = ExitCode.HASH_MISMATCH, "MHL record check"
    else:
        code, check = verify_exit_code(entries, size_only=True), "size check"
    if code != ExitCode.OK:
        report = VerifyReport(
            entries=entries,
            code=code,
            notices=[f"[ERROR] rename aborted: {check} failed, nothing was renamed"],
            size_only_mode=True,
        )
        return ClassicRenamePlan(old, new, report, [], scanned, moment)
    report = VerifyReport(entries=entries, code=ExitCode.OK, size_only_mode=True)
    return ClassicRenamePlan(old, new, report, list(by_path.values()), scanned, moment)
