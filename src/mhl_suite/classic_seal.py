"""
Classic MHL seal engine.

Walks a directory, hashes every non-excluded file (read-once across all
requested formats, concurrency auto-tuned by mhl_suite.hashing), and streams a
classic MHL manifest to disk as digests arrive - the manifest is never built as
an in-memory DOM, so a 100k-file shoot costs one <hash> element of memory.

Argument and filesystem problems raise SealError for the CLI to render and map
to an exit code; this module never prints and never exits. A seal returns a
SealResult (the manifest, its records, what the walk passed over) and streams
its per-entry lines through the caller's `on_line` sink as they happen.
"""

import contextlib
import os
import re
import shlex
from collections.abc import Callable, Generator, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import BinaryIO

import pathspec
from lxml import etree
from pathspec.patterns.gitignore.spec import GitIgnoreSpecPattern

from mhl_suite import __version__
from mhl_suite._exit_codes import ExitCode
from mhl_suite.algorithms import CLASSIC_NAMES, FORMAT_ORDER, NULL_TAG, classic_seal_algorithm, classic_seal_tag
from mhl_suite.errors import MhlError
from mhl_suite.ignorelist import is_os_junk
from mhl_suite.osutils import (
    TreeWalk,
    colliding_identity_groups,
    current_username,
    discard,
    escape_unrecordable,
    filename_timestamp,
    friendly_hostname,
    normalization_hint,
    relative_posix,
    seal_context,
    sync_to_disk,
    unrecordable_names,
    unrecordable_names_refusal,
    walk_tree,
)
from mhl_suite.record import HashEntry, MediaRecord, compute_entries, file_dates, iso_timestamp
from mhl_suite.sorting import sort_key
from mhl_suite.verify import OnLine, VerifyEntry, status_line, unscannable_directory_entry, verify_exit_code
from mhl_suite.xmlutil import serialize

# The algorithm a seal records when none is asked for.
DEFAULT_ALGORITHM = "xxh64"


class SealError(MhlError):
    """
    A seal cannot proceed (bad arguments, unusable target, empty files or its
    manifest cannot be written.
    """


@dataclass
class SealResult:
    """
    The outcome of one seal: the manifest written, the records it holds and what
    the walk passed over. `unreadable` holds one IO error entry per directory
    the walk could not scan: the manifest is written without whatever the
    directory holds, so the seal must say so and fail.
    """

    manifest_path: str
    records: "list[MediaRecord]" = field(default_factory=list)
    skipped: "list[tuple[str, str]]" = field(default_factory=list)  # (rel, reason), sorted
    unreadable: "list[VerifyEntry]" = field(default_factory=list)  # sorted

    @property
    def code(self) -> ExitCode:
        """The seal's exit code: 11 with an unscannable directory, else 0 (verify_exit_code)."""
        return verify_exit_code(self.unreadable)

    def findings(self) -> list[str]:
        """The stderr lines shown regardless of verbosity: one per directory the walk could not scan."""
        return [status_line(entry) for entry in self.unreadable]


# -----------------------------------------------------------------------------
# Filesystem walking
# -----------------------------------------------------------------------------


def sealable_files(
    root: str,
    mhl_path: "str | None",
    on_skip: "Callable[[str, str, bool], None] | None" = None,
    exclude_patterns: "Sequence[str]" = (),
    *,
    walk: "TreeWalk | None" = None,
) -> Iterator[tuple[str, str, os.stat_result]]:
    """
    Walk `root` recursively (osutils.walk_tree, or `walk` - the walk seam) and
    yield (absolute_path, posix rel, stat_result) for every file a classic seal
    of `root` records.

    Order-agnostic: callers sort (mhl_suite.sorting.sort_key).

    Skips:
      * OS-generated metadata (see mhl_suite.ignorelist), which the system
        rewrites on its own and would break re-verification
      * paths matching `exclude_patterns` (gitignore syntax)
      * `mhl_path`, the manifest itself (so we don't hash what we're writing);
        None when the manifest does not lie in the walked tree
      * whatever scan_directory skips: unreadable directories, entries that are
        not regular files, entries that vanish mid-walk

    `on_skip`, if given, is called as on_skip(rel, reason, is_warning) for each
    skipped entry (except the manifest itself), with the root-relative posix
    path. is_warning is True for an unreadable directory, the reason being the
    OS error.
    """
    spec = exclude_spec(exclude_patterns)

    def _skip(abs_path: str, rel: str, is_dir: bool) -> bool:
        if is_os_junk(os.path.basename(abs_path)):
            if on_skip is not None:
                on_skip(rel, "OS metadata", False)
            return True
        if spec is not None and spec.match_file(rel + "/" if is_dir else rel):
            if on_skip is not None:
                on_skip(rel, "excluded", False)
            return True
        return abs_path == mhl_path  # never hash the manifest being written

    for node in (walk or walk_tree)(root, skip=_skip, on_skip=on_skip).walk():
        yield from node.files


def exclude_spec(patterns: "Sequence[str]") -> "pathspec.PathSpec | None":
    """The gitignore-syntax matcher of `patterns`, or None"""
    return pathspec.PathSpec.from_lines(GitIgnoreSpecPattern, patterns) if patterns else None


def is_excluded(spec: "pathspec.PathSpec | None", rel: str, *, is_dir: bool = False) -> bool:
    """
    Whether the root-relative posix path `rel` is one a walk under `spec` passes
    over: it matches, or one of its parent directories does.
    """
    if spec is None:
        return False
    parts = rel.split("/")
    parents = ("/".join(parts[:i]) + "/" for i in range(1, len(parts)))
    return any(spec.match_file(p) for p in parents) or spec.match_file(rel + "/" if is_dir else rel)


def exclusion_note(patterns: "Sequence[str]") -> str:
    """The <log> clause disclosing a seal's exclude patterns."""
    return f"excluded: {', '.join(patterns)}" if patterns else ""


# -----------------------------------------------------------------------------
# Argument resolution
# -----------------------------------------------------------------------------


def _resolve_seal_algorithms(algorithms: "list[str]") -> list[str]:
    """
    Validate seal algorithm keys and collapse alias duplicates (first wins).

    argparse's type= normally catches bad names, but seal_classic() can be
    called directly, so we re-validate here and raise SealError on an unknown
    algorithm. Aliases resolving to the same manifest tag (e.g.
    xxhash/xxh64/xxhash64be) are deduped.

    `null` records no digest, so combining it with any computable algorithm is
    contradictory and rejected.
    """
    for algorithm in algorithms:
        if algorithm != NULL_TAG:
            try:
                classic_seal_tag(algorithm)
            except KeyError:
                choices = ", ".join([*CLASSIC_NAMES, NULL_TAG])
                raise SealError(f"is not a supported algorithm (choose from {choices})", subject=algorithm) from None
    if NULL_TAG in algorithms and any(a != NULL_TAG for a in algorithms):
        raise SealError("cannot be combined with other algorithms", subject=NULL_TAG)
    seen_tags: set[str] = set()
    resolved: list[str] = []
    for a in algorithms:
        tag = classic_seal_tag(a)
        if tag not in seen_tags:
            seen_tags.add(tag)
            resolved.append(a)
    return resolved


def _sealable_root(root: str) -> str:
    """
    `root` absolute, or SealError when it is absent (with the normalization
    hint) or not a directory.
    """
    root = os.path.abspath(root)
    if os.path.isdir(root):
        return root
    if not os.path.exists(root):
        raise SealError("not found", subject=root, hint=normalization_hint(root))
    raise SealError("is not a directory", subject=root)


def _resolve_output_dir(root: str, output_dir: "str | None") -> str:
    """
    Resolve and validate where seal writes the manifest, raising SealError on
    a bad choice.

    None keeps the manifest at the sealed root (default). Otherwise it must be
    `root` itself or a parent directory: verify resolves each <file> entry
    relative to the manifest's directory and blocks any '..' escape, so only
    an ancestor keeps the recorded paths traversal-free. Returns the absolute
    directory.
    """
    if output_dir is None:
        return root
    output_dir = os.path.abspath(output_dir)
    if not os.path.isdir(output_dir):
        raise SealError("is not a directory", subject=output_dir)
    if root != output_dir and not root.startswith(output_dir + os.sep):
        raise SealError("is not the sealed directory or one of its parents", subject=output_dir)
    return output_dir


def _literal_pattern(rel: str) -> str:
    """
    A gitignore pattern matching exactly the root-relative path `rel`: anchored
    with a leading slash and with glob characters and a trailing space escaped.
    """
    escaped = re.sub(r"([\\*?\[])", r"\\\1", rel)
    if escaped.endswith(" "):
        escaped = escaped[:-1] + "\\ "
    return "/" + escaped


def _reject_unsealable(
    entries: "list[tuple[str, int]]", fd: int, mhl_path: str, root: str, *, removable: bool = True
) -> None:
    """
    Abort the seal (SealError) before any hashing when the walked entries cannot
    be sealed: nothing at all to record, names XML cannot record, names that are
    Unicode- equivalent or byte-identical, then zero-byte files. Pure in-memory
    passes over the stat info the walk already collected; on abort the O_EXCL
    manifest the caller claimed is closed and unlinked. `removable` offers
    removing the empty files as a remedy - not when the entries come from a list
    the manifest answers to, which would then read them as missing.
    """
    lines: list[str] = []
    hint = ""
    subject = None
    lead = relative_posix(root, os.path.dirname(mhl_path))
    if not entries:
        lines.append("nothing to record")
        subject = root
        hint = "No file in scope: the directory is empty, or the exclude patterns leave nothing to seal."
    elif names := unrecordable_names(rel if lead == "." else f"{lead}/{rel}" for rel, _ in entries):
        message, hint = unrecordable_names_refusal(names)
        lines.append(message)
    elif groups := colliding_identity_groups([rel for rel, _ in entries]):
        for group in groups:
            lines.append(f"{len(group)} names are Unicode-equivalent forms of the same name:")
            lines.extend(f"    {rel}  ({rel.encode('utf-8')!r})" for rel in group)
        hint = "Rename the files so no two names are equivalent, and retry."
    elif empty := [rel for rel, size in entries if size == 0]:
        lines.extend(f"'{rel}' is empty and cannot be sealed" for rel in empty)
        flags = " ".join(f"-e {shlex.quote(_literal_pattern(rel))}" for rel in empty)
        hint = f"Remove any empty files, or exclude them with: {flags}" if removable else f"Exclude them with: {flags}"
    else:
        return
    os.close(fd)
    os.unlink(mhl_path)
    raise SealError("\n".join(lines), subject=subject, hint=hint)


# -----------------------------------------------------------------------------
# Streaming manifest writer
# -----------------------------------------------------------------------------

# finishdate is written into the header before hashing starts, then patched in
# place once the walk completes - the placeholder is the same byte length as
# every real ISO-8601 stamp, so the patch never shifts the file.
_FINISHDATE_PLACEHOLDER = "0000-00-00T00:00:00+00:00"


def _creatorinfo_element(tool: str, start_date: str, log: str = "") -> "etree._Element":
    """
    The <creatorinfo> block; finishdate carries the fixed-width placeholder.
    `log` fills the schema's optional free-string <log> element (last in the
    sequence) - the classic dialect's only sanctioned slot for seal context.
    Every value is free text: what XML cannot carry goes in escaped.
    """
    info = etree.Element("creatorinfo")
    for tag, value in [
        ("username", current_username()),
        ("hostname", friendly_hostname()),
        ("tool", tool),
        ("startdate", start_date),
        ("finishdate", _FINISHDATE_PLACEHOLDER),
    ]:
        etree.SubElement(info, tag).text = escape_unrecordable(value)
    if log:
        etree.SubElement(info, "log").text = escape_unrecordable(log)
    return info


def _write_header(fh: BinaryIO, start_date: str, log: str = "") -> int:
    """
    Write the manifest prologue (declaration, <hashlist>, creatorinfo) and
    return the byte offset of the finishdate placeholder so the caller can
    patch it once hashing completes.
    """
    fh.write(b'<?xml version="1.0" encoding="UTF-8"?>\n<hashlist version="1.1">\n')
    info_bytes = serialize(_creatorinfo_element(f"mhl-suite {__version__}", start_date, log))
    placeholder_at = fh.tell() + info_bytes.index(_FINISHDATE_PLACEHOLDER.encode("ascii"))
    fh.write(info_bytes)
    return placeholder_at


def _format_sorted(record: MediaRecord) -> MediaRecord:
    """
    `record` with its hash entries in FORMAT_ORDER - the ASC XSD sequence, which
    classic adopts for its subset.
    """
    order = {fmt: i for i, fmt in enumerate(FORMAT_ORDER)}
    return replace(record, entries=sorted(record.entries, key=lambda e: order.get(e.fmt, len(order))))


def _hash_element(record: MediaRecord) -> "etree._Element":
    """
    One <hash> element: <file>, <size>, <lastmodificationdate>, a child per
    hash entry named by the classic tag of its format (`null` for a hash-less
    seal), then the record's one <hashdate> - the entries share it, since a
    classic record is hashed in a single read pass.
    """
    h = etree.Element("hash")
    etree.SubElement(h, "file").text = record.path
    etree.SubElement(h, "size").text = str(record.size)
    etree.SubElement(h, "lastmodificationdate").text = record.last_modification_date
    for entry in record.entries:
        etree.SubElement(h, classic_seal_tag(entry.fmt)).text = entry.digest
    etree.SubElement(h, "hashdate").text = record.entries[0].hashdate
    return h


def _shown_digests(record: MediaRecord) -> str:
    """
    The verbose [OK] line's tail: the size for a null seal, else `tag: digest`
    per entry.
    """
    if [e.fmt for e in record.entries] == [NULL_TAG]:
        return f"size: {record.size}"
    return "  ".join(f"{classic_seal_tag(e.fmt)}: {e.digest}" for e in record.entries)


def _claim_manifest(output_dir: str, base_name: str, moment: datetime) -> tuple[int, str]:
    """
    Claim `<base_name>_<date>_<HHMMSS>Z.mhl` in `output_dir` atomically and
    return (fd, path).

    O_CREAT | O_EXCL makes the existence check and creation a single syscall,
    eliminating the TOCTOU race of exists()-then-open; the second of two
    concurrent seals gets FileExistsError and moves to the next numeric suffix.
    """
    timestamp = filename_timestamp(moment)
    mhl_path = os.path.join(output_dir, f"{base_name}_{timestamp}.mhl")
    suffix = 0
    while True:
        try:
            return os.open(mhl_path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o666), mhl_path
        except FileExistsError:
            suffix += 1
            mhl_path = os.path.join(output_dir, f"{base_name}_{timestamp}_{suffix}.mhl")


@contextlib.contextmanager
def _writing(mhl_path: str) -> Generator[None]:
    """
    Raise an OSError from writing the manifest as the SealError the CLI renders.
    """
    try:
        yield
    except OSError as exc:
        raise SealError(f"cannot be written: {exc.strerror or exc}", subject=mhl_path, code=ExitCode.ERROR) from exc


def _write_manifest(
    fd: int, mhl_path: str, start_date: str, log: str, records: "Iterable[MediaRecord]", on_line: "OnLine | None"
) -> "list[MediaRecord]":
    """
    Stream the manifest through the fd already held from the O_EXCL claim (never
    re-opening by path, which would be another race window): header, one <hash>
    element per record as it arrives, closing tag, then the real completion
    instant patched over the header's fixed-width finishdate placeholder, and a
    sync to the medium. Returns the records written, in order.

    A write or sync failure raises SealError naming the manifest; an unreadable
    media file or an interrupt propagates as it is. Either way the claimed file
    is removed.
    """
    written: list[MediaRecord] = []
    fh = os.fdopen(fd, "r+b")
    try:
        with _writing(mhl_path):
            finishdate_at = _write_header(fh, start_date, log)
        for incoming in records:
            record = _format_sorted(incoming)
            with _writing(mhl_path):
                fh.write(serialize(_hash_element(record)))
            written.append(record)
            if on_line is not None:
                on_line(f"[OK] {record.path}  {_shown_digests(record)}")
        with _writing(mhl_path):
            fh.write(b"</hashlist>\n")
            fh.seek(finishdate_at)
            fh.write(iso_timestamp(datetime.now(UTC)).encode("ascii"))
            sync_to_disk(fh)
            fh.close()
    except BaseException:
        # close() re-flushes; suppressed so it cannot replace the error in flight.
        with contextlib.suppress(OSError):
            fh.close()
        discard(mhl_path)
        raise
    return written


# -----------------------------------------------------------------------------
# Seal command
# -----------------------------------------------------------------------------


def seal_classic(
    root: str,
    algorithms: "list[str]",
    output_dir: "str | None" = None,
    *,
    exclude_patterns: "Sequence[str]" = (),
    on_line: "OnLine | None" = None,
    on_total: "Callable[[int], None] | None" = None,
    on_progress: "Callable[[int], None] | None" = None,
) -> SealResult:
    """
    Walk `root`, hash every non-excluded file, and write an MHL manifest.
    Returns the SealResult (manifest path, records, what was skipped); raises
    SealError (CLI-ready message) when the seal cannot proceed. `on_line`, if
    given, receives each entry's line as it happens. `on_total`, if given, is
    called once with the byte volume about to be hashed (0 for a null seal,
    which reads nothing) after the walk and before hashing; `on_progress`
    receives per-chunk byte counts as files hash - together, what a progress
    bar paces against.

    `algorithms` is one or more hash-algorithm keys (see mhl_suite.algorithms).
    When more than one is given, every file is read once and all digests are
    computed from that single stream, and the manifest records one hash element
    per format per file.

    `output_dir` chooses where the manifest is written. It defaults to the
    sealed directory root. When given, it must be `root` itself or an ancestor -
    verify resolves each <file> entry relative to the manifest's own directory
    and rejects any entry that escapes it via '..', so only an ancestor keeps
    every recorded path traversal-free. The <file> paths are therefore written
    relative to `output_dir`.

    Behaviour:
      * Manifest filename: <basename>_<date>_<HHMMSS>Z.mhl (UTC; named after `root`),
        claimed atomically with O_CREAT|O_EXCL (numeric suffix on collision) so
        two parallel seal invocations always land on distinct paths.
      * Hidden files and directories are included; only OS-generated metadata
        (see mhl_suite.ignorelist) and paths matching `exclude_patterns`
        (gitignore syntax) are skipped. Files that vanish during the walk are
        skipped without aborting.
      * The manifest is streamed: each <hash> element is written as its file's
        digests arrive, and the header's finishdate placeholder is patched in
        place at the end - peak memory holds one element, not the tree.
      * The finished manifest is synced to the medium before the seal returns. A
        write or sync failure raises SealError; that, or any other abort once
        writing has begun, removes the unfinished manifest.
      * A file that cannot be read ends the seal with an MhlError naming it.
      * Concurrency is fully automatic (mhl_suite.hashing measures the storage
        and parallelises only when that's faster).
    """
    algorithms = _resolve_seal_algorithms(algorithms)
    patterns = list(dict.fromkeys(exclude_patterns))

    root = _sealable_root(root)
    output_dir = _resolve_output_dir(root, output_dir)

    base_name = os.path.basename(root)

    # op_start stamps <startdate>. Each file's <hashdate> is captured separately
    # as that file is hashed.
    op_start = datetime.now(UTC)
    start_date = iso_timestamp(op_start)

    fd, mhl_path = _claim_manifest(output_dir, base_name, op_start)

    # Collected, not reported as the walk hits them: the walk runs in
    # filesystem order, so streaming these would report the same tree in a
    # different order on every volume. Sorted once, below.
    skipped: list[tuple[str, str]] = []
    unreadable: list[VerifyEntry] = []

    def _on_skip(rel: str, reason: str, is_warning: bool) -> None:
        if is_warning:
            unreadable.append(unscannable_directory_entry(rel, reason))
        else:
            skipped.append((rel, reason))

    # Walk the tree first, then hash. Materialising the entry list lets files
    # hash concurrently while the manifest is still emitted in sorted order.
    entries = list(sealable_files(root, mhl_path, on_skip=_on_skip, exclude_patterns=patterns))
    skipped.sort(key=lambda s: sort_key(s[0]))
    unreadable.sort(key=lambda e: sort_key(e.path))
    if on_line is not None:
        for rel, reason in skipped:
            on_line(f"[SKIP] {rel} ({reason})")

    # The single sort of the run: it fixes hashing order and manifest order
    # alike, and it precedes the empty-file check so that abort lists its files
    # in the same order too.
    entries.sort(key=lambda e: sort_key(e[1]))

    # Refuse ambiguous names, then zero-byte files, before any hashing; on abort
    # this releases the O_EXCL manifest fd claimed above.
    _reject_unsealable([(rel, st.st_size) for _, rel, st in entries], fd, mhl_path, root)

    # `null` records no digest, so a null seal reads no bytes - each record
    # just gets an empty <null> and the run timestamp.
    null_seal = algorithms == [NULL_TAG]
    sizes = [st.st_size for _, _, st in entries]
    if on_total is not None:
        on_total(0 if null_seal else sum(sizes))
    if null_seal:
        hashed: Iterator[list[HashEntry]] = ([HashEntry(NULL_TAG, "", hashdate=start_date)] for _ in entries)
    else:
        formats = [classic_seal_algorithm(a).name for a in algorithms]
        hashed = compute_entries([fp for fp, _, _ in entries], sizes, [formats] * len(entries), on_progress=on_progress)

    # Paths are relative to the manifest's own directory (output_dir) so
    # verify resolves them correctly; forward slashes per the MHL spec.
    # The bytes are the walk's, verbatim: byte-exact verifiers match
    # manifest paths against readdir output literally, so any rewriting
    # here breaks them, while normalising verifiers accept either form.
    # Our own verify falls back to NFC-equivalent matching, so a name
    # whose form drifts in a later round-trip still resolves.
    records = (
        MediaRecord(
            path=relative_posix(filepath, output_dir),
            size=stat_result.st_size,
            last_modification_date=file_dates(stat_result)[1],
            entries=file_entries,
        )
        for (filepath, _rel, stat_result), file_entries in zip(entries, hashed, strict=True)
    )
    written = _write_manifest(fd, mhl_path, start_date, _context_log(root, exclusion_note(patterns)), records, on_line)
    if on_line is not None:
        on_line(f"Created MHL: {mhl_path}")
    return SealResult(manifest_path=mhl_path, records=written, skipped=skipped, unreadable=unreadable)


def _context_log(root: str, extra: str = "", context: "Mapping[str, str] | None" = None) -> str:
    """
    The <log> text: seal context (OS, kernel, source filesystem/driver) - the
    recorded byte form of a name is only as meaningful as the filesystem that
    reported it - followed by any caller provenance. `context` stands in for
    `root`'s own when the records describe another medium.
    """
    parts = [f"{key}={value}" for key, value in (context or seal_context(root)).items()]
    if extra:
        parts.append(extra)
    return "; ".join(parts)


# -----------------------------------------------------------------------------
# Seal from digests obtained elsewhere
# -----------------------------------------------------------------------------


def seal_classic_records(
    root: str,
    records: "list[MediaRecord]",
    *,
    log: str = "",
    output_dir: "str | None" = None,
    seal_context: "Mapping[str, str] | None" = None,
    on_line: "OnLine | None" = None,
) -> SealResult:
    """
    Write an MHL manifest for `root` from pre-computed records (paths relative
    to `root`, sizes and modification dates filled, entries in classic-
    representable formats with their hashdate). Returns the SealResult; raises
    SealError when the seal cannot proceed. `seal_context` replaces `root`'s own
    in the <log> when the records describe another medium. `on_line` as for
    seal_classic.
    """
    root = _sealable_root(root)
    output_dir = _resolve_output_dir(root, output_dir)

    op_start = datetime.now(UTC)
    fd, mhl_path = _claim_manifest(output_dir, os.path.basename(root), op_start)

    records = sorted(records, key=lambda r: sort_key(r.path))
    _reject_unsealable([(r.path, r.size or 0) for r in records], fd, mhl_path, root, removable=False)

    # The manifest's paths are relative to its own directory, which may be an
    # ancestor of `root`.
    placed = (replace(r, path=relative_posix(os.path.join(root, r.path), output_dir)) for r in records)
    written = _write_manifest(
        fd, mhl_path, iso_timestamp(op_start), _context_log(root, log, seal_context), placed, on_line
    )
    if on_line is not None:
        on_line(f"Created MHL: {mhl_path}")
    return SealResult(manifest_path=mhl_path, records=written)
