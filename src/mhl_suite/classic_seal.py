"""
Classic MHL seal engine.

Walks a directory, hashes every non-excluded file (read-once across all
requested formats, concurrency auto-tuned by mhl_suite.hashing), and streams a
classic MHL manifest to disk as digests arrive - the manifest is never built
as an in-memory DOM, so a 100k-file shoot costs one <hash> element of memory.

Argument and filesystem problems raise SealError for the CLI to render and map
to an exit code; this module never calls sys.exit. Verbose per-file [OK]/[SKIP]
lines are still printed here (seal is the interactive command's body), but all
failures travel as exceptions.
"""

import os
import sys
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import BinaryIO

from lxml import etree

from mhl_suite import __version__, hashing
from mhl_suite.algorithms import CLASSIC_NAMES, NULL_TAG, classic_seal_algorithm, classic_seal_tag
from mhl_suite.ignorelist import is_os_junk
from mhl_suite.osutils import (
    colliding_identity_groups,
    current_username,
    friendly_hostname,
    normalization_variant_on_disk,
    seal_context,
)
from mhl_suite.sorting import sort_key


class SealError(Exception):
    """A seal cannot proceed (bad arguments, unusable target, empty files). The message is CLI-ready stderr text."""


def _relative_posix(path: str, base: str) -> str:
    """
    `path` relative to `base` with forward slashes, as the manifest and the sort
    key both want it.
    """
    rel = os.path.relpath(path, base)
    return rel.replace(os.sep, "/") if os.sep != "/" else rel


# -----------------------------------------------------------------------------
# Filesystem walking
# -----------------------------------------------------------------------------


def _iter_files_for_seal(
    root: str,
    mhl_path: str,
    on_skip: "Callable[[str, str, bool], None] | None" = None,
) -> Iterator[tuple[str, os.stat_result]]:
    """
    Walk `root` recursively and yield (absolute_path, stat_result) for every
    file that should appear in the manifest. Hidden files and directories (names
    starting with '.') are included.

    The caller sorts the materialised result (mhl_suite.sorting.sort_key), so
    this walk is deliberately order-agnostic.

    Skips:
      * OS-generated metadata (see mhl_suite.ignorelist), which the system
        rewrites on its own and would break re-verification
      * the manifest file itself (so we don't hash what we're writing)
      * entries that disappear or stat-fail mid-walk

    `on_skip`, if given, is called as on_skip(path, reason, is_warning) for each
    skipped entry (except the manifest itself). is_warning is True for an
    unreadable directory - a silently-dropped directory means media missing from
    the manifest, so the caller surfaces it regardless of verbosity.

    Implementation note: os.scandir rather than os.walk because DirEntry caches
    the stat() info from getdents64, saving a syscall per file (~13% faster on a
    1000-file tree). Structured iteratively (stack-based) to avoid Python's
    recursion limit on deeply nested shoots.
    """
    pending = [root]

    while pending:
        current = pending.pop()
        try:
            entries = list(os.scandir(current))
        except OSError as exc:
            # Permission or vanished-directory. Unlike os.walk's silent
            # onerror=None, we report it: a dropped directory means its files
            # are absent from the manifest and therefore unprotected.
            if on_skip is not None:
                on_skip(current, f"unreadable: {exc.strerror or exc}", True)
            continue

        subdirs: list[str] = []
        for entry in entries:
            if is_os_junk(entry.name):
                if on_skip is not None:
                    on_skip(entry.path, "OS metadata", False)
                continue
            try:
                if entry.is_dir(follow_symlinks=False):
                    subdirs.append(entry.path)
                    continue
                if not entry.is_file(follow_symlinks=False):
                    if on_skip is not None:
                        on_skip(entry.path, "not a regular file", False)
                    continue
                # Skip the manifest we're currently writing.
                if entry.path == mhl_path:
                    continue
                yield entry.path, entry.stat(follow_symlinks=False)
            except OSError:
                # File vanished between scandir and stat - skip it.
                if on_skip is not None:
                    on_skip(entry.path, "vanished", False)
                continue

        pending.extend(subdirs)


# -----------------------------------------------------------------------------
# Argument resolution
# -----------------------------------------------------------------------------


def _resolve_seal_algorithms(algorithms: "list[str]") -> list[str]:
    """
    Validate seal algorithm keys and collapse alias duplicates (first wins).

    argparse's type= normally catches bad names, but seal_classic() can be
    called directly, so we re-validate here and raise SealError on an unknown
    algorithm. Aliases resolving to the same manifest tag (e.g.
    xxhash/xxh64/xxhash64be) are deduped, preserving first-appearance order.

    `null` records no digest, so combining it with any computable algorithm is
    contradictory and rejected.
    """
    for algorithm in algorithms:
        if algorithm != NULL_TAG:
            try:
                classic_seal_tag(algorithm)
            except KeyError:
                choices = ", ".join([*CLASSIC_NAMES, NULL_TAG])
                raise SealError(f"'{algorithm}' is not a supported algorithm (choose from {choices})") from None
    if NULL_TAG in algorithms and any(a != NULL_TAG for a in algorithms):
        raise SealError("'null' cannot be combined with other algorithms")
    seen_tags: set[str] = set()
    resolved: list[str] = []
    for a in algorithms:
        tag = classic_seal_tag(a)
        if tag not in seen_tags:
            seen_tags.add(tag)
            resolved.append(a)
    return resolved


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
        raise SealError(f"'{output_dir}' is not a directory")
    if root != output_dir and not root.startswith(output_dir + os.sep):
        raise SealError(f"'{output_dir}' is not the sealed directory or one of its parents")
    return output_dir


def _reject_empty_files(entries: "list[tuple[str, os.stat_result]]", root: str, fd: int, mhl_path: str) -> None:
    """
    Abort the seal (SealError) if any walked entry is a zero-byte file.

    The XSD makes <size> mandatory and xs:positiveInteger (>= 1) - so an empty
    file must not be represented in any seal mode. The scan is a pure
    in-memory pass over the stat info the walk already collected, running
    before any hashing so no compute is wasted. On abort it closes + unlinks
    the O_EXCL manifest the caller already claimed.
    """
    empty = [fp for fp, st in entries if st.st_size == 0]
    if not empty:
        return
    os.close(fd)
    os.unlink(mhl_path)

    lines = [f"'{_relative_posix(fp, root)}' is empty and cannot be sealed" for fp in empty]
    lines.append("  Remove or exclude any empty files and retry.")
    raise SealError("\n".join(lines))


def _reject_name_collisions(entries: "list[tuple[str, os.stat_result]]", root: str, fd: int, mhl_path: str) -> None:
    """
    Abort the seal (SealError) if any walked names are Unicode-equivalent or
    byte-identical (see colliding_identity_groups). Runs before any hashing;
    on abort it closes + unlinks the O_EXCL manifest the caller already
    claimed.
    """
    groups = colliding_identity_groups([_relative_posix(fp, root) for fp, _ in entries])
    if not groups:
        return
    os.close(fd)
    os.unlink(mhl_path)

    lines = []
    for group in groups:
        lines.append(f"{len(group)} names are Unicode-equivalent forms of the same name:")
        lines.extend(f"    {rel}  ({rel.encode('utf-8')!r})" for rel in group)
    lines.append("  Rename the files so no two names are equivalent, and retry.")
    raise SealError("\n".join(lines))


# -----------------------------------------------------------------------------
# Hashing
# -----------------------------------------------------------------------------


def _hash_files(paths: list[str], sizes: list[int], algorithms: "list[str]") -> "Iterator[tuple[list[str], str]]":
    """
    Yield (digests, hashdate) per path - one digest per algorithm in order,
    plus the ISO-8601 UTC instant hashing finished - through the adaptive
    controller (concurrency auto-tuned to the storage).

    The hashdate is captured inside the worker the moment get_hashes returns,
    so it reflects when that file's read-once pass actually completed even
    when files are hashed concurrently in windows. get_hashes/run_hash_jobs
    are resolved at call time (module globals) so test monkeypatches still
    intercept them.
    """
    factories = [classic_seal_algorithm(a).factory for a in algorithms]
    jobs: list[hashing.HashJob[tuple[list[str], str]]] = [
        (
            lambda mon, p=p: (
                hashing.get_hashes(p, factories, on_progress=mon),
                _iso(datetime.now(UTC)),
            )
        )
        for p in paths
    ]
    return hashing.run_hash_jobs(paths, sizes, jobs, lambda: hashing.calibrate_hash_bandwidth(factories))


# -----------------------------------------------------------------------------
# Streaming manifest writer
# -----------------------------------------------------------------------------

# finishdate is written into the header before hashing starts, then patched in
# place once the walk completes - the placeholder is the same byte length as
# every real ISO-8601 stamp, so the patch never shifts the file.
_FINISHDATE_PLACEHOLDER = "0000-00-00T00:00:00+00:00"


def _iso(moment: datetime) -> str:
    """ISO-8601 in local time with a ±HH:MM offset, e.g. 2026-07-16T11:45:00+01:00."""
    return moment.astimezone().isoformat(timespec="seconds")


def _serialize(element: "etree._Element", indent: str = "  ") -> bytes:
    """One pretty-printed element, indented for its place inside <hashlist>."""
    text = etree.tostring(element, pretty_print=True, encoding="unicode")
    return "".join(f"{indent}{line}\n" for line in text.splitlines()).encode("utf-8")


def _creatorinfo_element(tool: str, start_date: str, log: str = "") -> "etree._Element":
    """
    The <creatorinfo> block; finishdate carries the fixed-width placeholder.
    `log` fills the schema's optional free-string <log> element (last in the
    sequence) - the classic dialect's only sanctioned slot for seal context.
    """
    info = etree.Element("creatorinfo")
    for tag, value in [
        ("username", current_username()),
        ("hostname", friendly_hostname()),
        ("tool", tool),
        ("startdate", start_date),
        ("finishdate", _FINISHDATE_PLACEHOLDER),
    ]:
        etree.SubElement(info, tag).text = value
    if log:
        etree.SubElement(info, "log").text = log
    return info


def _write_header(fh: BinaryIO, start_date: str, log: str = "") -> int:
    """
    Write the manifest prologue (declaration, <hashlist>, creatorinfo) and
    return the byte offset of the finishdate placeholder so the caller can
    patch it once hashing completes.
    """
    fh.write(b'<?xml version="1.0" encoding="UTF-8"?>\n<hashlist version="1.1">\n')
    info_bytes = _serialize(_creatorinfo_element(f"simple-mhl {__version__}", start_date, log))
    placeholder_at = fh.tell() + info_bytes.index(_FINISHDATE_PLACEHOLDER.encode("ascii"))
    fh.write(info_bytes)
    return placeholder_at


@dataclass(frozen=True)
class SealRecord:
    """
    One file as the manifest records it: `rel_path` posix, relative to the
    manifest's directory; `digests` maps classic manifest tags to their values;
    `stat` supplies the size, and the modification date unless `last_modified`
    carries another tool's (a refactored transfer report's).
    """

    rel_path: str
    stat: os.stat_result
    digests: "dict[str, str]"
    hashdate: str
    last_modified: "str | None" = None


def _hash_element(record: SealRecord) -> "etree._Element":
    """One <hash> element (a hash child per sealed format, then <hashdate>)."""
    h = etree.Element("hash")
    etree.SubElement(h, "file").text = record.rel_path
    etree.SubElement(h, "size").text = str(record.stat.st_size)
    last_modified = record.last_modified or _iso(datetime.fromtimestamp(record.stat.st_mtime, UTC))
    etree.SubElement(h, "lastmodificationdate").text = last_modified
    for xml_tag, digest in record.digests.items():
        etree.SubElement(h, xml_tag).text = digest
    etree.SubElement(h, "hashdate").text = record.hashdate
    return h


def _claim_manifest(output_dir: str, base_name: str, moment: datetime) -> tuple[int, str]:
    """
    Claim `<base_name>_<UTC-timestamp>.mhl` in `output_dir` atomically and
    return (fd, path).

    O_CREAT | O_EXCL makes the existence check and creation a single syscall,
    eliminating the TOCTOU race of exists()-then-open; the second of two
    concurrent seals gets FileExistsError and moves to the next numeric suffix.
    """
    timestamp = moment.strftime("%Y-%m-%d_%H%M%S")
    mhl_path = os.path.join(output_dir, f"{base_name}_{timestamp}.mhl")
    suffix = 0
    while True:
        try:
            return os.open(mhl_path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o666), mhl_path
        except FileExistsError:
            suffix += 1
            mhl_path = os.path.join(output_dir, f"{base_name}_{timestamp}_{suffix}.mhl")


def _write_manifest(fd: int, start_date: str, log: str, records: "Iterable[SealRecord]", verbose: bool) -> None:
    """
    Stream the manifest through the fd already held from the O_EXCL claim
    (never re-opening by path, which would be another race window): header,
    one <hash> element per record as it arrives, closing tag, then the real
    completion instant patched over the header's fixed-width finishdate
    placeholder.
    """
    with os.fdopen(fd, "r+b") as fh:
        finishdate_at = _write_header(fh, start_date, log)
        for record in records:
            fh.write(_serialize(_hash_element(record)))
            if verbose:
                if list(record.digests) == [NULL_TAG]:
                    print(f"[OK] {record.rel_path}  size: {record.stat.st_size}")
                else:
                    shown = "  ".join(f"{tag}: {digest}" for tag, digest in record.digests.items())
                    print(f"[OK] {record.rel_path}  {shown}")
        fh.write(b"</hashlist>\n")
        fh.seek(finishdate_at)
        fh.write(_iso(datetime.now(UTC)).encode("ascii"))


# -----------------------------------------------------------------------------
# Seal command
# -----------------------------------------------------------------------------


def seal_classic(root: str, algorithms: "list[str]", verbose: bool = False, output_dir: "str | None" = None) -> str:
    """
    Walk `root`, hash every non-excluded file, and write an MHL manifest.
    Returns the manifest path; raises SealError (CLI-ready message) when the
    seal cannot proceed.

    `algorithms` is one or more hash-algorithm keys (see mhl_suite.algorithms).
    When more than one is given, every file is read once and all digests are
    computed from that single stream, and the manifest records one hash
    element per format per file.

    `output_dir` chooses where the manifest is written. It defaults to the
    sealed directory root. When given, it must be `root` itself or an ancestor
    - verify resolves each <file> entry relative to the manifest's own
    directory and rejects any entry that escapes it via '..', so only an
    ancestor keeps every recorded path traversal-free. The <file> paths are
    therefore written relative to `output_dir`.

    Behaviour:
      * Manifest filename: <basename>_<UTC-timestamp>.mhl (named after `root`),
        claimed atomically with O_CREAT|O_EXCL (numeric suffix on collision) so
        two parallel seal invocations always land on distinct paths.
      * Hidden files and directories are included; only OS-generated metadata
        (see mhl_suite.ignorelist) is skipped. Files that vanish during the
        walk are skipped without aborting.
      * The manifest is streamed: each <hash> element is written as its
        file's digests arrive, and the header's finishdate placeholder is
        patched in place at the end - peak memory holds one element, not the
        tree.
      * Concurrency is fully automatic (mhl_suite.hashing measures the storage
        and parallelises only when that's faster).

    Output (print, not part of the result):
      [OK] <path>  <algo>: <digest>             (verbose only, per hashed file)
      [SKIP] <path> (<reason>)                  (verbose only, skipped entry)
      [WARNING] skipped: <path> (<reason>)      (always, on stderr; dropped dir)
      Created MHL: <path>                       (verbose only, on completion)
    """
    algorithms = _resolve_seal_algorithms(algorithms)

    root = os.path.abspath(root)
    if not os.path.isdir(root):
        msg = f"'{root}' is not a directory"
        variant = normalization_variant_on_disk(root)
        if variant is not None and os.path.isdir(variant):
            msg += f"\n  A directory with a different Unicode normalization exists - did you mean:\n    {variant}"
        raise SealError(msg)

    output_dir = _resolve_output_dir(root, output_dir)

    base_name = os.path.basename(root)

    # op_start stamps <startdate> - the same instant advanced-mhl records as
    # <creationdate>.
    # Each file's <hashdate> is captured separately as that file is hashed.
    op_start = datetime.now(UTC)
    start_date = _iso(op_start)

    fd, mhl_path = _claim_manifest(output_dir, base_name, op_start)

    # Buffered rather than printed as the walk hits them: the walk runs in
    # filesystem order, so streaming these would report the same tree in a
    # different order on every volume.
    #
    # Only what will actually be printed is kept. Warnings (one per unreadable
    # directory) are bounded by the directory count and always shown. Per-entry
    # skips are dropped unless -v asked for them, which matters on a card
    # round-tripped through exFAT: an AppleDouble beside every file would
    # otherwise buffer one string per file for output nobody requested.
    skips: list[tuple[str, str, bool]] = []

    def _on_skip(path: str, reason: str, is_warning: bool) -> None:
        if is_warning or verbose:
            skips.append((_relative_posix(path, root), reason, is_warning))

    # Walk the tree first, then hash. Materialising the entry list lets files
    # hash concurrently while the manifest is still emitted in sorted order.
    entries = list(_iter_files_for_seal(root, mhl_path, on_skip=_on_skip))

    for rel_posix, reason, is_warning in sorted(skips, key=lambda s: sort_key(s[0])):
        if is_warning:
            # Always shown: a dropped directory leaves files unprotected.
            sys.stderr.write(f"[WARNING] skipped: {rel_posix} ({reason})\n")
        elif verbose:
            print(f"[SKIP] {rel_posix} ({reason})")

    # The single sort of the run: it fixes hashing order and manifest order
    # alike, and it precedes the empty-file check so that abort lists its files
    # in the same order too.
    entries.sort(key=lambda e: sort_key(_relative_posix(e[0], root)))

    # Refuse ambiguous names, then zero-byte files, before any hashing; on abort
    # these release the O_EXCL manifest fd claimed above.
    _reject_name_collisions(entries, root, fd, mhl_path)
    _reject_empty_files(entries, root, fd, mhl_path)

    xml_tags = [classic_seal_tag(a) for a in algorithms]
    paths = [fp for fp, _ in entries]
    # `null` records no digest, so a null seal reads no bytes - each entry
    # just gets an empty <null> and the run timestamp.
    if algorithms == [NULL_TAG]:
        digests: Iterator[tuple[list[str], str]] = (([""], start_date) for _ in entries)
    else:
        digests = _hash_files(paths, [st.st_size for _, st in entries], algorithms)

    # Paths are relative to the manifest's own directory (output_dir) so
    # verify resolves them correctly; forward slashes per the MHL spec.
    # The bytes are the walk's, verbatim: byte-exact verifiers match
    # manifest paths against readdir output literally, so any rewriting
    # here breaks them, while normalising verifiers accept either form.
    # Our own verify falls back to NFC-equivalent matching, so a name
    # whose form drifts in a later round-trip still resolves.
    records = (
        SealRecord(
            _relative_posix(filepath, output_dir), stat_result, dict(zip(xml_tags, file_digests, strict=True)), hashdate
        )
        for (filepath, stat_result), (file_digests, hashdate) in zip(entries, digests, strict=True)
    )
    _write_manifest(fd, start_date, _context_log(root), records, verbose)

    if verbose:
        print(f"Created MHL: {mhl_path}")
    return mhl_path


def _context_log(root: str, extra: str = "") -> str:
    """
    The <log> text: seal context (OS, kernel, source filesystem/driver) - the
    recorded byte form of a name is only as meaningful as the filesystem that
    reported it - followed by any caller provenance.
    """
    context = "; ".join(f"{key}={value}" for key, value in seal_context(root).items())
    return f"{context}; {extra}" if extra else context


# -----------------------------------------------------------------------------
# Seal from digests obtained elsewhere
# -----------------------------------------------------------------------------


def seal_classic_records(
    root: str,
    records: "list[SealRecord]",
    *,
    log: str = "",
    verbose: bool = False,
    output_dir: "str | None" = None,
) -> str:
    """
    Write an MHL manifest for `root` from pre-computed records. Everything else
    matches seal_classic. Returns the manifest path; raises SealError when the
    seal cannot proceed.
    """
    root = os.path.abspath(root)
    if not os.path.isdir(root):
        raise SealError(f"'{root}' is not a directory")
    if not records:
        raise SealError("nothing to record")
    output_dir = _resolve_output_dir(root, output_dir)

    op_start = datetime.now(UTC)
    fd, mhl_path = _claim_manifest(output_dir, os.path.basename(root), op_start)

    records = sorted(records, key=lambda r: sort_key(r.rel_path))
    entries = [(os.path.join(root, r.rel_path), r.stat) for r in records]
    _reject_name_collisions(entries, root, fd, mhl_path)
    _reject_empty_files(entries, root, fd, mhl_path)

    # The manifest's paths are relative to its own directory, which may be an
    # ancestor of `root`.
    placed = (
        replace(r, rel_path=_relative_posix(abs_path, output_dir))
        for (abs_path, _), r in zip(entries, records, strict=True)
    )
    _write_manifest(fd, _iso(op_start), _context_log(root, log), placed, verbose)

    if verbose:
        print(f"Created MHL: {mhl_path}")
    return mhl_path
