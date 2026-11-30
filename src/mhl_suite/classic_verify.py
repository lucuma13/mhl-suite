"""
Classic MHL verification: the manifest parser and the dialect policy.

parse_classic_manifest() streams a classic manifest into the engine's
FileRecords (one pass, also yielding the byte weight the progress bar uses);
verify_classic() runs those records through the shared engine
(mhl_suite.verify) and applies classic policy - exit-code derivation and the
weak-check notices; diff_classic() runs them through the shared diff core
against the manifest's folder. Never prints and never exits: a manifest the OS
refuses to read raises UnreadableManifestError and a parse failure
MalformedManifestError, inside the parser only (an I/O error during hashing is
a per-file outcome, not a manifest failure), and the CLIs render the
returned VerifyReport via the shared renderer (mhl_suite.verify).
"""

import io
import os
from dataclasses import dataclass
from typing import TYPE_CHECKING

from lxml import etree

from mhl_suite import verify as verify_core
from mhl_suite._exit_codes import ExitCode
from mhl_suite.algorithms import ASC_FORMATS, CLASSIC_TAGS, NULL_TAG, classic_canonical_tag, classic_check
from mhl_suite.classic_seal import sealable_files
from mhl_suite.errors import MhlError
from mhl_suite.sorting import sort_key
from mhl_suite.verify import (
    VERIFY_ALL,
    ErrorKind,
    FileRecord,
    Status,
    SubsetScope,
    VerifyEntry,
    VerifyReport,
    verify_exit_code,
)
from mhl_suite.xmlutil import is_asc_root, iterparse, localname, parser_reason, release_processed, root_element

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence
    from typing import BinaryIO

    from mhl_suite.osutils import TreeWalk
    from mhl_suite.subset import Subset
    from mhl_suite.verify import Digests


class UnreadableManifestError(MhlError):
    """
    The OS refused to read the manifest. Not a NotManifestError: whether the
    file is a manifest is unknown, and the callers that skip non-manifests must
    not skip this.
    """

    code = ExitCode.ERROR

    def __init__(self, path: str, exc: OSError) -> None:
        super().__init__(f"cannot be read: {exc.strerror or exc}", subject=path)


class MalformedManifestError(MhlError):
    """The manifest is not well-formed XML; `reason` is the parser's own text."""

    code = ExitCode.MALFORMED_XML

    def __init__(self, path: str, reason: str) -> None:
        super().__init__(f"is not well-formed XML: {reason}", subject=path)
        self.reason = reason


class NotManifestError(MhlError):
    """
    Well-formed XML whose root element is not <hashlist> is not an MHL manifest.
    """

    code = ExitCode.ERROR

    def __init__(self, path: str, message: str = "is not an MHL manifest") -> None:
        super().__init__(message, subject=path)


class AscManifestError(NotManifestError):
    """
    An ASC MHL (v2) manifest handed to the classic reader. Both dialects use a
    <hashlist> root, so the root name alone cannot tell them apart; the
    classic reader must refuse rather than read zero records out of it.
    """

    def __init__(self, path: str) -> None:
        super().__init__(path, "is an ASC MHL manifest")


@dataclass
class ParsedManifest:
    """A classic manifest reduced to engine records plus its progress weight."""

    records: list[FileRecord]
    # Total recorded bytes of the entries verify will actually hash-read (<null>
    # and unrecognised-only entries read no media bytes), used to weight the
    # progress bar.
    hash_bytes: int


def parse_classic_manifest(mhl_file: str) -> ParsedManifest:
    """
    Stream `mhl_file` (iterparse, one <hash> element in memory at a time) into
    FileRecords. Raises UnreadableManifestError when the OS refuses to read the
    file, MalformedManifestError when it cannot be parsed as XML - the caller
    maps that to ExitCode.MALFORMED_XML - and
    NotManifestError when it parses but it's not an MHL manifest - or its
    subclass AscManifestError for an ASC MHL <hashlist>, whose <path> records
    the classic reader would not see.

    Per entry: the <file> path as recorded (forward slashes), every recognised
    hash element as a HashCheck (unrecognised formats are skipped exactly as if
    absent), the <null> marker, and the <size> - a non-decimal size becomes a
    per-file defect rather than failing the parse, because isdecimal() rejects
    the Unicode "digits" int() would silently convert to the wrong value
    (corruption or tampering). Entries without a <file> child are silently
    skipped.
    """
    return _parse_classic(mhl_file, lambda: mhl_file)


def parse_classic_bytes(data: bytes, label: str) -> ParsedManifest:
    """
    parse_classic_manifest over bytes already in memory; errors name `label`.
    """
    return _parse_classic(label, lambda: io.BytesIO(data))


def _parse_classic(label: str, source: "Callable[[], str | BinaryIO]") -> ParsedManifest:
    """
    The classic parser over `source()` (a path or a fresh stream, opened twice);
    errors name `label`.
    """
    records: list[FileRecord] = []
    hash_bytes = 0
    try:
        root = root_element(source())
        if localname(root.tag) != "hashlist":
            raise NotManifestError(label)
        if is_asc_root(root):
            raise AscManifestError(label)
        for _, h in iterparse(source(), events=("end",), tag="{*}hash"):
            file_el = h.find("{*}file")
            if file_el is None or file_el.text is None:
                release_processed(h)
                continue

            checks = []
            has_null = False
            for child in h:
                name = localname(child.tag).lower()
                if name == NULL_TAG:
                    has_null = True
                    continue
                check = classic_check(name, child.text or "")
                if check is not None:
                    checks.append(check)

            recorded_size: int | None = None
            defect: ErrorKind | None = None
            size_el = h.find("{*}size")
            if size_el is not None and size_el.text is not None:
                size_text = size_el.text.strip()
                if size_text.isdecimal():
                    recorded_size = int(size_text)
                else:
                    defect = ErrorKind.MALFORMED_SIZE

            records.append(
                FileRecord(
                    path=file_el.text,
                    checks=checks,
                    recorded_size=recorded_size,
                    has_null=has_null,
                    defect=defect,
                )
            )
            if checks and recorded_size is not None:
                hash_bytes += recorded_size
            release_processed(h)
    except etree.XMLSyntaxError as exc:
        raise MalformedManifestError(label, parser_reason(exc)) from exc
    except OSError as exc:
        raise UnreadableManifestError(label, exc) from exc
    return ParsedManifest(records=records, hash_bytes=hash_bytes)


def _resolve_selection(algorithm: "str | list[str] | None") -> "str | list[str] | None":
    """
    Resolve the optional -a value to an engine selection: None (fastest single),
    VERIFY_ALL, or a list of canonical manifest tags. A name classic MHL can
    record resolves to its tag (xxh64 → xxhash64be); an ASC-only format is kept
    as it is. Anything else raises ValueError.
    """
    if algorithm is None or algorithm == VERIFY_ALL:
        return algorithm
    names = [algorithm] if isinstance(algorithm, str) else algorithm
    tags: list[str] = []
    for name in names:
        tag = classic_canonical_tag(name)
        if tag not in CLASSIC_TAGS and name not in ASC_FORMATS:
            raise ValueError(f"unsupported algorithm '{name}'")
        tags.append(tag)
    return list(dict.fromkeys(tags))


def _weak_check_notices(records: "list[FileRecord]", entries: "list[VerifyEntry]") -> list[str]:
    """
    The manifest-level notice naming which weak (non-hash) checks the verify
    relied on, so an existence-only pass doesn't read as a size-only one.
    Derived from records-zipped-with-entries (the engine returns exactly one entry per
    record, in order): a <null> record counts once its file was actually
    reached (missing/traversal-blocked entries never got a weak check).
    """
    saw_size_only = False
    saw_existence_only = False
    saw_hash = False
    for record, entry in zip(records, entries, strict=True):
        if entry.status == Status.MISSING or entry.error == ErrorKind.TRAVERSAL:
            continue
        if record.has_null and not record.checks:
            if record.recorded_size is not None:
                saw_size_only = True
            else:
                saw_existence_only = True
        elif entry.hashes or entry.error == ErrorKind.IO:
            saw_hash = True

    if not (saw_size_only or saw_existence_only):
        return []
    kinds = []
    if saw_size_only:
        kinds.append("size-only")
    if saw_existence_only:
        kinds.append("existence-only")
    kind_phrase = " and ".join(kinds)
    if saw_hash:
        return [f"Partially verified with {kind_phrase} checks (some hashes missing from the manifest)."]
    # No hashes are stored either way. Sizes are: all present (size-only only),
    # all absent (existence-only only), or partial (a mix of both null kinds).
    if not saw_existence_only:
        stored = "hashes"
    elif saw_size_only:
        stored = "hashes and some sizes"
    else:
        stored = "hashes and sizes"
    return [f"Verified with {kind_phrase} checks ({stored} missing from the manifest)."]


def verify_classic(
    mhl_file: str,
    *,
    algorithm: "str | list[str] | None" = None,
    on_progress: "Callable[[int], None] | None" = None,
    parsed: "ParsedManifest | None" = None,
    resolved: "Callable[[str, bool], tuple[str, int] | None] | None" = None,
    digests: "Digests | None" = None,
    subset: "Subset | None" = None,
    on_total: "Callable[[int], None] | None" = None,
) -> VerifyReport:
    """
    Verify each file listed in `mhl_file` against its stored hash and return a
    structured VerifyReport. Never prints and never calls sys.exit - the caller
    decides how to present the result (see the shared renderer
    (mhl_suite.verify)). `parsed` lets a caller that already parsed the manifest
    (mhl_suite.discovery, for progress weights) hand it over instead of parsing
    twice.

    `algorithm` selects which recorded hash(es) to check: None (the fastest
    recorded), "all" (every recorded hash), or a list of format names (see
    _resolve_selection); a bad selection raises ValueError. `on_progress` is
    forwarded to the engine (per-chunk byte counts; may fire from worker
    threads, so it must be thread-safe).

    `resolved` and `digests` are the engine's media-side seams. The defaults
    read the disk; mhl_suite.bucket answers both from a bucket listing, so a
    classic manifest among the objects is verified by the same code.

    `subset` narrows the verify to the records it covers, paths relative to the
    manifest's folder; a classic verify reads its records only, so a subset path
    no record covers raises SubsetError before any byte is read. `on_total`, if
    given, receives the recorded byte volume about to be hashed.

    Report codes (see _exit_codes.ExitCode): 0 clean, 10 missing only, 11
    hash-mismatch/error (wins over missing). Well-formed XML that is not an MHL
    manifest raises NotManifestError for the caller to present.
    """
    selection = _resolve_selection(algorithm)

    if parsed is None:
        parsed = parse_classic_manifest(mhl_file)

    # All file references in the manifest are relative to the directory the
    # manifest lives in - that directory is the engine's traversal jail.
    base = os.path.dirname(os.path.abspath(mhl_file))
    records = parsed.records
    scope = None
    if subset is not None:
        known = [r.path for r in records]
        records = [r for r in records if subset.covers(r.path)]
        name = f"'{os.path.basename(mhl_file)}'"
        subset.check(base, [r.path for r in records], recorded_in=name, walks_disk=False, known=lambda: known)
        scope = SubsetScope(subset.paths, selected=len(records), total=len(known))
    if on_total is not None:
        on_total(sum(r.recorded_size for r in records if r.checks and r.recorded_size is not None))
    entries = verify_core.verify_records(
        base,
        records,
        selection=selection,
        on_progress=on_progress,
        resolved=resolved,
        digests=digests,
    )

    notices = _weak_check_notices(records, entries)
    return VerifyReport(entries=entries, code=verify_exit_code(entries), notices=notices, subset=scope)


def diff_classic(
    mhl_file: str,
    *,
    parsed: "ParsedManifest | None" = None,
    exclude_patterns: "Sequence[str]" = (),
    walk: "TreeWalk | None" = None,
) -> VerifyReport:
    """
    Diff `mhl_file` against the directory it lives in: missing files, unknown
    files, recorded sizes that differ from the disk, and directories the walk
    could not scan.

    Unknown means on disk but not recorded, judged over what a classic seal of
    that directory records (classic_seal.sealable_files: OS metadata, this
    manifest itself and `exclude_patterns` excluded). A seal's exclude patterns
    are only noted in its free-text <log>. A record without <size> is only
    existence-checked. `walk` is the walk seam (osutils.TreeWalk): the
    filesystem walk, or a bucket's listing.
    """
    if parsed is None:
        parsed = parse_classic_manifest(mhl_file)
    mhl_path = os.path.abspath(mhl_file)
    base = os.path.dirname(mhl_path)

    disk = verify_core.DiskIndex()
    for abs_path, rel, stat_result in sealable_files(base, mhl_path, disk.on_skip, exclude_patterns, walk=walk):
        disk.add(rel, abs_path, stat_result.st_size)
    entries = verify_core.diff_records(base, parsed.records, disk)
    entries.sort(key=lambda e: sort_key(e.path))
    return VerifyReport(entries=entries, code=verify_core.diff_exit_code(entries), skipped=disk.skipped)
