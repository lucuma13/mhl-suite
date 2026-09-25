"""
Classic MHL verification: the manifest parser and the dialect policy.

parse_classic_manifest() streams a classic manifest into the engine's
FileRecords (one pass, also yielding the byte weight the progress bar uses);
verify_classic() runs those records through the shared engine
(mhl_suite.verify) and applies classic policy - exit-code derivation and the
weak-check notices. Never prints and never exits: parse failures raise
MalformedManifestError inside the parser only (an I/O error during hashing is
a per-file outcome, not a malformed manifest), and the CLIs render the
returned VerifyReport via the shared renderer (mhl_suite.verify).
"""

import os
from dataclasses import dataclass
from typing import TYPE_CHECKING

from lxml import etree

from mhl_suite import verify as verify_core
from mhl_suite._exit_codes import ExitCode
from mhl_suite.algorithms import CLASSIC_TAGS, NULL_TAG, classic_canonical_tag, classic_check
from mhl_suite.errors import MhlError
from mhl_suite.verify import VERIFY_ALL, ErrorKind, FileRecord, Status, VerifyEntry, VerifyReport, verify_exit_code
from mhl_suite.xmlutil import is_asc_root, localname, release_processed, root_element

if TYPE_CHECKING:
    from collections.abc import Callable


class MalformedManifestError(MhlError):
    """The manifest is not well-formed / readable XML; `reason` is the parser's own text."""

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
    FileRecords. Raises MalformedManifestError when the file cannot be read or
    parsed as XML - the caller maps that to ExitCode.MALFORMED_XML - and
    NotManifestError when it parses but it's not an MHL manifest - or its
    subclass AscManifestError for an ASC MHL <hashlist>, whose <path> records
    the classic reader would not see.

    Per entry: the <file> path as recorded (forward slashes), every recognised
    hash element as a HashCheck (unrecognised formats are skipped exactly as if
    absent), the <null> marker, and the <size> - a non-decimal size becomes a
    per-file defect rather than failing the parse, because isdecimal() rejects
    the Unicode "digits" int() would silently convert to the wrong value
    (corruption or tampering). Entries without a <file> child are silently
    skipped (xsd-schema-check would have caught them).
    """
    records: list[FileRecord] = []
    hash_bytes = 0
    try:
        root = root_element(mhl_file)
        if localname(root.tag) != "hashlist":
            raise NotManifestError(mhl_file)
        if is_asc_root(root):
            raise AscManifestError(mhl_file)
        for _, h in etree.iterparse(mhl_file, events=("end",), tag="{*}hash"):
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
    except (etree.XMLSyntaxError, OSError) as exc:
        raise MalformedManifestError(mhl_file, str(exc)) from exc
    return ParsedManifest(records=records, hash_bytes=hash_bytes)


def _resolve_selection(algorithm: "str | list[str] | None") -> "str | list[str] | None":
    """
    Resolve the optional -a value to an engine selection: None (fastest
    single), VERIFY_ALL, or a list of canonical manifest tags. A bad name
    raises ValueError (the CLI validates via argparse before reaching here;
    mhlver always passes None).
    """
    if algorithm is None or algorithm == VERIFY_ALL:
        return algorithm
    if isinstance(algorithm, str):
        canonical = classic_canonical_tag(algorithm)
        if canonical not in CLASSIC_TAGS:
            raise ValueError(f"unsupported algorithm '{algorithm}'")
        return [canonical]
    for tag in algorithm:
        if tag not in CLASSIC_TAGS:
            raise ValueError(f"unsupported algorithm '{tag}'")
    return algorithm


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
    size_only: bool = False,
    on_progress: "Callable[[int], None] | None" = None,
    parsed: "ParsedManifest | None" = None,
) -> VerifyReport:
    """
    Verify each file listed in `mhl_file` against its stored hash and return a
    structured VerifyReport. Never prints and never calls sys.exit - the caller
    decides how to present the result (see the shared renderer
    (mhl_suite.verify)). `parsed` lets a caller that already parsed the manifest
    (mhl_suite.discovery, for progress weights) hand it over instead of parsing
    twice.

    `algorithm` selects which recorded hash(es) to check: None (the fastest
    recorded), "all" (every recorded hash), or a list of canonical manifest
    tags; a bad selection raises ValueError. `size_only` skips hashing and
    checks each entry's recorded <size> against the file on disk. `on_progress`
    is forwarded to the engine (per-chunk byte counts; may fire from worker
    threads, so it must be thread-safe).

    Report codes (see _exit_codes.ExitCode): 0 clean, 10
    missing only, 11 hash-mismatch/error (wins over missing); size-only mode
    reports 13 for any size mismatch or per-file error. Well-formed XML that is
    not an MHL manifest raises NotManifestError for the caller to present.
    """
    selection = _resolve_selection(algorithm)

    if parsed is None:
        parsed = parse_classic_manifest(mhl_file)

    # All file references in the manifest are relative to the directory the
    # manifest lives in - that directory is the engine's traversal jail.
    entries = verify_core.verify_records(
        os.path.dirname(os.path.abspath(mhl_file)),
        parsed.records,
        selection=selection,
        size_only=size_only,
        missing_size_is_error=True,
        on_progress=on_progress,
    )

    notices = [] if size_only else _weak_check_notices(parsed.records, entries)
    return VerifyReport(
        entries=entries, code=verify_exit_code(entries, size_only=size_only), notices=notices, size_only_mode=size_only
    )
