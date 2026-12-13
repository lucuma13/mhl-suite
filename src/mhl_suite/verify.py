"""
The shared verification core: what a verify run consumes, computes, and shows.

Three layers that always change together, in one module (the exit-code
vocabulary itself lives in mhl_suite._exit_codes - it is suite-wide, not
verify-specific):

  * The semantic result model - Status/ErrorKind, HashComparison, VerifyEntry,
    VerifyReport. Entries record *what was checked and what was found*, never
    terminal text.
  * verify_records() - the one engine both dialects drive. A dialect module
    (classic_verify's manifest parser, ascmhl_history's history loader) reduces
    its manifest to FileRecords - path, recorded size, recorded hashes with
    their matching rules - and the engine does everything the dialects have in
    common: resolve each path against the disk (traversal jail + Unicode-
    normalization reconciliation), pre-check sizes, hash through the adaptive
    parallel controller, compare, classify. The dialects differ in what a
    manifest *says* (generations, renames, ignore rules), not in what verifying
    *means* - that policy stays in the dialect modules, which layer their own
    codes over the shared verify_exit_code() rule.
  * The renderer - the only place [OK]/[ERROR] terminal lines are built.
    mhl_suite.report reuses failure_label/failure_paren so the --report file and
    the terminal cannot drift. Line order (render_verify_lines): manifest- level
    notices first, then [SKIP] and [OK] lines (verbose only, entry order), then
    all missing files, then every other failure; verbose adds each failure's
    indented detail continuation. Unknown files come last, as a warning. A
    requested format that no file of the manifest stores gets one line for all
    of them rather than one per file. An engine that streams (seal, generate)
    sends each file's progress_line to an OnLine sink as it happens and renders
    the rest - notices, missing files, failures - at the end.
    render_verify_tagged gives the same lines tagged finding or progress
    (RenderedLine), for the CLI to route to stderr and stdout.

Never prints, never exits; per-file read failures become ERROR entries rather
than tearing down the run, and nothing here maps to "malformed XML" - parse
errors belong to the dialect parsers.
"""

import os
import unicodedata
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import TYPE_CHECKING, NamedTuple, cast

from mhl_suite import hashing
from mhl_suite._exit_codes import ExitCode
from mhl_suite.algorithms import HashCheck
from mhl_suite.osutils import TerminalLine, resolve_on_disk

if TYPE_CHECKING:
    from collections.abc import Iterable

    from mhl_suite.hashing import Hasher

# -----------------------------------------------------------------------------
# The semantic result model
# -----------------------------------------------------------------------------


class Status(StrEnum):
    """Per-file verification outcome category."""

    OK = "ok"  # verified (by hash, or by size/existence for hash-less entries)
    MISSING = "missing"  # file not found on disk
    MISMATCH = "mismatch"  # a hash or size differs from the manifest
    ERROR = "error"  # any other per-file failure (see ErrorKind)
    NEW = "new"  # on disk but not recorded (ASC MHL verify, diff in both dialects)


class ErrorKind(StrEnum):
    """
    Category of a Status.ERROR entry; `VerifyEntry.detail` carries kind-specific
    text.
    """

    IO = "io"  # open/read failed; detail is the OS error text
    TRAVERSAL = "traversal"  # recorded path escapes the manifest root
    MALFORMED_SIZE = "malformed-size"  # <size> text is not a decimal integer
    HASH_NOT_STORED = "hash-not-stored"  # requested format(s) absent; detail lists them
    NO_SUPPORTED_HASH = "no-supported-hash"  # nothing recognised recorded at all
    UNUSABLE_HASH = "unusable-hash"  # entries exist but none may be used (ASC MHL: not original/verified)


@dataclass
class HashComparison:
    """One recorded hash checked against the recomputed digest."""

    tag: str  # format name as recorded (classic element name / ASC format)
    expected: str  # stored digest text
    computed: str  # recomputed digest (hex, or a C4 ID)
    ok: bool  # accepted by the format's matching rule


@dataclass
class VerifyEntry:
    """
    Outcome for a single recorded file, in semantic fields only.

    `hashes` holds every comparison made (one per checked format; empty for
    size/existence checks). `recorded_size`/`actual_size` are filled whenever
    the manifest stored a size and the file was stat-able; a difference between
    them is a size mismatch. `size_only`/`existence_only` flag entries whose OK
    was established without any hash (a classic <null> entry, a size-only run,
    or an ASC MHL record without the optional size attribute).

    For Status.ERROR, `error` categorises the failure and `detail` carries the
    kind-specific text (OS error message, the missing format names, …).

    `is_directory` marks an ASC MHL directory: a recorded one gone missing, an
    unknown one, or one whose directory hashes were compared - `hashes` then
    holds a content and a structure comparison per format.
    """

    path: str
    status: Status
    hashes: list[HashComparison] = field(default_factory=list)
    recorded_size: "int | None" = None
    actual_size: "int | None" = None
    size_only: bool = False
    existence_only: bool = False
    error: "ErrorKind | None" = None
    detail: str = ""
    is_directory: bool = False

    @property
    def display_path(self) -> str:
        """The path as shown: a directory carries a trailing slash."""
        return f"{self.path}/" if self.is_directory else self.path

    @property
    def hash_mismatch(self) -> bool:
        """True when any recorded hash failed its comparison."""
        return any(not c.ok for c in self.hashes)

    @property
    def warning(self) -> bool:
        """
        True for a directory hash mismatch: a warning - the files beneath carry
        their own findings.
        """
        return self.is_directory and self.status == Status.MISMATCH

    @property
    def failed(self) -> bool:
        """
        True for the outcomes that fail a verification outright: a file
        mismatch or a per-file error.
        """
        return self.status in (Status.MISMATCH, Status.ERROR) and not self.warning


def unusable_hash_entry(path: str) -> VerifyEntry:
    """
    A recorded file none of whose hash entries may vouch for it (ASC MHL spec
    5.6.4: not original/verified).
    """
    return VerifyEntry(
        path=path,
        status=Status.ERROR,
        error=ErrorKind.UNUSABLE_HASH,
        detail="no hash entry labeled original or verified",
    )


def unscannable_directory_entry(path: str, reason: str) -> VerifyEntry:
    """
    A directory the walk could not list: whatever it holds went unchecked, so
    the run must say so.
    """
    return VerifyEntry(path=path, status=Status.ERROR, error=ErrorKind.IO, detail=f"cannot scan directory: {reason}")


@dataclass(frozen=True)
class SubsetScope:
    """
    What a subset run covered: the scope-relative paths it was narrowed to, and
    how many of the manifest's recorded files they selected.
    """

    paths: "tuple[str, ...]"
    selected: int
    total: int

    @property
    def label(self) -> str:
        """The parenthetical a status line carries: `subset: 2 of 3 files`."""
        return f"subset: {self.selected:,} of {self.total:,} {'file' if self.total == 1 else 'files'}"


@dataclass
class VerifyReport:
    """
    The full outcome of verifying one manifest (either dialect).

    `code` is a value from _exit_codes.ExitCode - harmonised across both
    dialects, so a given integer means one thing everywhere. It is derived in
    one place per dialect from the entries (plus manifest-level conditions such
    as a broken ASC MHL chain) and mapped to a process exit only in cli/.

    `notices` are manifest-level lines shown regardless of verbosity (e.g.
    "Verified with size-only checks …", or an ASC MHL history-integrity
    message). `skipped` lists (path, reason) for on-disk entries a walk passed
    over without a finding shown under verbose only. `size_only_mode` records
    that the run checked sizes rather than hashes, so renderers can distinguish
    a size-only *run* from a size-only *entry* (a classic <null> record inside a
    hash run). `subset` is set when the run was narrowed to a select subset.
    `load_error` marks the report of an MHL that could not be loaded: its
    notice is the loader's message, printed as it is.
    """

    entries: list[VerifyEntry] = field(default_factory=list)
    code: int = 0
    notices: list[str] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)
    size_only_mode: bool = False
    subset: "SubsetScope | None" = None
    load_error: bool = False


def verify_exit_code(entries: "list[VerifyEntry]", *, size_only: bool = False) -> ExitCode:
    """
    The exit code both dialects derive from per-file entries alike: a mismatch
    or per-file error (11, or 13 when only sizes were compared) wins over
    missing files (10), else 0. ASC MHL's history verify layers its warnings and
    nothing-verifiable code on top of this.
    """
    if any(e.failed for e in entries):
        return ExitCode.SIZE_MISMATCH if size_only else ExitCode.HASH_MISMATCH
    if any(e.status == Status.MISSING for e in entries):
        return ExitCode.MISSING
    return ExitCode.OK


def diff_exit_code(entries: "list[VerifyEntry]") -> ExitCode:
    """
    The diff exit code, both dialects: missing files (10) beat a size mismatch
    or per-file failure (13, an unscannable directory included), which beats
    unknown files (21), else 0 - verify's order, where unknown files rank last
    as a warning.
    """
    if any(e.status == Status.MISSING for e in entries):
        return ExitCode.MISSING
    if any(e.failed for e in entries):
        return ExitCode.SIZE_MISMATCH
    if any(e.status == Status.NEW for e in entries):
        return ExitCode.NEW_FILES
    return ExitCode.OK


# -----------------------------------------------------------------------------
# The engine
# -----------------------------------------------------------------------------

# `-a all` sentinel: verify every recorded hash per entry rather than a single
# fixed format. "all" is reserved - no manifest tag can collide with it.
VERIFY_ALL = "all"


@dataclass
class FileRecord:
    """
    One recorded file, reduced to what verification needs.

    `path` is the canonical forward-slash relative path as recorded. `checks`
    holds the recognised, computable stored hashes (built by the dialect's
    algorithms.*_check helpers) - an unrecognised format never produces a
    check, exactly as if it were absent. `has_null` marks a classic <null>
    element (no digest recorded: size/existence is the whole check).

    A parse-level defect the parser wants reported per-file (e.g. a malformed
    <size> value) travels as `defect`/`defect_detail` and short-circuits the
    entry to an ERROR outcome.
    """

    path: str
    checks: list[HashCheck] = field(default_factory=list)
    recorded_size: "int | None" = None
    has_null: bool = False
    defect: "ErrorKind | None" = None
    defect_detail: str = ""


def _select_checks(
    record: FileRecord, selection: "str | list[str] | None"
) -> "tuple[list[HashCheck], VerifyEntry | None]":
    """
    Pick which of a record's checks to verify, or the entry that settles the
    record without hashing.

    `selection` is None (the single fastest recorded hash), VERIFY_ALL (every
    recorded hash), or a list of canonical tags (exactly those formats). For a
    list, requested order is irrelevant - matching checks keep manifest
    document order, so `-a md5,sha1` and `-a sha1,md5` verify identically.

    Returns (checks, entry): a non-empty check list to hash and None, or an
    empty list with the settling entry - the hash-not-stored / no-supported-
    hash error. A <null>-only record returns ([], None): the caller settles it
    by size/existence.
    """
    if isinstance(selection, list):
        wanted = set(selection)
        chosen = [c for c in record.checks if c.canonical in wanted]
        missing = sorted(wanted - {c.canonical for c in chosen})
        if missing:
            return [], VerifyEntry(
                path=record.path,
                status=Status.ERROR,
                error=ErrorKind.HASH_NOT_STORED,
                detail=", ".join(missing),
            )
        return chosen, None
    if not record.checks:
        if record.has_null:
            return [], None  # size/existence is the whole check
        return [], VerifyEntry(path=record.path, status=Status.ERROR, error=ErrorKind.NO_SUPPORTED_HASH)
    if selection == VERIFY_ALL:
        return list(record.checks), None
    return [min(record.checks, key=lambda c: c.rank)], None


def _null_entry(record: FileRecord, actual_size: "int | None") -> VerifyEntry:
    """
    The OK entry of a record settled without hashing: size-only when a size was
    recorded, existence-only otherwise.
    """
    if record.recorded_size is not None:
        return VerifyEntry(
            path=record.path,
            status=Status.OK,
            size_only=True,
            recorded_size=record.recorded_size,
            actual_size=actual_size,
        )
    return VerifyEntry(path=record.path, status=Status.OK, existence_only=True)


# The hash seam: what hands the engine a file's digests.
Digests = Callable[[str, "list[Callable[[], Hasher]]"], list[str]]


def _hash_job(
    record: FileRecord,
    candidate: str,
    checks: "list[HashCheck]",
    actual_size: "int | None",
    on_progress: "Callable[[int], None] | None",
    digests: "Digests | None" = None,
) -> "hashing.HashJob[VerifyEntry]":
    """
    Build the controller job that hashes `candidate` once (read-once across all
    chosen formats) and returns the compared entry. Per-file ValueError/OSError
    becomes an IO-error outcome so a thread-pool worker reports rather than
    tearing down the whole verify.
    """
    factories = [c.algorithm.factory for c in checks]

    def job(mon: "Callable[[int], None]") -> VerifyEntry:
        try:
            if digests is None:
                progress = hashing.chain_progress(on_progress, mon)
                computed = hashing.get_hashes(candidate, factories, on_progress=progress)
            else:
                computed = digests(candidate, factories)
        except (ValueError, OSError) as exc:
            return VerifyEntry(path=record.path, status=Status.ERROR, error=ErrorKind.IO, detail=str(exc))
        comparisons = [
            HashComparison(tag=c.tag, expected=c.expected, computed=d, ok=c.matches(d))
            for c, d in zip(checks, computed, strict=True)
        ]
        status = Status.OK if all(c.ok for c in comparisons) else Status.MISMATCH
        return VerifyEntry(
            path=record.path,
            status=status,
            hashes=comparisons,
            recorded_size=record.recorded_size,
            actual_size=actual_size,
        )

    return job


def verify_records(  # noqa: C901 - flat per-record classification ladder, not nested complexity
    base_dir: "str | os.PathLike[str]",
    records: "list[FileRecord]",
    *,
    selection: "str | list[str] | None" = None,
    size_only: bool = False,
    on_progress: "Callable[[int], None] | None" = None,
    resolved: "Callable[[str, bool], tuple[str, int] | None] | None" = None,
    digests: "Digests | None" = None,
) -> list[VerifyEntry]:
    """
    Verify `records` against the tree rooted at `base_dir` and return one
    VerifyEntry per record, in record order.

    `selection` picks which recorded hash(es) to check (see _select_checks);
    callers validate CLI names into canonical tags before reaching here.
    `size_only` skips hashing and checks recorded sizes with one stat() per
    entry (a record without a recorded size is existence-checked only).

    `on_progress`, if given, is called with each chunk's byte count as files are
    hashed (per-chunk, not per-file); it may fire from a worker thread under the
    adaptive controller, so it must be thread-safe.

    `resolved`, if given, maps (record path, allow_fallback) to its
    already-known real on-disk path and size (a caller that walked the tree,
    e.g. ASC MHL's disk scan) - a hit skips this function's per-record resolve
    and stat; a None falls back to them, so lookups the walk can't answer
    (case-insensitive spellings) still resolve.

    `digests` answers for each resolved path's digests in place of hashing its
    bytes. The jobs then run in order on the calling thread.

    Path matching is byte-exact first, with an NFC-equivalence fallback that
    only fires when it cannot guess wrong: a record whose identity is shared by
    another record resolves by literal bytes alone (any equivalence match
    between the two would be a coin toss), and the disk side likewise refuses
    identities carried by two coexisting names (see resolve_on_disk).

    Every recorded size that is present is compared before hashing, for both
    dialects: a size difference already proves modification, reads zero bytes,
    and names the actual difference rather than a bare hash mismatch.
    """
    base = os.path.abspath(os.fspath(base_dir))
    # Trailing separator avoids prefix-collision: '/foo' matches '/foo/bar' but
    # not '/foobar'.
    base_with_sep = base + os.sep

    # Per-entry outcomes in record order. Records that reach the hash phase get
    # a None placeholder filled by the parallel phase below.
    results: list[VerifyEntry | None] = []
    deferred_slots: list[int] = []
    deferred_paths: list[str] = []
    deferred_sizes: list[int] = []
    deferred_jobs: list[hashing.HashJob[VerifyEntry]] = []
    calibrate_factories: list | None = None

    # Per-call cache of directory listings ({dir: {NFC(name): real_name}}),
    # populated lazily by resolve_on_disk when a literal path lookup misses.
    dir_index: dict[str, dict[str, str | None]] = {}

    # Record-side ambiguity: identities carried by more than one record never
    # use the equivalence fallback - literal bytes only.
    identity_counts = Counter(unicodedata.normalize("NFC", record.path) for record in records)

    for record in records:
        if record.defect is not None:
            results.append(
                VerifyEntry(path=record.path, status=Status.ERROR, error=record.defect, detail=record.defect_detail)
            )
            continue

        # --- Path traversal guard -----------------------------------------
        # Manifests store forward-slash paths; os.path.join/normpath accept
        # them and normalise for the on-disk lookup.
        jailed = os.path.normpath(os.path.join(base, record.path))
        if jailed != base and not jailed.startswith(base_with_sep):
            results.append(VerifyEntry(path=record.path, status=Status.ERROR, error=ErrorKind.TRAVERSAL))
            continue

        # --- Resolve to the real on-disk path ------------------------------
        actual_size: int | None
        allow_fallback = identity_counts[unicodedata.normalize("NFC", record.path)] == 1
        known = resolved(record.path, allow_fallback) if resolved is not None else None
        if known is not None:
            candidate, actual_size = known
        else:
            candidate = resolve_on_disk(base, os.path.relpath(jailed, base), dir_index, allow_fallback)
            if candidate is None:
                results.append(VerifyEntry(path=record.path, status=Status.MISSING))
                continue

            try:
                actual_size = os.path.getsize(candidate)
            except OSError:
                actual_size = None

        # --- Size pre-check -------------------------------------------------
        if record.recorded_size is not None:
            if actual_size is None:
                # Vanished between resolution and getsize().
                results.append(VerifyEntry(path=record.path, status=Status.MISSING))
                continue
            if actual_size != record.recorded_size:
                results.append(
                    VerifyEntry(
                        path=record.path,
                        status=Status.MISMATCH,
                        recorded_size=record.recorded_size,
                        actual_size=actual_size,
                        size_only=size_only,
                    )
                )
                continue

        # --- Size-only mode ---------------------------------------------------
        if size_only:
            results.append(_null_entry(record, actual_size))
            continue

        # --- Hash selection ---------------------------------------------------
        checks, settled = _select_checks(record, selection)
        if settled is not None:
            results.append(settled)
            continue
        if not checks:
            results.append(_null_entry(record, actual_size))
            continue

        # --- Defer to the parallel hash phase ---------------------------------
        deferred_slots.append(len(results))
        results.append(None)
        deferred_paths.append(candidate)
        deferred_sizes.append(actual_size if actual_size is not None else 0)
        deferred_jobs.append(_hash_job(record, candidate, checks, actual_size, on_progress, digests))
        if calibrate_factories is None:
            # Calibrate the storage probe against the first deferred job's
            # format set.
            calibrate_factories = [c.algorithm.factory for c in checks]

    # --- Parallel hash phase ---------------------------------------------------
    # hashing.* resolved through the module object so test monkeypatches bite.
    if calibrate_factories is not None:
        factories = calibrate_factories
        hashed: Iterable[VerifyEntry]
        if digests is not None:  # nothing to read: no storage to probe or pace
            hashed = (job(lambda _n: None) for job in deferred_jobs)
        else:
            hashed = hashing.run_hash_jobs(
                deferred_paths, deferred_sizes, deferred_jobs, lambda: hashing.calibrate_hash_bandwidth(factories)
            )
        for slot, outcome in zip(deferred_slots, hashed, strict=True):
            results[slot] = outcome

    return [r for r in results if r is not None]


# -----------------------------------------------------------------------------
# Diff (spec 5.6.3)
# -----------------------------------------------------------------------------


class DiskIndex:
    """
    The files one walk of a data set found, keyed by their scope-relative posix
    path, for lookups that mirror resolve_on_disk: literal bytes first, then the
    NFC form. The NFC fallback refuses to guess - an identity carried by two
    walked names maps to None and never matches - and a miss is not final:
    verify_records falls back to resolve_on_disk (case-insensitive spellings).

    `on_skip` is the walk's reporter: a directory it could not list becomes an
    IO error entry in `unreadable` - whatever it holds went unchecked, so the
    run must say so - and everything else passed over (OS junk, non-regular
    files, vanished entries) lands in `skipped` as (rel, reason), walk order.
    """

    def __init__(self) -> None:
        self.files: dict[str, tuple[str, int]] = {}  # rel as on disk → (abs path, size)
        self._nfc: dict[str, tuple[str, int] | None] = {}
        self.unreadable: list[VerifyEntry] = []
        self.skipped: list[tuple[str, str]] = []

    def add(self, rel: str, abs_path: str, size: int) -> None:
        """Index one walked file."""
        info = (abs_path, size)
        self.files[rel] = info
        identity = unicodedata.normalize("NFC", rel)
        self._nfc[identity] = None if identity in self._nfc else info

    def on_skip(self, rel: str, reason: str, is_warning: bool) -> None:
        """The walk's on_skip(rel, reason, is_warning) callback."""
        if is_warning:
            self.unreadable.append(unscannable_directory_entry(rel, reason))
        else:
            self.skipped.append((rel, reason))

    def resolve(self, rel: str, allow_fallback: bool = True) -> "tuple[str, int] | None":
        """
        The real path and size walked for `rel`, or None on a miss.
        `allow_fallback=False` restricts the lookup to literal bytes - callers
        pass it when `rel`'s identity is ambiguous on the *record* side (two
        records sharing one NFC identity), where any equivalence match would be
        a guess.
        """
        hit = self.files.get(rel)
        if hit is not None or not allow_fallback:
            return hit
        return self._nfc.get(unicodedata.normalize("NFC", rel))

    def identity_is_unique(self, rel: str) -> bool:
        """True when `rel` is the only walked name carrying its NFC identity."""
        return self._nfc.get(unicodedata.normalize("NFC", rel)) is not None

    def unknown_files(self, recorded_paths: "set[str]", recorded_identities: "Counter[str]") -> list[VerifyEntry]:
        """
        An unknown-file entry (spec 5.6.3) for every walked file no record
        covers. A walked file is known beyond an exact hit only while it and
        exactly one record are the sole carriers of its NFC identity.
        """

        def has_record(rel: str) -> bool:
            if rel in recorded_paths:
                return True
            return self.identity_is_unique(rel) and recorded_identities.get(unicodedata.normalize("NFC", rel)) == 1

        return [VerifyEntry(path=rel, status=Status.NEW) for rel in self.files if not has_record(rel)]


def diff_records(base_dir: "str | os.PathLike[str]", records: "list[FileRecord]", disk: DiskIndex) -> list[VerifyEntry]:
    """
    The findings of a diff (spec 5.6.3) of `records` against the walked `disk`:
    missing files, unknown files, every recorded size compared with the walked
    one, and each directory the walk could not scan. Per record this is
    verify_records' size-only path, fed by the walk. A record without a size is
    only existence-checked. Only findings are returned: a record that passes
    leaves no entry.

    A walked file is known beyond an exact hit only while it and exactly one
    record are the sole carriers of its NFC identity; ambiguity on either side
    degrades to the plain byte-level facts: missing + unknown.
    """
    checked = verify_records(base_dir, records, size_only=True, resolved=disk.resolve)
    entries = [e for e in checked if e.status != Status.OK]
    recorded_paths = {r.path for r in records}
    recorded_identities = Counter(unicodedata.normalize("NFC", p) for p in recorded_paths)
    entries.extend(disk.unreadable)
    entries.extend(disk.unknown_files(recorded_paths, recorded_identities))
    return entries


# -----------------------------------------------------------------------------
# The renderer
# -----------------------------------------------------------------------------

# Indent for the verbose "(calc … | stored …)" continuation lines.
_DETAIL_INDENT = "        "
# A lone "hash not stored" entry is already one line; collapsing starts at two.
_MIN_COLLAPSED = 2

# Where an engine streams its per-entry lines as they happen: the CLI's stdout
# under -v, None to discard.
OnLine = Callable[[str], None]


_ERROR_LABELS = {
    ErrorKind.IO: "cannot verify",
    ErrorKind.TRAVERSAL: "blocked traversal attempt",
    ErrorKind.MALFORMED_SIZE: "malformed size field",
    ErrorKind.NO_SUPPORTED_HASH: "no supported hash found",
    ErrorKind.UNUSABLE_HASH: "no usable hash entry",
}


def failure_label(entry: VerifyEntry) -> str:
    """
    Short category label for a non-OK entry: "hash mismatch", "size mismatch",
    "missing file", "unknown file" (ASC MHL spec 5.6.3: on disk but not
    recorded), or the error kind's label. Shared with mhl_suite.report so both
    outputs name failures identically.
    """
    noun = "directory" if entry.is_directory else "file"
    if entry.status == Status.MISSING:
        return f"missing {noun}"
    if entry.status == Status.NEW:
        return f"unknown {noun}"
    if entry.status == Status.MISMATCH:
        if entry.is_directory:
            return "directory hash mismatch"
        return "hash mismatch" if entry.hash_mismatch else "size mismatch"
    # Status.ERROR
    if entry.error == ErrorKind.HASH_NOT_STORED:
        label = "hash" if "," not in entry.detail else "hashes"
        return f"requested {label} {entry.detail} not stored"
    return _ERROR_LABELS[cast("ErrorKind", entry.error)]  # Status.ERROR always sets it


def failure_paren(entry: VerifyEntry) -> str:
    """
    The parenthetical comparison for a single-check mismatch, without brackets:
    "calc xxh64: … | stored xxh64: …" or "calc size: … | stored size: …".
    Empty when the entry has no single comparison to show (multi-hash
    mismatches render per-tag block lines instead; errors carry their text in
    `detail`).
    """
    if entry.status != Status.MISMATCH:
        return ""
    if entry.hash_mismatch:
        if len(entry.hashes) != 1:
            return ""
        c = entry.hashes[0]
        return f"calc {c.tag}: {c.computed} | stored {c.tag}: {c.expected}"
    return f"calc size: {entry.actual_size} | stored size: {entry.recorded_size}"


def _new_file_line(entry: VerifyEntry) -> str:
    """The line for a file or directory found on disk that the manifest did not record."""
    return f"[NEW] {entry.display_path}"


def progress_line(entry: VerifyEntry) -> "str | None":
    """
    The line a streaming engine shows for one file the moment it is done, or
    None for the outcomes that belong in the final grouped block.
    """
    if entry.status == Status.OK:
        return status_line(entry)
    if entry.status == Status.NEW:
        return _new_file_line(entry)
    return None


def _ok_line(entry: VerifyEntry, size_only_mode: bool) -> str:
    """The primary [OK] line for a verified entry."""
    if entry.existence_only:
        return f"[OK] {entry.path}  (existence-only check - no hash or size stored)"
    if entry.size_only:
        suffix = "" if size_only_mode else " (size-only check - no hash stored)"
        return f"[OK] {entry.path}  size: {entry.actual_size}{suffix}"
    shown = "  ".join(f"{c.tag}: {c.computed}" for c in entry.hashes)
    return f"[OK] {entry.display_path}  {shown}"


def status_line(entry: VerifyEntry, size_only_mode: bool = False) -> str:
    """The primary terminal line for any entry."""
    if entry.status == Status.OK:
        return _ok_line(entry, size_only_mode)
    label = failure_label(entry)
    if entry.status == Status.ERROR and entry.error == ErrorKind.IO:
        prefix = f"[ERROR] cannot verify {entry.path}: "
        detail = entry.detail
        return detail.after(prefix) if isinstance(detail, TerminalLine) else TerminalLine(prefix, detail)
    return f"[{'WARNING' if entry.warning else 'ERROR'}] {label}: {entry.display_path}"


def detail_lines(entry: VerifyEntry) -> list[str]:
    """
    The verbose-only indented continuation for a failed entry: the single
    "(calc … | stored …)" parenthetical, or the per-tag block for a multi-hash
    (-a all) mismatch. Empty when there is nothing beyond the primary line.
    """
    if entry.status == Status.MISMATCH and entry.hash_mismatch and len(entry.hashes) > 1:
        return [
            f"{_DETAIL_INDENT}{c.tag} {'OK' if c.ok else 'MISMATCH'}: calc {c.computed} | stored {c.expected}"
            for c in entry.hashes
        ]
    paren = failure_paren(entry)
    return [f"{_DETAIL_INDENT}({paren})"] if paren else []


class RenderedLine(NamedTuple):
    """
    One terminal line and its kind: a finding - a notice, a missing file, a
    failure or its detail, what the operator must see - or progress ([SKIP],
    [OK], [NEW]). The CLI sends findings to stderr and progress to stdout,
    whatever the manifest's outcome.

    `verbatim` text is printed as it is: an error's own wording, a schema
    report, a hint. Its paths are the OS's already, so the terminal rewrites no
    separator in it.
    """

    text: str
    finding: bool
    verbatim: bool = False


def render_verify_lines(report: VerifyReport, verbose: bool) -> list[str]:
    """
    Render a VerifyReport to the exact lines the CLIs emit (see module
    docstring for the ordering contract).
    """
    return [line.text for line in render_verify_tagged(report, verbose)]


def render_verify_tagged(report: VerifyReport, verbose: bool) -> list[RenderedLine]:
    """The lines of render_verify_lines, in the same order, each tagged finding or progress."""
    return _render_lines(report, verbose, new_files_recorded=False, unknown_warns=True)


def render_diff_tagged(report: VerifyReport, verbose: bool) -> list[RenderedLine]:
    """
    The lines of a diff report (spec 5.6.3): unknown files are part of what a
    diff is run to see, so each is listed whether `verbose` is set or not.
    """
    return _render_lines(report, verbose, new_files_recorded=False, unknown_warns=True, list_unknown=True)


def render_generate_lines(report: VerifyReport, verbose: bool, *, streamed: bool = False) -> list[str]:
    """
    Render the report of a verify-and-append run (ASC MHL generate, spec
    5.6.4/5.6.5): a Status.NEW file was recorded as `original`, so it lists as
    "[NEW] path" (verbose only); a new empty directory lists as "[NEW] path/".
    `streamed` leaves out the [SKIP]/[OK]/[NEW] file lines an OnLine sink
    already showed as each file completed.
    """
    return [line.text for line in _render_lines(report, verbose, new_files_recorded=True, streamed=streamed)]


def _unknown_file_lines(report: VerifyReport, verbose: bool, *, list_unknown: bool = False) -> list[str]:
    """
    The warning lines for unknown files, then unknown directories: one line per
    path when `verbose` or `list_unknown` (diff) is set; otherwise one count
    line for the files, pointing at -v, and nothing for the directories.
    """
    unknown = [e for e in report.entries if e.status == Status.NEW]
    if verbose or list_unknown:
        files = [e for e in unknown if not e.is_directory]
        dirs = [e for e in unknown if e.is_directory] if verbose else []
        return [f"[WARNING] {failure_label(e)}: {e.display_path}" for e in files + dirs]
    n_files = sum(1 for e in unknown if not e.is_directory)
    if not n_files:
        return []
    return [f"[WARNING] {n_files} unknown {'file' if n_files == 1 else 'files'} (list with -v)"]


def _render_lines(
    report: VerifyReport,
    verbose: bool,
    *,
    new_files_recorded: bool,
    streamed: bool = False,
    unknown_warns: bool = False,
    list_unknown: bool = False,
) -> list[RenderedLine]:
    out = [RenderedLine(notice, finding=True, verbatim=report.load_error) for notice in report.notices]
    progress: list[str] = []
    if verbose and not streamed:
        progress.extend(f"[SKIP] {path} ({reason})" for path, reason in report.skipped)
    if verbose:
        progress.extend(
            status_line(e, report.size_only_mode)
            for e in report.entries
            if e.status == Status.OK and (e.is_directory or not streamed)
        )
    if new_files_recorded:
        progress.extend(
            _new_file_line(e)
            for e in report.entries
            if e.status == Status.NEW and (e.is_directory or (verbose and not streamed))
        )
    out.extend(RenderedLine(line, finding=False) for line in progress)
    findings = [status_line(e, report.size_only_mode) for e in report.entries if e.status == Status.MISSING]
    failures = (Status.MISMATCH, Status.ERROR)
    if not (new_files_recorded or unknown_warns):
        failures = (*failures, Status.NEW)
    collapsed = _unstored_everywhere(report)
    collapsed_shown = False
    for e in report.entries:
        if e.status not in failures:
            continue
        if collapsed is not None and e.error == ErrorKind.HASH_NOT_STORED:
            if not collapsed_shown:  # once, where the first such entry stands
                findings.append(collapsed)
                collapsed_shown = True
            continue
        findings.append(status_line(e, report.size_only_mode))
        if verbose:
            findings.extend(detail_lines(e))
    if unknown_warns:
        findings.extend(_unknown_file_lines(report, verbose, list_unknown=list_unknown))
    out.extend(RenderedLine(line, finding=True) for line in findings)
    return out


def _unstored_everywhere(report: VerifyReport) -> "str | None":
    """
    The one line standing for every "requested hash not stored" entry when no
    file of the manifest could be checked in the requested format(s) - none was
    hashed and every such entry lacks the same format(s), e.g. `-a xxh128` on a
    classic MHL - so the terminal gets one line for the manifest instead of one
    per file. None otherwise. The entries themselves are unchanged.
    """
    unstored = [e for e in report.entries if e.error == ErrorKind.HASH_NOT_STORED]
    hashed_any = any(e.hashes for e in report.entries)
    if len(unstored) < _MIN_COLLAPSED or hashed_any or len({e.detail for e in unstored}) != 1:
        return None
    return f"[ERROR] {failure_label(unstored[0])} for any of {len(unstored)} files"
