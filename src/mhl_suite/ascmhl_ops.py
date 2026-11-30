"""
ASC MHL operations beyond generation: diff, rename, flatten.

Diff (spec 5.6.3) compares a manifest's or history's recorded set against the
file system without hashing anything: files on disk but never recorded are
unknown, files recorded but absent are missing, and a recorded size that differs
from the disk is a size mismatch. Rename (spec 5.6.6) verifies a file or
directory against its recorded hashes, and appends one generation recording the
former name in previousPath. Flatten (spec 5.6.7) consolidates a history, nested
histories included, into one standalone "packing list" manifest plus an
ascmhl_collection.xml entry (spec 5.5), copying the earliest usable hash per
(file, format) with its action preserved and skipping `failed` entries.

All manifest/collection output goes through the writers in
mhl_suite.ascmhl_generate; loading and record resolution reuse
mhl_suite.ascmhl_history. Never prints, never exits: argument problems raise
AscmhlGenerateError, history-integrity problems raise HistoryError (diff maps
them into its report, matching verify_ascmhl).
"""

import contextlib
import os
import unicodedata
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from mhl_suite import hashing
from mhl_suite._exit_codes import ExitCode
from mhl_suite.algorithms import ASC_FORMATS, asc_check
from mhl_suite.ascmhl_dircheck import latest_dir_entries, records_directory
from mhl_suite.ascmhl_generate import (
    AscmhlGenerateError,
    ManifestOut,
    append_generation,
    next_generation_path,
    record_in_directory_file,
    reject_unrecordable_root,
    write_manifest,
)
from mhl_suite.ascmhl_history import (
    ASCMHL_FOLDER,
    CHAIN_FILENAME,
    DiskScan,
    History,
    HistoryError,
    IgnoreMatcher,
    collect_recorded,
    load_history,
    load_manifest,
    merged_ignore_patterns,
    resolve_file,
    scope_path,
)
from mhl_suite.osutils import (
    discard,
    filename_timestamp,
    replace_file,
    resolve_on_disk,
    unreadable_message,
    unrecordable_names,
    unrecordable_names_refusal,
    walk_tree,
)
from mhl_suite.osutils import seal_context as volume_context
from mhl_suite.record import HashEntry, MediaRecord, file_dates, iso_timestamp
from mhl_suite.sorting import sort_key
from mhl_suite.verify import (
    ErrorKind,
    FileRecord,
    HashComparison,
    Status,
    SubsetScope,
    VerifyEntry,
    VerifyReport,
    diff_exit_code,
    diff_records,
    unusable_hash_entry,
    verify_exit_code,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    from mhl_suite.osutils import TreeWalk
    from mhl_suite.subset import Subset

COLLECTION_FILENAME = "ascmhl_collection.xml"


# -----------------------------------------------------------------------------
# Diff
# -----------------------------------------------------------------------------


def diff_ascmhl(
    root_path: "str | Path",
    *,
    history: "History | None" = None,
    manifest: "str | Path | None" = None,
    walk: "TreeWalk | None" = None,
) -> VerifyReport:
    """
    Diff (spec 5.6.3) the media directory rooted at `root_path` against its
    History - or, with `manifest`, against that standalone ASC MHL Manifest:
    unknown files (on disk, neither recorded nor ignored), missing files
    (recorded, absent), recorded sizes that differ from the disk, and
    directories the walk could not scan. Codes: missing 10 beats size mismatch
    or failure 13, which beats unknown files 21; history-integrity failures
    surface as their pinned 3x codes, exactly like verify_ascmhl.
    """
    root = Path(os.path.abspath(os.fspath(root_path)))
    try:
        if history is None:
            history = load_history(root) if manifest is None else load_manifest(manifest, root)
    except HistoryError as err:
        return VerifyReport(code=err.code, notices=[str(err)])
    except OSError as err:
        return VerifyReport(
            code=ExitCode.ERROR, notices=[unreadable_message(root if manifest is None else manifest, err)]
        )

    ignore = IgnoreMatcher(history)
    recorded = collect_recorded(history, ignore)
    disk = DiskScan(root, ignore, walk)

    files = [FileRecord(path=r.path, recorded_size=r.size) for r in recorded if not r.is_directory]
    entries = diff_records(root, files, disk)

    # Recorded directories (directory hashes) can only be missing: the walked
    # directories are consulted first, then the disk - byte-exact, with the NFC
    # fallback only while no other record shares the identity.
    recorded_identities = Counter(unicodedata.normalize("NFC", r.path) for r in recorded)
    dir_index: dict[str, dict[str, str | None]] = {}
    entries.extend(
        VerifyEntry(path=r.path, status=Status.MISSING, is_directory=True)
        for r in recorded
        if r.is_directory
        and r.path not in disk.dirs
        and resolve_on_disk(
            str(root),
            r.path.replace("/", os.sep),
            dir_index,
            allow_fallback=recorded_identities[unicodedata.normalize("NFC", r.path)] == 1,
        )
        is None
    )
    entries.sort(key=lambda e: sort_key(e.path))
    return VerifyReport(entries=entries, code=diff_exit_code(entries), skipped=disk.skipped)


# -----------------------------------------------------------------------------
# Rename
# -----------------------------------------------------------------------------


def enclosing_history_root(path: Path) -> "Path | None":
    """The closest ancestor directory of `path` that carries an ascmhl/ folder."""
    for candidate in path.parents:
        if (candidate / ASCMHL_FOLDER).is_dir():
            return candidate
    return None


def _rel_posix(path: Path, root: Path) -> str:
    # Verbatim bytes, matching what generate records from the walk.
    return path.relative_to(root).as_posix()


def _validate_rename(old: Path, new: Path, history_root: Path) -> None:
    """
    Refuse a rename that leaves the history at `history_root`, touches its
    ascmhl folder, or takes a path the generation recording it cannot hold.
    """
    if enclosing_history_root(new) != history_root:
        raise AscmhlGenerateError("cannot rename across ASC MHL history boundaries")
    for rel in (old.relative_to(history_root), new.relative_to(history_root)):
        if ASCMHL_FOLDER in rel.parts:
            raise AscmhlGenerateError("cannot rename inside an ascmhl folder")
    if names := unrecordable_names([_rel_posix(new, history_root)]):
        raise AscmhlGenerateError(unrecordable_names_refusal(names)[0])
    reject_unrecordable_root(history_root)


def _rehashed_file_entry(
    history: History,
    root: Path,
    old_rel: str,
    new_rel: str,
    entries: "list[VerifyEntry]",
) -> "MediaRecord | None":
    """
    Verify one file against its recorded hash and build the record carrying
    previousPath. The file is read at `old_rel`, since the move has not happened
    yet, and recorded under `new_rel`. The report entry names the old path - the
    only one that exists when a failure aborts the rename. A file with nothing
    usable recorded fails like a mismatch; it yields None, as does a file that
    is missing or unreadable.
    """
    resolved = resolve_file(history, old_rel)
    original = resolved.original
    if original is None:
        present = (root / old_rel).exists()
        entries.append(unusable_hash_entry(old_rel) if present else VerifyEntry(path=old_rel, status=Status.MISSING))
        return None
    fmt, expected = original
    try:
        computed = hashing.get_hashes(os.fspath(root / old_rel), [ASC_FORMATS[fmt].factory])[0]
        stat_result = (root / old_rel).stat()
    except FileNotFoundError:
        entries.append(VerifyEntry(path=old_rel, status=Status.MISSING))
        return None
    except OSError as exc:
        entries.append(
            VerifyEntry(path=old_rel, status=Status.ERROR, error=ErrorKind.IO, detail=unreadable_message(old_rel, exc))
        )
        return None
    hashdate = iso_timestamp(datetime.now(UTC))
    matched = asc_check(fmt, expected).matches(computed)
    entries.append(
        VerifyEntry(
            path=old_rel,
            status=Status.OK if matched else Status.MISMATCH,
            hashes=[HashComparison(tag=fmt, expected=expected, computed=computed, ok=matched)],
            recorded_size=resolved.size,
        )
    )
    created, modified = file_dates(stat_result)
    return MediaRecord(
        path=new_rel,
        size=stat_result.st_size,
        previous_path=old_rel,
        creation_date=created,
        last_modification_date=modified,
        entries=[HashEntry(fmt, computed, "verified" if matched else "failed", hashdate)],
    )


def _recorded_beneath_is_complete(
    history: History, root: Path, rel: str, recorded_files: "set[str]", recorded_dirs: "set[str]"
) -> bool:
    """
    Whether the history's records still describe everything beneath `rel` on
    disk: the latest generation recorded this directory's own hashes, every
    subdirectory could be read, the non-ignored subdirectories are exactly
    `recorded_dirs` beneath `rel`, and every non-ignored file is one of
    `recorded_files`.

    All of it is needed before a recorded directory hash may be copied forward.
    A file added since the last generation is unrecorded, so nothing else in the
    rename would notice it - yet it changes the directory's hashes (they fold
    over every child), which would make the copied value a lie. So does an empty
    subdirectory added or removed, and so may whatever an unreadable
    subdirectory holds. A generation that recorded files but no directory hashes
    leaves the newest hashes older than the newest records, with the same
    result. A nested history below counts as incomplete: its files are not this
    history's records, so we cannot tell whether they moved.
    """
    latest = history.generations[-1] if history.generations else None
    own = latest.by_path.get(rel) if latest is not None else None
    if own is None or not own.dir_content or not own.dir_structure:
        return False
    ignore = IgnoreMatcher(History(root=history.root, generations=history.generations))

    def skip(_abs_path: str, walked: str, is_dir: bool) -> bool:
        scoped = scope_path(rel, walked)
        return ignore.match_file(scoped + "/" if is_dir else scoped)

    unreadable: list[str] = []

    def on_skip(walked: str, _reason: str, is_warning: bool) -> None:
        if is_warning:
            unreadable.append(walked)

    tree = walk_tree(os.fspath(root / rel), skip=skip, on_skip=on_skip)
    if unreadable:
        return False
    on_disk_dirs = {scope_path(rel, node.rel) for node in tree.walk() if node.rel}
    if on_disk_dirs != {d for d in recorded_dirs if d.startswith(rel + "/")}:
        return False
    return all(scope_path(rel, walked) in recorded_files for _abs, walked, _stat in tree.ordered_files())


def _copied_dir_entry(
    history: History, root: Path, old_rel: str, new_rel: str, recorded_files: "set[str]", recorded_dirs: "set[str]"
) -> "MediaRecord | None":
    """
    The directoryhash record for a renamed directory: content/structure copied
    from the latest recorded values. None when the history never recorded hashes
    for the directory.
    """
    if not records_directory(history, old_rel):
        return None  # never recorded as a directory: there is no rename to map
    content, structure = latest_dir_entries(history, old_rel)
    if not _recorded_beneath_is_complete(history, root, old_rel, recorded_files, recorded_dirs):
        content, structure = {}, {}
    return MediaRecord(
        path=new_rel,
        previous_path=old_rel,
        is_directory=True,
        dir_content=[HashEntry(fmt, digest) for fmt, digest in content.items()],
        dir_structure=[HashEntry(fmt, digest) for fmt, digest in structure.items()],
    )


class AscmhlNotRecordedError(AscmhlGenerateError):
    """The closest ASC MHL history does not record the item being renamed."""


@dataclass
class AscmhlRenamePlan:
    """
    A rename verified but not yet carried out: the records the rename generation
    will hold and the report of the verification (a failure means nothing may be
    moved or written).
    """

    history: History
    records: list[MediaRecord]
    report: VerifyReport
    op_start: datetime

    @property
    def aborted(self) -> bool:
        return self.report.code != ExitCode.OK


def plan_rename_ascmhl(old_path: "str | Path", new_path: "str | Path", history_root: Path) -> AscmhlRenamePlan:
    """
    Verify the rename of `old_path` to `new_path` against the ASC MHL history at
    `history_root` - the closest one enclosing `old_path` (spec 5.6.6/5.3.2) -
    and work out the generation recording it, without changing anything on
    disk.

    A renamed file is rehashed in its recorded format and recorded with
    previousPath. For a renamed directory, its directoryhash values are copied
    (see _copied_dir_entry) and every recorded file beneath it is rehashed and
    recorded under its new path with previousPath, so rename resolution (spec
    5.3.3) keeps working for the directory's contents. Only files the history
    itself records are touched - a nested history inside the renamed directory
    needs no update, since its records are relative to its own root.

    Raises AscmhlNotRecordedError when the history records nothing at
    `old_path`, and the other MhlErrors of an invalid request or a broken
    history.
    """
    old = Path(os.path.abspath(os.fspath(old_path)))
    new = Path(os.path.abspath(os.fspath(new_path)))
    _validate_rename(old, new, history_root)
    history = load_history(history_root)  # chain gate before any change

    old_rel = _rel_posix(old, history_root)
    new_rel = _rel_posix(new, history_root)
    is_directory = old.is_dir()

    # The history's own records affected by the rename, under their old paths.
    level = History(root=history.root, generations=history.generations)
    ignore = IgnoreMatcher(level)
    if is_directory:
        moved = [r for r in collect_recorded(level, ignore) if r.path == old_rel or r.path.startswith(old_rel + "/")]
    else:
        moved = [r for r in collect_recorded(level, ignore) if r.path == old_rel]
    if not moved:
        raise AscmhlNotRecordedError(f"is not recorded in the ASC MHL history at {history_root}", subject=old_rel)

    op_start = datetime.now(UTC)
    entries: list[VerifyEntry] = []
    records: list[MediaRecord] = []
    recorded_files = {r.path for r in moved if not r.is_directory}
    recorded_dirs = {r.path for r in moved if r.is_directory}
    for r in moved:
        moved_new = new_rel + r.path[len(old_rel) :]
        if r.is_directory:
            copied = _copied_dir_entry(history, history_root, r.path, moved_new, recorded_files, recorded_dirs)
        else:
            copied = _rehashed_file_entry(history, history_root, r.path, moved_new, entries)
        if copied is not None:
            records.append(copied)
    if is_directory and all(not (d.is_directory and d.path == new_rel) for d in records):
        copied = _copied_dir_entry(history, history_root, old_rel, new_rel, recorded_files, recorded_dirs)
        if copied is not None:
            records.append(copied)

    code = verify_exit_code(entries)
    if code != ExitCode.OK:
        report = VerifyReport(
            entries=entries,
            code=code,
            notices=["[ERROR] rename aborted: verification failed, nothing was renamed"],
        )
    else:
        report = VerifyReport(entries=entries, code=ExitCode.OK)
    return AscmhlRenamePlan(history, records, report, op_start)


def record_rename_ascmhl(plan: AscmhlRenamePlan) -> "tuple[Path, Callable[[], None]]":
    """
    Append the generation recording a rename already made on disk. A failed
    append cleans up its own partial writes the same way before the error
    propagates.
    """
    history = plan.history
    chain = history.root / ASCMHL_FOLDER / CHAIN_FILENAME
    chain_before = chain.read_bytes()
    target = next_generation_path(history, plan.op_start)

    def undo() -> None:
        with contextlib.suppress(OSError):
            target.unlink()
        with contextlib.suppress(OSError):
            replace_file(chain, chain_before)

    manifest = ManifestOut(
        creation_date=iso_timestamp(plan.op_start),
        process="in-place",
        ignore_patterns=merged_ignore_patterns(history.latest_ignore_patterns()),
        records=plan.records,
        seal_context=volume_context(os.fspath(history.root)),
    )
    existed = target.exists()
    try:
        manifest_path, _c4 = append_generation(history, manifest, plan.op_start)
    except BaseException:
        if not existed:  # never remove a file this call did not create
            undo()
        raise
    return manifest_path, undo


# -----------------------------------------------------------------------------
# Flatten
# -----------------------------------------------------------------------------


def _packinglist_path(destination: Path, op_start: datetime) -> Path:
    """A non-colliding packinglist__<date>_<time>.mhl path."""
    stem = f"packinglist__{filename_timestamp(op_start)}"
    path = destination / f"{stem}.mhl"
    suffix = 0
    while path.exists():
        suffix += 1
        path = destination / f"{stem}_{suffix}.mhl"
    return path


@dataclass(frozen=True)
class FlattenResult:
    """
    What a flatten wrote: the packing list, the collection it was recorded in,
    and the subset it covered (None for the whole History).
    """

    packinglist: Path
    collection: Path
    subset: "SubsetScope | None" = None


def flatten_ascmhl(
    root_path: "str | Path",
    destination: "str | Path",
    *,
    subset: "Subset | None" = None,
    seal_context: "Mapping[str, str] | None" = None,
) -> FlattenResult:
    """
    Consolidate the history rooted at `root_path` (nested histories included)
    into one standalone packing-list manifest in `destination`, and record it in
    `destination`'s ascmhl_collection.xml (spec 5.6.7 + 5.5).

    Per file: the earliest entry per hash format, actions preserved, `failed`
    entries skipped; size, dates and previousPath each from the most recent
    record that vouched and carries it. Directory hashes are not consolidated.
    The source history is not modified. process=flatten marks the output.

    `subset` narrows the packing list to the recorded files it covers, matched
    against the records alone. A subset path matching no record raises
    SubsetError before anything is written. `seal_context`, when given, is
    recorded as the packing list's sealcontext instead of the source history's
    own volume facts (osutils.seal_context) - a History read from a mirror of a
    bucket names the bucket, not the mirror.
    """
    root = Path(os.path.abspath(os.fspath(root_path)))
    history = load_history(root)  # chain gate; HistoryError propagates
    # Every recorded file's fold, media-directory-relative (previousPath too);
    # directories are not consolidated, nor files with nothing usable left.
    ignore = IgnoreMatcher(history)
    files = [r for r in collect_recorded(history, ignore) if not r.is_directory]
    scope = None
    if subset is not None:
        recorded_paths = [r.path for r in files]
        subset.check(root, recorded_paths, ignored=ignore.match_file, walks_disk=False, known=lambda: recorded_paths)
        selected = [r for r in files if subset.covers(r.path)]
        scope = SubsetScope(subset.paths, selected=len(selected), total=len(files))
        files = selected
    records = [r.record() for r in files if r.entries]

    op_start = datetime.now(UTC)
    destination_dir = Path(os.path.abspath(os.fspath(destination)))
    destination_dir.mkdir(parents=True, exist_ok=True)
    packinglist = _packinglist_path(destination_dir, op_start)
    manifest = ManifestOut(
        creation_date=iso_timestamp(op_start),
        process="flatten",
        ignore_patterns=merged_ignore_patterns(history.latest_ignore_patterns()),
        records=records,  # the writer orders <hashes> (mhl_suite.sorting)
        # Context of the *source* history's volume - the packing list's paths
        # were read there, not at the destination it is written to.
        seal_context=dict(seal_context) if seal_context is not None else volume_context(os.fspath(history.root)),
    )
    try:
        write_manifest(packinglist, manifest)
    except OSError as exc:
        raise AscmhlGenerateError(
            f"cannot be written: {exc.strerror or exc}", subject=packinglist, code=ExitCode.ERROR
        ) from exc

    collection = destination_dir / COLLECTION_FILENAME
    try:
        record_in_directory_file(collection, packinglist)
    except OSError as exc:
        discard(packinglist)  # a packing list its collection does not list: leave nothing behind
        raise AscmhlGenerateError(
            f"cannot be written: {exc.strerror or exc}", subject=collection, code=ExitCode.ERROR
        ) from exc
    return FlattenResult(packinglist, collection, scope)
