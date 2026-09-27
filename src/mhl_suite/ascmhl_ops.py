"""
ASC MHL operations beyond generation: diff, rename, flatten.

Diff (spec 5.6.3) compares a history's recorded set against the file system
without hashing anything: files on disk but never recorded are unknown, files
recorded but absent are missing. Rename (spec 5.6.6) verifies a file or
directory against its recorded hashes, moves it on disk, and appends one
generation - to the closest enclosing history only (spec 5.3.2; nested updates
never propagate upward) - recording the former name in previousPath. Flatten (spec 5.6.7)
consolidates a history, nested histories included, into one standalone "packing
list" manifest plus an ascmhl_collection.xml entry (spec 5.5), copying the
earliest usable hash per (file, format) with its action preserved and skipping
`failed` entries.

All manifest/collection output goes through the writers in
mhl_suite.ascmhl_generate; loading and record resolution reuse
mhl_suite.ascmhl_history. Never prints, never exits: argument problems raise
AscmhlGenerateError, history-integrity problems raise HistoryError (diff maps
them into its report, matching verify_ascmhl).
"""

import os
import unicodedata
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from mhl_suite import hashing
from mhl_suite._exit_codes import ExitCode
from mhl_suite.algorithms import ASC_FORMATS, asc_check
from mhl_suite.ascmhl_generate import (
    AscmhlGenerateError,
    ManifestOut,
    append_generation,
    latest_dir_entries,
    record_in_directory_file,
    records_directory,
    write_manifest,
)
from mhl_suite.ascmhl_history import (
    ASCMHL_FOLDER,
    History,
    HistoryError,
    IgnoreMatcher,
    NoHistoryError,
    collect_recorded,
    load_history,
    merged_ignore_patterns,
    resolve_file,
    scan_disk_files,
    scope_path,
)
from mhl_suite.osutils import (
    normalization_hint,
    rename_target_taken,
    resolve_on_disk,
    seal_context,
    unreadable_message,
    walk_tree,
)
from mhl_suite.record import HashEntry, MediaRecord, file_dates, iso_timestamp
from mhl_suite.sorting import sort_key
from mhl_suite.verify import ErrorKind, HashComparison, Status, VerifyEntry, VerifyReport, verify_exit_code

COLLECTION_FILENAME = "ascmhl_collection.xml"


# -----------------------------------------------------------------------------
# Diff
# -----------------------------------------------------------------------------


def diff_ascmhl(root_path: "str | Path", *, history: "History | None" = None) -> VerifyReport:
    """
    Report unknown files (on disk, neither recorded nor ignored) and missing
    files (recorded, absent from disk) for the media directory rooted at
    `root_path`. No hashes are computed. Report codes: unknown-files 21 beats
    missing 10; history-integrity failures surface as their pinned 3x codes,
    exactly like verify_ascmhl. `history` lets a caller that already loaded the
    History hand it over.
    """
    root = Path(os.path.abspath(os.fspath(root_path)))
    try:
        if history is None:
            history = load_history(root)
    except HistoryError as err:
        return VerifyReport(code=err.code, notices=[str(err)])
    except OSError as err:
        return VerifyReport(code=ExitCode.ERROR, notices=[unreadable_message(root, err)])

    ignore = IgnoreMatcher(history)
    recorded = collect_recorded(history, ignore)
    recorded_paths = {r.path for r in recorded}

    # Byte-exact matching first, NFC-equivalence fallback only where it cannot
    # guess wrong: a record falls back only while no other record shares its
    # identity (resolve_on_disk refuses disk-side ambiguity itself), and a
    # disk file is "known" beyond an exact hit only while it and exactly one
    # record are the sole carriers of that identity. Ambiguity on either side
    # degrades to the plain byte-level facts: missing + new.
    recorded_identities = Counter(unicodedata.normalize("NFC", p) for p in recorded_paths)
    notices: list[str] = []
    skipped: list[tuple[str, str]] = []

    def on_skip(rel: str, reason: str, is_warning: bool) -> None:
        if is_warning:  # nothing beneath an unscannable directory can be diffed
            notices.append(f"[WARNING] cannot scan directory: {rel} ({reason})")
        else:
            skipped.append((rel, reason))

    disk_rels = [rel for rel, _path, _stat in scan_disk_files(root, ignore, on_skip)]
    disk_identities = Counter(unicodedata.normalize("NFC", rel) for rel in disk_rels)

    dir_index: dict[str, dict[str, str | None]] = {}
    entries: list[VerifyEntry] = [
        VerifyEntry(path=r.path, status=Status.MISSING)
        for r in recorded
        if resolve_on_disk(
            str(root),
            r.path.replace("/", os.sep),
            dir_index,
            allow_fallback=recorded_identities[unicodedata.normalize("NFC", r.path)] == 1,
        )
        is None
    ]

    def _has_record(rel: str) -> bool:
        if rel in recorded_paths:
            return True
        identity = unicodedata.normalize("NFC", rel)
        return disk_identities[identity] == 1 and recorded_identities.get(identity) == 1

    entries.extend(VerifyEntry(path=rel, status=Status.NEW) for rel in disk_rels if not _has_record(rel))
    entries.sort(key=lambda e: sort_key(e.path))

    if any(e.status == Status.NEW for e in entries):
        code = ExitCode.NEW_FILES
    elif entries:
        code = ExitCode.MISSING
    else:
        code = ExitCode.OK
    return VerifyReport(entries=entries, code=code, notices=notices, skipped=skipped)


# -----------------------------------------------------------------------------
# Rename
# -----------------------------------------------------------------------------


def _enclosing_history_root(path: Path) -> "Path | None":
    """The closest ancestor directory of `path` that carries an ascmhl/ folder."""
    for candidate in path.parents:
        if (candidate / ASCMHL_FOLDER).is_dir():
            return candidate
    return None


def _rel_posix(path: Path, root: Path) -> str:
    # Verbatim bytes, matching what generate records from the walk.
    return path.relative_to(root).as_posix()


def _validate_rename(old: Path, new: Path) -> Path:
    """Validate a rename request and return the owning history root."""
    if not os.path.lexists(old):
        raise AscmhlGenerateError("not found", subject=old, hint=normalization_hint(old))
    if old == new:
        raise AscmhlGenerateError("old and new path are identical")
    if rename_target_taken(old, new):
        raise AscmhlGenerateError("already exists", subject=new)
    if not new.parent.is_dir():
        raise AscmhlGenerateError("is not a directory", subject=new.parent)
    history_root = _enclosing_history_root(old)
    if history_root is None:
        raise NoHistoryError(old)
    if _enclosing_history_root(new) != history_root:
        raise AscmhlGenerateError("cannot rename across ASC MHL history boundaries")
    for rel in (old.relative_to(history_root), new.relative_to(history_root)):
        if ASCMHL_FOLDER in rel.parts:
            raise AscmhlGenerateError("cannot rename inside an ascmhl folder")
    return history_root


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
    only one that exists when a mismatch aborts the rename. An unrecorded file
    yields None (there is no record to carry forward).
    """
    resolved = resolve_file(history, old_rel)
    if resolved is None:
        return None
    original = resolved.original
    if original is None:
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
    check = asc_check(fmt, expected)
    matched = check is not None and check.matches(computed)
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


def _recorded_beneath_is_complete(history: History, root: Path, rel: str, recorded: "set[str]") -> bool:
    """
    Whether the history's records still describe everything beneath `rel` on
    disk: the latest generation recorded this directory's own hashes, and every
    non-ignored file under it is one of `recorded`.

    Both halves are needed before a recorded directory hash may be copied
    forward. A file added since the last generation is unrecorded, so nothing
    else in the rename would notice it - yet it changes the directory's hashes
    (they fold over every child), which would make the copied value a lie. A
    generation that recorded files but no directory hashes leaves the newest
    hashes older than the newest records, with the same result. A nested
    history below counts as incomplete: its files are not this history's
    records, so we cannot tell whether they moved.
    """
    latest = history.generations[-1] if history.generations else None
    own = latest.by_path.get(rel) if latest is not None else None
    if own is None or not own.dir_content or not own.dir_structure:
        return False
    ignore = IgnoreMatcher(History(root=history.root, generations=history.generations))

    def skip(_abs_path: str, walked: str, is_dir: bool) -> bool:
        scoped = scope_path(rel, walked)
        return ignore.match_file(scoped + "/" if is_dir else scoped)

    tree = walk_tree(os.fspath(root / rel), skip=skip)
    return all(scope_path(rel, walked) in recorded for _abs, walked, _stat in tree.ordered_files())


def _copied_dir_entry(
    history: History, root: Path, old_rel: str, new_rel: str, recorded: "set[str]"
) -> "MediaRecord | None":
    """
    The directoryhash record for a renamed directory: content/structure copied
    from the latest recorded values. None when the history never recorded hashes
    for the directory.
    """
    if not records_directory(history, old_rel):
        return None  # never recorded as a directory: there is no rename to map
    content, structure = latest_dir_entries(history, old_rel)
    if not _recorded_beneath_is_complete(history, root, old_rel, recorded):
        content, structure = {}, {}
    return MediaRecord(
        path=new_rel,
        previous_path=old_rel,
        is_directory=True,
        dir_content=[HashEntry(fmt, digest) for fmt, digest in content.items()],
        dir_structure=[HashEntry(fmt, digest) for fmt, digest in structure.items()],
    )


def rename_ascmhl(old_path: "str | Path", new_path: "str | Path") -> "tuple[Path | None, VerifyReport]":
    """
    Rename `old_path` to `new_path` on disk and record the rename in a new
    generation of the closest enclosing ASC MHL history (spec 5.6.6/5.3.2).
    Returns (manifest written, report of the verification performed), with the
    manifest None when the rename was aborted.

    A renamed file is rehashed in its recorded format and recorded with
    previousPath. For a renamed directory, its directoryhash values are copied
    (see _copied_dir_entry) and every recorded file beneath it is rehashed and
    recorded under its new path with previousPath, so rename resolution (spec
    5.3.3) keeps working for the directory's contents. Only files the history
    itself records are touched - a nested history inside the renamed directory
    needs no update, since its records are relative to its own root.
    """
    old = Path(os.path.abspath(os.fspath(old_path)))
    new = Path(os.path.abspath(os.fspath(new_path)))
    history_root = _validate_rename(old, new)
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
        raise AscmhlGenerateError(f"is not recorded in the ASC MHL history at {history_root}", subject=old_rel)

    op_start = datetime.now(UTC)
    entries: list[VerifyEntry] = []
    records: list[MediaRecord] = []
    recorded_files = {r.path for r in moved if not r.is_directory}
    for r in moved:
        moved_new = new_rel + r.path[len(old_rel) :]
        if r.is_directory:
            copied = _copied_dir_entry(history, history_root, r.path, moved_new, recorded_files)
        else:
            copied = _rehashed_file_entry(history, history_root, r.path, moved_new, entries)
        if copied is not None:
            records.append(copied)
    if is_directory and all(not (d.is_directory and d.path == new_rel) for d in records):
        copied = _copied_dir_entry(history, history_root, old_rel, new_rel, recorded_files)
        if copied is not None:
            records.append(copied)

    code = verify_exit_code(entries)
    if code != ExitCode.OK:
        return None, VerifyReport(
            entries=entries,
            code=code,
            notices=["[ERROR] rename aborted: verification failed, nothing was renamed"],
        )

    os.rename(old, new)

    manifest = ManifestOut(
        creation_date=iso_timestamp(op_start),
        process="in-place",
        ignore_patterns=merged_ignore_patterns(history.latest_ignore_patterns()),
        records=records,
        seal_context=seal_context(os.fspath(history_root)),
    )
    manifest_path, _c4 = append_generation(history, manifest, op_start)
    return manifest_path, VerifyReport(entries=entries, code=ExitCode.OK)


# -----------------------------------------------------------------------------
# Flatten
# -----------------------------------------------------------------------------


def _packinglist_path(destination: Path, op_start: datetime) -> Path:
    """A non-colliding packinglist__<date>_<time>.mhl path."""
    stem = f"packinglist__{op_start.strftime('%Y-%m-%d_%H%M%S')}"
    path = destination / f"{stem}.mhl"
    suffix = 0
    while path.exists():
        suffix += 1
        path = destination / f"{stem}_{suffix}.mhl"
    return path


def flatten_ascmhl(root_path: "str | Path", destination: "str | Path") -> "tuple[Path, Path]":
    """
    Consolidate the history rooted at `root_path` (nested histories included)
    into one standalone packing-list manifest in `destination`, and record it in
    `destination`'s ascmhl_collection.xml (spec 5.6.7 + 5.5). Returns (packing
    list path, collection path).

    Per file: the earliest entry per hash format, actions preserved, `failed`
    entries skipped; size, dates and previousPath each from the most recent
    record that vouched and carries it. Directory hashes are not consolidated.
    The source history is not modified. process=flatten marks the output.
    """
    root = Path(os.path.abspath(os.fspath(root_path)))
    history = load_history(root)  # chain gate; HistoryError propagates
    # Every recorded file's fold, media-directory-relative (previousPath too);
    # directories are not consolidated, nor files with nothing usable left.
    recorded = collect_recorded(history, IgnoreMatcher(history))
    records = [r.record() for r in recorded if not r.is_directory and r.entries]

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
        seal_context=seal_context(os.fspath(history.root)),
    )
    write_manifest(packinglist, manifest)

    collection = destination_dir / COLLECTION_FILENAME
    record_in_directory_file(collection, packinglist)
    return packinglist, collection
