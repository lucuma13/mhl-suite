"""
Rename: move a file or directory once and update every MHL that records it, all
or nothing.

What records the item decides what is updated: the closest enclosing ASC MHL
history gets a rename generation (spec 5.6.6), the classic MHLs above it get
their <file> paths rewritten. A card that carries both is renamed in both.

Both sides are gated before anything changes - the classic size check, the ASC
MHL verification against the recorded hashes - and so is every reference the
rename would leave stale that neither engine can refresh:

  * a classic MHL the rename rewrites that an ASC MHL history records (a history
    cannot take a new hash for a recorded file), and
  * a classic MHL that records the chain file of the history receiving the
    rename generation (appending rewrites the chain).

Any of these aborts the rename with nothing moved or written. The move itself
happens once; a write that fails after it is rolled back with the move.
"""

import os
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from mhl_suite._exit_codes import ExitCode
from mhl_suite.ascmhl_history import (
    ASCMHL_FOLDER,
    CHAIN_FILENAME,
    IgnoreMatcher,
    collect_recorded,
    load_history,
)
from mhl_suite.ascmhl_ops import (
    AscmhlNotRecordedError,
    AscmhlRenamePlan,
    enclosing_history_root,
    plan_rename_ascmhl,
    record_rename_ascmhl,
)
from mhl_suite.classic_rename import ClassicRenamePlan, ManifestEdit, commit_rename_classic, plan_rename_classic
from mhl_suite.errors import MhlError
from mhl_suite.verify import VerifyReport

if TYPE_CHECKING:
    from collections.abc import Callable


@dataclass
class RenameResult:
    """
    What a rename did: the gate reports, the ASC MHL generation written and the
    classic MHLs rewritten (None / empty when nothing was).
    """

    reports: list[VerifyReport]
    generation: "Path | None" = None
    edits: list[ManifestEdit] = field(default_factory=list)

    @property
    def code(self) -> int:
        """The first non-zero report code, else 0."""
        return next((int(r.code) for r in self.reports if r.code), 0)


def _nfc(path: str) -> str:
    return unicodedata.normalize("NFC", path)


def _history_recording(manifest: str) -> "Path | None":
    """
    The root of the ASC MHL history that records the classic MHL `manifest` -
    the closest one above it (spec 5.3.2) - or None.
    """
    root = enclosing_history_root(Path(manifest))
    if root is None:
        return None
    history = load_history(root)
    rel = _nfc(Path(manifest).relative_to(root).as_posix())
    recorded = collect_recorded(history, IgnoreMatcher(history))
    return root if any(_nfc(r.path) == rel for r in recorded) else None


def _gate_classic_edits(classic: ClassicRenamePlan) -> None:
    """
    Refuse when a classic MHL the rename rewrites is recorded by an ASC MHL
    history.
    """
    for edit in classic.edits:
        root = _history_recording(edit.path)
        if root is not None:
            raise MhlError(
                f"is recorded in the ASC MHL history at {root}, which cannot take its rewritten hash",
                subject=edit.path,
                hint="nothing was renamed",
                code=ExitCode.ERROR,
            )


def _gate_chain_records(classic: ClassicRenamePlan, asc: AscmhlRenamePlan) -> None:
    """
    Refuse when a classic MHL records the chain file the ASC MHL rename
    generation would rewrite.
    """
    chain = _nfc(os.path.join(asc.history.root, ASCMHL_FOLDER, CHAIN_FILENAME))
    for directory, manifest, parsed in classic.scanned:
        for record in parsed.records:
            if _nfc(os.path.normpath(os.path.join(directory, record.path))) == chain:
                raise MhlError(
                    f"records {chain}, which the ASC MHL rename generation rewrites",
                    subject=manifest,
                    hint="nothing was renamed",
                    code=ExitCode.ERROR,
                )


def _plan_ascmhl(old: str, new: str) -> "AscmhlRenamePlan | None":
    """
    The ASC MHL side of the rename, or None when no history above the item
    records it.
    """
    root = enclosing_history_root(Path(old))
    if root is None:
        return None
    try:
        return plan_rename_ascmhl(old, new, root)
    except AscmhlNotRecordedError:
        return None


def rename(old_path: "str | os.PathLike[str]", new_path: "str | os.PathLike[str]") -> RenameResult:
    """
    Rename `old_path` to `new_path` and update every MHL that records it, in
    whichever dialects do . Returns the gate reports and what was written; a
    failed gate returns its report with nothing moved or written.
    """
    old = os.path.abspath(os.fspath(old_path))
    new = os.path.abspath(os.fspath(new_path))

    # The cheap gate first: a classic stat gate that fails spares the hashing.
    classic = plan_rename_classic(old, new)
    if classic.aborted:
        return RenameResult([classic.report])
    asc = _plan_ascmhl(old, new)
    if asc is None and not classic.recorded:
        raise MhlError("is not recorded in any ASC MHL history or classic MHL above it", subject=old)
    reports = ([asc.report] if asc is not None else []) + ([classic.report] if classic.recorded else [])
    if asc is not None and asc.aborted:
        return RenameResult(reports)

    if classic.recorded:
        _gate_classic_edits(classic)
    if asc is None:
        commit_rename_classic(classic)
        return RenameResult(reports, edits=classic.edits)
    _gate_chain_records(classic, asc)

    # The generation is written between the move and the classic manifest swap,
    # and a failed swap removes it again.
    asc_plan = asc
    recorded: list[tuple[Path, Callable[[], None]]] = []

    def record() -> None:
        recorded.append(record_rename_ascmhl(asc_plan))

    def unrecord() -> None:
        recorded[0][1]()

    commit_rename_classic(classic, after_move=record, undo_after_move=unrecord)
    return RenameResult(reports, generation=recorded[0][0], edits=classic.edits)
