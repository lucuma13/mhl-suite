"""
ASC MHL directory-hash comparison (spec 6.5.2): the content/structure pairs a
history records for its directories, and the check of freshly computed pairs
against them.

A directory's pair is compared against the newest generation that records a
usable pair for it, in every format both sides hold, content and structure alike
- unless a later generation first recorded a path beneath it, which leaves that
pair out of date. A mismatch is a warning: the files beneath carry their own
findings.
"""

import os
from dataclasses import dataclass
from typing import TYPE_CHECKING

from mhl_suite import ascmhl_dirhash as dirhash
from mhl_suite import hashing
from mhl_suite.algorithms import ASC_FORMATS, asc_check
from mhl_suite.verify import HashComparison, Status, VerifyEntry

if TYPE_CHECKING:
    from collections.abc import Callable

    from mhl_suite.ascmhl_history import History
    from mhl_suite.osutils import DirNode
    from mhl_suite.record import HashEntry
    from mhl_suite.subset import Subset
    from mhl_suite.verify import DiskIndex

# The report path of a history's own root directory (its <roothash>).
ROOT_PATH = "."

# Per format, a directory's (content, structure) digests.
Pairs = dict[str, tuple[str, str]]


@dataclass(frozen=True)
class DirPair:
    """
    A recorded directory's usable (content, structure) digests, per format.
    """

    content: "dict[str, str]"
    structure: "dict[str, str]"


def _usable_pair(content: "list[HashEntry]", structure: "list[HashEntry]") -> "DirPair | None":
    """The formats recorded for both content and structure, or None."""
    by_content = {e.fmt: e.digest for e in content if e.action != "failed"}
    by_structure = {e.fmt: e.digest for e in structure if e.action != "failed"}
    shared = [fmt for fmt in by_content if fmt in by_structure]
    if not shared:
        return None
    return DirPair({f: by_content[f] for f in shared}, {f: by_structure[f] for f in shared})


def _newest_first_seen(history: "History") -> "dict[str, int]":
    """
    Per directory ('' for the root), the index of the newest generation that
    first recorded a path beneath it. Cached on the history, keyed to its
    generation count.
    """
    cached = history.__dict__.get("_newest_first_seen")
    if cached is not None and cached[0] == len(history.generations):
        return cached[1]
    seen: set[str] = set()
    out: dict[str, int] = {}
    for index, gen in enumerate(history.generations):
        for path in gen.by_path:
            if path in seen:
                continue
            seen.add(path)
            parts = path.split("/")
            for depth in range(len(parts)):  # every ancestor, the root ('') first
                out["/".join(parts[:depth])] = index
    history.__dict__["_newest_first_seen"] = (len(history.generations), out)
    return out


def recorded_dir_pair(history: "History", rel: str) -> "DirPair | None":
    """
    The newest usable pair `history` records for the directory `rel` (the root
    for ''), or None - also when a later generation first recorded a path
    beneath it, which leaves that pair out of date.
    """
    for index in range(len(history.generations) - 1, -1, -1):
        gen = history.generations[index]
        if rel:
            rec = gen.by_path.get(rel)
            pair = _usable_pair(rec.dir_content, rec.dir_structure) if rec is not None and rec.is_directory else None
        else:
            pair = _usable_pair(*gen.root_hash) if gen.root_hash is not None else None
        if pair is not None:
            return pair if _newest_first_seen(history).get(rel, -1) <= index else None
    return None


def recorded_root_pair(history: "History") -> "DirPair | None":
    """The newest usable, up-to-date <roothash> pair of `history`."""
    return recorded_dir_pair(history, "")


def latest_dir_entries(history: "History", rel: str) -> "tuple[dict[str, str], dict[str, str]]":
    """
    The recorded (content, structure) digests per format for a directory path,
    both taken from the newest generation that records a usable, up-to-date pair
    (recorded_dir_pair).
    """
    pair = recorded_dir_pair(history, rel)
    return ({}, {}) if pair is None else (pair.content, pair.structure)


def records_directory(history: "History", rel: str) -> bool:
    """Whether any generation records `rel` as a directory."""
    return any((rec := gen.by_path.get(rel)) is not None and rec.is_directory for gen in history.generations)


def compare_pair(path: str, computed: Pairs, recorded: DirPair) -> "VerifyEntry | None":
    """
    The entry for one directory's computed pair checked against its recorded
    one, in every format both hold. None when they share no format.
    """
    comparisons = []
    for fmt, (content, structure) in computed.items():
        if fmt not in recorded.content:
            continue
        for kind, calc, stored in (
            ("content", content, recorded.content[fmt]),
            ("structure", structure, recorded.structure[fmt]),
        ):
            ok = asc_check(fmt, stored).matches(calc)
            comparisons.append(HashComparison(tag=f"{fmt} {kind}", expected=stored, computed=calc, ok=ok))
    if not comparisons:
        return None
    status = Status.OK if all(c.ok for c in comparisons) else Status.MISMATCH
    return VerifyEntry(path=path, status=status, hashes=comparisons, is_directory=True)


def new_directory_entry(path: str) -> VerifyEntry:
    """An empty directory on disk the history does not record."""
    return VerifyEntry(path=path, status=Status.NEW, is_directory=True)


def pair_of(
    fmt: str, files: "list[tuple[str, str]]", subdirs: "list[tuple[str, tuple[str, str]]]"
) -> "tuple[str, str]":
    """
    One directory's (content, structure) in `fmt` from its files' (name, digest)
    and its subdirectories' (name, (content, structure)).
    """
    content = dirhash.content_hash(fmt, [d for _name, d in files] + [pair[0] for _name, pair in subdirs])
    structure = dirhash.structure_hash(fmt, files + [(name, pair[1]) for name, pair in subdirs])
    return content, structure


# -----------------------------------------------------------------------------
# verify --directory-hashes
# -----------------------------------------------------------------------------


def verify_directories(
    history: "History",
    tree: "DirNode",
    unreadable: "set[str]",
    file_entries: "list[VerifyEntry]",
    disk: "DiskIndex",
    on_progress: "Callable[[int], None] | None" = None,
    subset: "Subset | None" = None,
) -> "list[VerifyEntry]":
    """
    Check the directories of the walked `tree` against `history`. `unreadable`
    names the directories the walk could not list.

    File digests come from `file_entries` (the file pass) where it computed the
    format a directory needs; the rest - unknown files, files checked in another
    format or not hashed at all - are hashed here. A file that cannot be read
    leaves its ancestors uncompared: its own finding stands elsewhere.

    With `subset`, only a directory lying wholly inside it (`subset.covers`) is
    compared or reported new: a directory the subset only partly covers folds a
    walk pruned to the subset, so its pair would be wrong.
    """
    levels = sorted(history.walk(), key=lambda level: len(level[0]))
    pairs: dict[str, DirPair] = {}
    entries: list[VerifyEntry] = []
    nodes = [node for node in tree.walk() if subset is None or subset.covers(node.rel)]
    for node in nodes:
        if not node.rel:
            pair = recorded_root_pair(history)
        else:
            prefix, sub = next((p, h) for p, h in reversed(levels) if not p or node.rel.startswith(p + "/"))
            local = node.rel[len(prefix) + 1 :] if prefix else node.rel
            pair = recorded_dir_pair(sub, local)
            empty = not node.files and not node.subdirs and node.rel not in unreadable
            if pair is None and empty and not records_directory(sub, local):
                entries.append(new_directory_entry(node.rel))
        if pair is not None:
            pairs[node.rel] = pair

    formats = sorted({fmt for pair in pairs.values() for fmt in pair.content}, key=lambda f: ASC_FORMATS[f].rank)
    if not formats:
        return entries
    digests = _file_digests(tree, formats, file_entries, disk, on_progress)
    computed = _computed_pairs(nodes, formats, digests, unreadable)
    for rel, pair in pairs.items():
        got = computed.get(rel)
        if got is not None and (entry := compare_pair(rel or ROOT_PATH, got, pair)) is not None:
            entries.append(entry)
    return entries


def _file_digests(
    tree: "DirNode",
    formats: "list[str]",
    file_entries: "list[VerifyEntry]",
    disk: "DiskIndex",
    on_progress: "Callable[[int], None] | None",
) -> "dict[str, dict[str, str] | None]":
    """
    Every walked file's digest in each of `formats`, by absolute path (None when
    it could not be read). The file pass's digests are reused by literal path;
    everything else is hashed, read-once across the missing formats.
    """
    known: dict[str, dict[str, str] | None] = {}
    for entry in file_entries:
        hit = disk.files.get(entry.path) if entry.hashes and not entry.is_directory else None
        if hit is not None:
            known[hit[0]] = {c.tag: c.computed for c in entry.hashes}
    paths: list[str] = []
    sizes: list[int] = []
    jobs: list[hashing.HashJob[dict[str, str] | None]] = []
    for abs_path, _rel, stat_result in tree.ordered_files():
        have = known.setdefault(abs_path, {}) or {}
        need = [fmt for fmt in formats if fmt not in have]
        if need:
            paths.append(abs_path)
            sizes.append(stat_result.st_size)
            jobs.append(_digest_job(abs_path, need, on_progress))
    if jobs:
        factories = [ASC_FORMATS[fmt].factory for fmt in formats]
        hashed = hashing.run_hash_jobs(paths, sizes, jobs, lambda: hashing.calibrate_hash_bandwidth(factories))
        for abs_path, digests in zip(paths, hashed, strict=True):
            have = known[abs_path]
            known[abs_path] = None if digests is None or have is None else {**have, **digests}
    return known


def _digest_job(
    path: str, formats: "list[str]", on_progress: "Callable[[int], None] | None"
) -> "hashing.HashJob[dict[str, str] | None]":
    """The controller job hashing `path` in `formats`."""
    factories = [ASC_FORMATS[fmt].factory for fmt in formats]

    def job(mon: "Callable[[int], None]") -> "dict[str, str] | None":
        try:
            digests = hashing.get_hashes(path, factories, on_progress=hashing.chain_progress(on_progress, mon))
        except (ValueError, OSError):
            return None
        return dict(zip(formats, digests, strict=True))

    return job


def _computed_pairs(
    nodes: "list[DirNode]", formats: "list[str]", digests: "dict[str, dict[str, str] | None]", unreadable: "set[str]"
) -> "dict[str, Pairs]":
    """
    Every computable directory's pairs, bottom-up. `nodes` is the tree in
    pre-order, so reversed it lists every directory after all of its
    descendants. A directory that is unreadable, or holds an unreadable file or
    an uncomputable subdirectory, is left out.
    """
    out: dict[str, Pairs] = {}
    for node in reversed(nodes):
        if (node.rel or ROOT_PATH) in unreadable:
            continue
        files = [(os.path.basename(rel), digests.get(abs_path)) for abs_path, rel, _stat in node.files]
        subs = [(os.path.basename(sub.rel), out.get(sub.rel)) for sub in node.subdirs]
        if any(d is None for _n, d in files) or any(p is None for _n, p in subs):
            continue
        out[node.rel] = {
            fmt: pair_of(
                fmt,
                [(name, d[fmt]) for name, d in files if d is not None],
                [(name, p[fmt]) for name, p in subs if p is not None],
            )
            for fmt in formats
        }
    return out
