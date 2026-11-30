"""
The record IR (Intermediate Representation): one file or directory as a manifest
records it, and the one step that fills its hashes.

Every reader and writer in the suite exchanges MediaRecords. The ASC MHL loader
reads <hash>/<directoryhash> elements into them, the resolver folds them across
generations, the seal/generate engines fill them from a walk, `refactor` fills
them from a transfer report, and the two dialect writers serialise them: classic
MHL spells a hash entry as its own element (<md5>, <xxhash64be>, ...) and keeps
one <hashdate> per record; ASC MHL writes the entry's action and hashdate as
attributes. Nothing dialect-specific lives here - `fmt` is always the suite-wide
canonical algorithm name (mhl_suite.algorithms), paths are posix and verbatim,
dates ISO-8601 text as recorded.

compute_entries() is the shared hashing step both seal engines call: every file
read once for all its formats through the adaptive controller, with the instant
its pass completed stamped as the entries' hashdate.
"""

import os
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from mhl_suite import hashing
from mhl_suite.algorithms import ALGORITHMS
from mhl_suite.errors import ExitCode, MhlError

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator, Sequence


def iso_timestamp(moment: datetime) -> str:
    """ISO-8601 in local time with a ±HH:MM offset, e.g. 2026-07-16T11:45:00+01:00."""
    return moment.astimezone().isoformat(timespec="seconds")


def file_dates(stat_result: os.stat_result) -> "tuple[str | None, str]":
    """
    (creation date, or None where the platform has no birth time; last
    modification date) as manifest text.
    """
    birthtime = getattr(stat_result, "st_birthtime", None)
    created = iso_timestamp(datetime.fromtimestamp(birthtime, UTC)) if birthtime is not None else None
    return created, iso_timestamp(datetime.fromtimestamp(stat_result.st_mtime, UTC))


@dataclass(frozen=True)
class HashEntry:
    """
    One digest of a record: canonical format, value, and (ASC MHL) its action
    and hashdate.
    """

    fmt: str
    digest: str
    action: "str | None" = None
    hashdate: "str | None" = None


@dataclass
class MediaRecord:
    """
    One file or directory as a manifest records it.

    `path` is posix, relative to the manifest's scope, byte-verbatim as walked
    or recorded. `entries` holds a file's hash entries in document order (empty
    for a directory); a directory carries its content/structure hashes in
    `dir_content`/`dir_structure` instead. The <path> attributes (size, dates)
    and previousPath are optional in ASC MHL and stay None when not recorded.
    """

    path: str
    size: "int | None" = None
    previous_path: "str | None" = None
    is_directory: bool = False
    creation_date: "str | None" = None
    last_modification_date: "str | None" = None
    entries: "list[HashEntry]" = field(default_factory=list)
    dir_content: "list[HashEntry]" = field(default_factory=list)
    dir_structure: "list[HashEntry]" = field(default_factory=list)

    @property
    def digests(self) -> "dict[str, str]":
        """The file's digests by format (first entry per format wins)."""
        out: dict[str, str] = {}
        for entry in self.entries:
            out.setdefault(entry.fmt, entry.digest)
        return out


def compute_entries(
    paths: "Sequence[str]",
    sizes: "Sequence[int]",
    formats: "Sequence[Sequence[str]]",
    *,
    calibrate: "Sequence[str] | None" = None,
    on_progress: "Callable[[int], None] | None" = None,
) -> "Iterator[list[HashEntry]]":
    """
    Hash `paths` (absolute, with their `sizes`) and yield, per path in input
    order, one HashEntry per requested format - `formats[i]` names the canonical
    algorithms computed for `paths[i]`, all from a single read of the file. Runs
    through the adaptive controller (concurrency auto-tuned to the storage);
    `calibrate` names the formats whose combined hash bandwidth drives that
    decision (default: the first file's).

    Each entry's hashdate is the ISO-8601 UTC instant the file's read-once pass
    completed, captured inside the worker so it is exact even when files hash
    concurrently. Actions are left None: labelling is the dialect's business.
    Results stream in input order as they complete, so a writer can emit each
    record while later files are still hashing.

    hashing.* are resolved at call time (module globals) so test monkeypatches
    still intercept them. A file that cannot be read ends the run with an
    MhlError naming it: a seal must not emit a manifest that silently omits a
    file.
    """
    if not paths:
        return iter(())

    def make_job(path: str, names: "Sequence[str]") -> "hashing.HashJob[list[HashEntry]]":
        factories = [ALGORITHMS[name].factory for name in names]

        def job(mon: "Callable[[int], None]") -> "list[HashEntry]":
            try:
                digests = hashing.get_hashes(path, factories, on_progress=hashing.chain_progress(on_progress, mon))
            except OSError as exc:
                raise MhlError(f"cannot be read: {exc.strerror or exc}", subject=path, code=ExitCode.ERROR) from exc
            hashdate = iso_timestamp(datetime.now(UTC))
            return [HashEntry(name, digest, hashdate=hashdate) for name, digest in zip(names, digests, strict=True)]

        return job

    jobs = [make_job(path, names) for path, names in zip(paths, formats, strict=True)]
    calibrate_factories = [ALGORITHMS[name].factory for name in (calibrate if calibrate is not None else formats[0])]
    return hashing.run_hash_jobs(
        list(paths), list(sizes), jobs, lambda: hashing.calibrate_hash_bandwidth(calibrate_factories)
    )
