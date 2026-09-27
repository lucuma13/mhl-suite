"""
The refactor engine: reading an offload tool's transfer report, resolving it
against disk and writing a manifest from it.

Offload tools may produce human-readable job reports: ShotPut Pro as a `.txt`
and/or a `.csv` replication report, Hedge OffShoot as a `.txt` transfer log.
Each lists the files copied with the digest(s) the tool computed, per source and
destination. This module turns any of them into one TransferReport, resolves
a report against a directory on disk, and writes a manifest from the report's
digests.

What is taken from a report: paths and digests only. Report sizes are rounded,
its dates sometimes locale-formatted, and it can list directories with a digest
of their own (it hashes folders too), so exact size, dates (when the report has
none) and file-vs-directory all come from a stat() of the path on disk instead.
resolve_root() hands the writers complete MediaRecords (mhl_suite.record).

Never prints, never exits: problems raise ReportError with a CLI-ready message.
"""

import bisect
import csv
import os
import re
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime
from typing import TYPE_CHECKING

from mhl_suite._exit_codes import ExitCode
from mhl_suite.algorithms import ALGORITHMS, ASC_FORMATS, asc_canonical_name
from mhl_suite.ascmhl_generate import initiate_from_records
from mhl_suite.classic_seal import SealResult, exclude_spec, exclusion_note, is_excluded, seal_classic_records
from mhl_suite.errors import MhlError
from mhl_suite.ignorelist import is_os_junk
from mhl_suite.osutils import normalization_variant_on_disk, relative_posix
from mhl_suite.record import HashEntry, MediaRecord, file_dates, iso_timestamp
from mhl_suite.sorting import sort_key

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence
    from pathlib import Path

    from mhl_suite.verify import OnLine


class ReportError(MhlError):
    """The report cannot be used (not a transfer report, malformed row, inconsistent digests)."""


# The provenance wording for where a manifest's file dates came from.
DATES_FROM_REPORT = "from the report"
DATES_FROM_DISK_NONE = "from disk at refactor time (the report has no per-file dates)"
DATES_FROM_DISK_AMBIGUOUS = "from disk at refactor time (the report's dates could not be read unambiguously)"


# -----------------------------------------------------------------------------
# Model
# -----------------------------------------------------------------------------


@dataclass(frozen=True)
class ReportEntry:
    """
    One path as the report lists it, with its digests keyed by canonical
    algorithm name and its dates as the report gives them: aware where the
    report is exact (ShotPut .csv), naive local-clock time where it printed them
    (ShotPut .txt), None where it has none (OffShoot).
    """

    path: str
    digests: "dict[str, str]"
    modified: "datetime | None" = None
    created: "datetime | None" = None


@dataclass(frozen=True)
class ReportItem:
    """
    One replicated item: its source entry and one entry per destination, in
    destination order.
    """

    source: ReportEntry
    destinations: "list[ReportEntry]"


@dataclass
class TransferReport:
    """A parsed transfer report, whichever tool wrote it."""

    path: str
    tool: str  # ShotPutPro | OffShoot
    app_version: "str | None"
    # The destination root(s) the job wrote (the folder the report describes
    # a copy of), absolute, first-appearance order.
    destinations: "list[str]"
    items: "list[ReportItem]"
    # Checksum labels the report carries that no MHL dialect can record
    # first-appearance order.
    unsupported_labels: "list[str]" = field(default_factory=list)
    # The report file's own modification time - the closest available proxy
    # for when the tool finished hashing.
    modified: datetime = field(default_factory=lambda: datetime.now(UTC))
    # Where the entries' dates come from, worded for the manifest's provenance.
    date_source: str = "from disk at refactor time"
    # Whether `destinations` are the roots the tool named as such rather than
    # inferred from the entries' paths.
    explicit_destinations: bool = True
    # The job's other report merged into this one: ShotPut's .txt and .csv of
    # one job are complementary.
    companion: "str | None" = None

    @property
    def name(self) -> str:
        """The report filename(s)"""
        if self.companion is None:
            return os.path.basename(self.path)
        return f"{os.path.basename(self.path)} and {os.path.basename(self.companion)}"

    @property
    def hashdate(self) -> str:
        """
        The hashdate every refactored digest is stamped with (see `modified`),
        ISO-8601 local time.
        """
        return iso_timestamp(self.modified)

    def provenance(self, disclosures: "dict[str, str]") -> str:
        """
        The manifest's free-text account of where its facts came from: the
        digests, then one clause per `disclosures` field, then the hashdate.
        """
        app = f"{self.tool} {self.app_version}" if self.app_version else self.tool
        noun = "report" if self.companion is None else "reports"
        clauses = [f"digests refactored from {app} {noun} {self.name}"]
        clauses.extend(f"{field_name} {source}" for field_name, source in disclosures.items())
        clauses.append("hashdate is the report's modification time")
        return "; ".join(clauses)


# -----------------------------------------------------------------------------
# Checksum labels
# -----------------------------------------------------------------------------
# A tool's spelling of a checksum type (ShotPut "xxHash64", OffShoot "XXH64BE",
# "XXHash3-64" ...) resolves through the suite's one alias table, and a digest's
# shape is checked against the registry's own rendering.


def _digests(path: str, labelled: "Iterable[tuple[str, str]]", unsupported: "list[str]") -> "dict[str, str]":
    """Reduce (label, value) pairs of one entry to canonical digests; unknown labels are collected once."""
    out: dict[str, str] = {}
    for label, raw in labelled:
        name = asc_canonical_name(label)
        if name is None:
            if label not in unsupported:
                unsupported.append(label)
            continue
        digest = raw.strip()
        if not digest or digest.upper() == "N/A":
            continue
        if not ASC_FORMATS[name].well_formed(digest):
            raise ReportError(f"has a malformed {label} digest {digest!r}", subject=path)
        out.setdefault(name, digest)
    return out


# ShotPut's closed set of checksum types. Which ones an MHL can record is the
# alias table's call. Other per-file key are clip metadata and skipped
# unannounced.
_SHOTPUT_CHECKSUMS = ("MD5", "SHA-1", "xxHash64", "xxHash3-64", "xxHash-128", "C4", "SHA-2 256", "SHA-2 512", "CRC-32")
_NON_ALNUM = re.compile(r"[^a-z0-9]")
_SHOTPUT_CHECKSUM_KEYS = frozenset(_NON_ALNUM.sub("", label.lower()) for label in _SHOTPUT_CHECKSUMS)


def _is_shotput_checksum(label: str) -> bool:
    return _NON_ALNUM.sub("", label.lower()) in _SHOTPUT_CHECKSUM_KEYS


# -----------------------------------------------------------------------------
# Parsing
# -----------------------------------------------------------------------------

SHOTPUT, OFFSHOOT = "ShotPutPro", "OffShoot"

# An entry line of the ShotPut .txt: unindented, an absolute posix path or a
# Windows drive path (accepted so a Windows report fails loudly rather than
# parsing to nothing - resolving its paths is not supported).
_TXT_ENTRY = re.compile(r"^(/|[A-Za-z]:[\\/])")
_TXT_DESTINATION = re.compile(r"^Destination (\d+): (.+)$")
_TXT_METADATA_KEYS = frozenset({"Size", "Created", "Modified", "Status"})
_TXT_DATE_KEYS = ("Modified", "Created")
_TXT_DATE_HINT_KEYS = frozenset({"Replication Finish Date", "Replication Start Date"})
# OffShoot: the header's first line, one file block per "#N: name" line within
# the "-- Transferred files --" section, other "-- ... --" sections ignored.
_OFFSHOOT_HEADER = re.compile(r"^OffShoot\b(?:\s+(\S+(?: \(\d+\))?))?", re.IGNORECASE)
_OFFSHOOT_SECTION = re.compile(r"^-- (.+) --$")
_OFFSHOOT_FILE = re.compile(r"^#\d+: ")


@dataclass
class _Parsed:
    """What one format parser yields; parse_report adds the file-level facts."""

    tool: str
    version: "str | None"
    destinations: "list[str]"
    items: "list[ReportItem]"
    unsupported: "list[str]" = field(default_factory=list)
    date_source: str = DATES_FROM_DISK_NONE
    explicit_destinations: bool = True


def parse_report(path: str) -> TransferReport:
    """
    Parse a ShotPut Pro `.txt`/`.csv` report or an OffShoot `.txt` log. The
    format is sniffed from the content, not the extension. Raises ReportError
    for anything that is not one, or whose rows cannot be read.
    """
    try:
        with open(path, encoding="utf-8-sig", newline="") as fh:
            text = fh.read()
    except OSError as exc:
        raise ReportError(f"cannot be read: {exc.strerror or exc}", subject=path) from None
    first = text.split("\n", 1)[0].strip()
    modified = datetime.fromtimestamp(os.stat(path).st_mtime, UTC)
    if first.lower().startswith(SHOTPUT.lower()):
        parsed = _parse_shotput_txt(text, modified.astimezone().date())
    elif first.startswith("Group,") and ",Path," in first:
        parsed = _parse_shotput_csv(text)
    elif _OFFSHOOT_HEADER.match(first):
        parsed = _parse_offshoot(text)
    else:
        raise ReportError("is not a transfer report (ShotPut Pro .txt/.csv, OffShoot .txt)", subject=path)
    if not parsed.items:
        raise ReportError("lists no files", subject=path)
    return TransferReport(
        path=path,
        tool=parsed.tool,
        app_version=parsed.version,
        destinations=parsed.destinations,
        items=parsed.items,
        unsupported_labels=parsed.unsupported,
        modified=modified,
        date_source=parsed.date_source,
        explicit_destinations=parsed.explicit_destinations,
    )


def group_jobs(paths: "Iterable[str]") -> "list[list[str]]":
    """
    The reports split into jobs, in the order given: reports in one folder with
    one name are one job's (ShotPut's `<job>.txt` and `<job>.csv`), every other
    report a job of its own.
    """
    jobs: dict[tuple[str, str], list[str]] = {}
    seen: set[str] = set()
    for path in paths:
        real = os.path.realpath(path)
        if real in seen:
            continue
        seen.add(real)
        stem = os.path.splitext(real)[0]
        jobs.setdefault((os.path.dirname(stem), os.path.basename(stem)), []).append(path)
    return list(jobs.values())


def load_job(paths: "list[str]") -> TransferReport:
    """
    One job's account from its report, or from both reports of a ShotPut job:
    ShotPut writes a .txt and/or a .csv per job, and each holds facts the other
    lacks (the .txt names the destination roots and the app version, the .csv
    has exact dates), so given both they are merged. Two reports that are not
    both ShotPut's, or that describe different files or digests, are a
    ReportError - a manifest must not be built from two accounts that disagree -
    as are more than two.
    """
    reports = [parse_report(path) for path in paths]
    if len(reports) == 1:
        return reports[0]
    if len(reports) > 2:  # noqa: PLR2004 - a job has at most its two reports
        raise ReportError("pass one report, or both reports (.txt and .csv) of one ShotPut Pro job")
    report, companion = reports
    if {report.tool, companion.tool} != {SHOTPUT}:
        raise ReportError(f"and '{companion.name}' are not both ShotPut Pro reports of one job", subject=report.name)
    return _merge_shotput_pair(report, companion)


def _merge_shotput_pair(report: TransferReport, companion: TransferReport) -> TransferReport:
    """One account of the job from its two reports: per field, the more exact source wins."""

    def facts(r: TransferReport) -> "list[tuple[str, dict[str, str]]]":
        return sorted((e.path, e.digests) for item in r.items for e in (item.source, *item.destinations))

    if facts(report) != facts(companion):
        raise ReportError(f"and '{companion.name}' do not describe the same files and digests", subject=report.name)
    by_path = {e.path: e for item in companion.items for e in (item.source, *item.destinations)}

    def better(mine: "datetime | None", theirs: "datetime | None") -> "datetime | None":
        # An exact (aware) date beats a printed (naive) one, which beats none.
        def rank(value: "datetime | None") -> int:
            return 0 if value is None else 1 if value.tzinfo is None else 2

        return theirs if rank(theirs) > rank(mine) else mine

    def merged(e: ReportEntry) -> ReportEntry:
        o = by_path[e.path]
        return ReportEntry(e.path, e.digests, better(e.modified, o.modified), better(e.created, o.created))

    roots = report if report.explicit_destinations else companion
    return TransferReport(
        path=report.path,
        tool=SHOTPUT,
        app_version=report.app_version or companion.app_version,
        destinations=roots.destinations,
        items=[ReportItem(merged(i.source), [merged(d) for d in i.destinations]) for i in report.items],
        unsupported_labels=list(dict.fromkeys([*report.unsupported_labels, *companion.unsupported_labels])),
        modified=max(report.modified, companion.modified),
        # The .csv's exact dates, when it is one of the two, carry the pair.
        date_source=DATES_FROM_REPORT
        if DATES_FROM_REPORT in (report.date_source, companion.date_source)
        else report.date_source,
        explicit_destinations=roots.explicit_destinations,
        companion=companion.path,
    )


def locate_root(report: TransferReport) -> TransferReport:
    """
    The report read against the directory it describes, found beside it: the
    report's folder has a sibling named as one of the report's destinations
    (ShotPut's `<job>_Reports`, OffShoot's `Transfer_Logs`, both written beside
    the destination) - or, when a multi-root-source job copied several folders
    into one destination alongside `<job>_Reports`, its parent holds those
    folders.
    """
    folders = list(dict.fromkeys(os.path.dirname(os.path.abspath(p)) for p in (report.path, report.companion) if p))
    names: list[str] = []
    found: list[tuple[int, str]] = []
    for index in range(len(report.destinations)):
        base = _destination_base(report, index)
        name = os.path.basename(base)
        if name not in names:
            names.append(name)
        children = {
            os.path.relpath(os.path.normpath(item.destinations[index].path), base).split(os.sep, 1)[0]
            for item in report.items
            if len(item.destinations) > index
            and _is_within(os.path.normpath(item.destinations[index].path), base)
            and os.path.normpath(item.destinations[index].path) != base
        }
        for folder in folders:
            parent = os.path.dirname(folder)
            sibling = os.path.join(parent, name)
            is_parent = os.path.basename(parent) == name or any(
                os.path.isdir(os.path.join(parent, c)) for c in children if c != os.path.basename(folder)
            )
            candidate = sibling if os.path.isdir(sibling) else parent if is_parent else None
            if candidate is not None:
                if candidate == base:
                    return retarget(report, candidate, index)
                found.append((index, candidate))
    if found:
        index, candidate = found[0]
        return retarget(report, candidate, index)
    if not names:
        raise ReportError("names no destination", subject=report.name)
    raise ReportError(
        f"has no sibling named {' or '.join(repr(n) for n in names)}",
        subject=folders[0],
        hint="Pass --root with the directory the report describes.",
        code=ExitCode.ERROR,
    )


def retarget(report: TransferReport, root: str, index: int = 0) -> TransferReport:
    """
    The report read against `root`, the directory standing in for its
    destination number `index` + 1 (Destination 1 by default) - the copy beside
    the report, or one named with --root. Each item keeps that destination's
    entry, re-rooted onto `root` with its path below the destination root
    unchanged; the other destinations are dropped (their rows carry the same
    digests).
    """
    root = os.path.normpath(os.path.abspath(root))
    if len(report.destinations) <= index:
        raise ReportError("names no destination", subject=report.name)
    base = _destination_base(report, index)
    items: list[ReportItem] = []
    for item in report.items:
        if len(item.destinations) <= index:
            continue
        entry = item.destinations[index]
        path = os.path.normpath(entry.path)
        if not _is_within(path, base):
            raise ReportError(f"lists '{entry.path}' outside its destination '{base}'", subject=report.name)
        moved = replace(entry, path=os.path.normpath(os.path.join(root, os.path.relpath(path, base))))
        items.append(ReportItem(item.source, [moved]))
    return replace(
        report,
        destinations=[root],
        items=items,
        explicit_destinations=True,
    )


def _destination_base(report: TransferReport, index: int) -> str:
    """
    The root of destination `index` as the report gives it - except that a
    one-file .csv job's inferred destination is the copied file itself (see
    _shotput_csv_destinations), whose directory is the root.
    """
    base = os.path.normpath(report.destinations[index])
    paths = [os.path.normpath(item.destinations[index].path) for item in report.items if len(item.destinations) > index]
    if not report.explicit_destinations and paths == [base]:
        return os.path.dirname(base)
    return base


def _is_within(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip(os.sep) + os.sep)


def _shotput_csv_destinations(items: "list[ReportItem]") -> "list[str]":
    """
    The root of destination N is the common path prefix of every group's
    destination-N path. A job copying one file yields that file, which the CLI
    maps to its directory.
    """
    roots: list[str] = []
    for index in range(max((len(item.destinations) for item in items), default=0)):
        paths = [os.path.normpath(item.destinations[index].path) for item in items if len(item.destinations) > index]
        root = os.path.commonpath(paths)
        if root not in roots:
            roots.append(root)
    return roots


def _iso_cell(value: "str | None") -> "datetime | None":
    """An ISO-8601 cell as an aware datetime, else None."""
    try:
        return datetime.fromisoformat((value or "").strip())
    except ValueError:
        return None


def _parse_shotput_csv(text: str) -> _Parsed:
    """
    Rows of one Group are one item: the first row is the source, the following
    rows its destinations in order. Checksum columns are the headers naming a
    checksum type; the others are clip metadata.
    """
    reader = csv.DictReader(text.splitlines())
    labels = [h for h in (reader.fieldnames or []) if _is_shotput_checksum(h)]
    unsupported: list[str] = []
    groups: dict[str, list[ReportEntry]] = {}
    for row in reader:
        entry_path = (row.get("Path") or "").strip()
        if not entry_path:
            continue
        digests = _digests(entry_path, ((label, row.get(label) or "") for label in labels), unsupported)
        entry = ReportEntry(
            entry_path, digests, _iso_cell(row.get("Date Modified")), _iso_cell(row.get("Date Created"))
        )
        groups.setdefault(row.get("Group") or "", []).append(entry)
    items = [ReportItem(rows[0], rows[1:]) for rows in groups.values()]
    return _Parsed(
        SHOTPUT,
        None,
        _shotput_csv_destinations(items),
        items,
        unsupported,
        date_source=DATES_FROM_REPORT,
        explicit_destinations=False,
    )


def _parse_shotput_txt(text: str, report_date: "date") -> _Parsed:
    """
    Tab-indented blocks: an unindented absolute path opens an entry, depth-1
    `Key: value` lines describe the source, `Destination N: <path>` opens a
    destination whose depth-2 lines describe the copy. The header gives the app
    version; the `Details for root source` summary (one per root source) names
    every destination root.

    Dates are printed in the reporting machine's locale, so they are read only
    once the day/month order is settled (see _date_order) - `report_date`, the
    report file's own date, is one of the two facts that can settle it.
    """
    version: str | None = None
    unsupported: list[str] = []
    root_destinations: dict[int, list[str]] = {}
    date_hints: list[str] = []
    entries: list[_TxtEntry] = []
    current: _TxtEntry | None = None

    for raw in text.splitlines():
        depth = len(raw) - len(raw.lstrip("\t"))
        line = raw.strip()
        if not line:
            continue
        if depth == _TXT_ENTRY_DEPTH:
            current = _TxtEntry(_TxtSide(line)) if _TXT_ENTRY.match(line) else None
            if current is not None:
                entries.append(current)
            continue
        key, sep, value = line.partition(":")
        if not sep:
            continue
        key, value = key.strip(), value.strip()
        destination = _TXT_DESTINATION.match(line)
        if current is None:
            if key == "App Version":
                version = value
            elif key in _TXT_DATE_HINT_KEYS:
                date_hints.append(value)
            elif destination:  # the root-source summary's destination roots
                root_destinations.setdefault(int(destination.group(1)), []).append(
                    os.path.normpath(destination.group(2).strip())
                )
            continue
        current.add(depth, key, value, destination.group(2).strip() if destination else None)

    destinations = list(dict.fromkeys(os.path.commonpath(roots) for roots in root_destinations.values()))
    printed = [v for e in entries for side in e.sides for v in side.dates.values()]
    day_first = _date_order(date_hints, printed, report_date)
    items = [e.item(unsupported, day_first) for e in entries]
    read = [d for item in items for e in (item.source, *item.destinations) for d in (e.modified, e.created)]
    if not printed:
        date_source = DATES_FROM_DISK_NONE
    elif day_first is None or read.count(None) > 0:
        date_source = DATES_FROM_DISK_AMBIGUOUS
    else:
        date_source = DATES_FROM_REPORT
    return _Parsed(SHOTPUT, version, destinations, items, unsupported, date_source)


# Tab depths of the .txt layout: entry path, its source facts, a destination's facts.
_TXT_ENTRY_DEPTH, _TXT_SOURCE_DEPTH, _TXT_DESTINATION_DEPTH = 0, 1, 2


@dataclass
class _TxtSide:
    """
    One side of a .txt entry (the source, or one destination) under assembly.
    """

    path: str
    pairs: "list[tuple[str, str]]" = field(default_factory=list)  # (label, digest) lines
    dates: "dict[str, str]" = field(default_factory=dict)  # Modified/Created as printed

    def entry(self, unsupported: "list[str]", day_first: "bool | None") -> ReportEntry:
        modified, created = (self._date(self.dates.get(key), day_first) for key in _TXT_DATE_KEYS)
        return ReportEntry(self.path, _digests(self.path, self.pairs, unsupported), modified, created)

    @staticmethod
    def _date(text: "str | None", day_first: "bool | None") -> "datetime | None":
        if text is None or day_first is None:
            return None
        return parse_local_datetime(text, day_first)


@dataclass
class _TxtEntry:
    """
    One .txt entry under assembly: its source side and its destination sides.
    """

    source: _TxtSide
    destinations: "list[_TxtSide]" = field(default_factory=list)

    @property
    def sides(self) -> "list[_TxtSide]":
        return [self.source, *self.destinations]

    def add(self, depth: int, key: str, value: str, destination: "str | None") -> None:
        """One indented `Key: value` line of the entry (a `Destination N:` line opens a destination)."""
        if depth == _TXT_SOURCE_DEPTH and destination is not None:
            self.destinations.append(_TxtSide(destination))
        elif key in _TXT_METADATA_KEYS:
            if key in _TXT_DATE_KEYS:
                self.sides[-1 if depth >= _TXT_DESTINATION_DEPTH else 0].dates[key] = value
        elif not _is_shotput_checksum(key):
            pass
        elif depth == _TXT_SOURCE_DEPTH:
            self.source.pairs.append((key, value))
        elif depth >= _TXT_DESTINATION_DEPTH and self.destinations:
            self.destinations[-1].pairs.append((key, value))

    def item(self, unsupported: "list[str]", day_first: "bool | None") -> ReportItem:
        return ReportItem(
            self.source.entry(unsupported, day_first), [d.entry(unsupported, day_first) for d in self.destinations]
        )


def _parse_offshoot(text: str) -> _Parsed:
    """
    Header `Key: value` lines give the version (first line), the one Source and
    Destination root and the `Hash type` naming the per-file `Hash:` line; each
    "#N: name" block of the "-- Transferred files --" section carries a
    destination-relative `Path:`, that primary digest and any further `<label>:
    <digest>` line (e.g. an extra `md5:`). A job with several destinations
    writes one log per destination.
    """
    lines = text.splitlines()
    match = _OFFSHOOT_HEADER.match(lines[0].strip())
    version = match.group(1) if match else None
    source = destination = hash_type = None
    unsupported: list[str] = []
    items: list[ReportItem] = []
    section: str | None = None
    block: list[tuple[str, str]] | None = None

    def flush() -> None:
        if block is None or section != "Transferred files":
            return
        pairs = dict(block)
        rel = pairs.get("Path", "").strip()
        if not rel or destination is None:
            raise ReportError("OffShoot log lists a file without a path or destination")
        labelled = [(hash_type or "Hash", pairs["Hash"])] if "Hash" in pairs else []
        labelled += [(k, v) for k, v in block if k not in ("Path", "Size", "Status", "Hash")]
        digests = _digests(rel, labelled, unsupported)
        source_entry = ReportEntry(os.path.join(source, rel) if source else rel, digests)
        items.append(ReportItem(source_entry, [ReportEntry(os.path.join(destination, rel), digests)]))

    for raw in lines[1:]:
        line = raw.strip()
        heading = _OFFSHOOT_SECTION.match(line)
        if heading:
            flush()
            block = None
            section = heading.group(1)
            continue
        if _OFFSHOOT_FILE.match(line):
            flush()
            block = []
            continue
        key, sep, value = line.partition(":")
        if not sep:
            continue
        key, value = key.strip(), value.strip()
        if block is not None:
            block.append((key, value))
        elif key == "Source":
            source = os.path.normpath(value)
        elif key == "Destination":
            destination = os.path.normpath(value)
        elif key == "Hash type":
            hash_type = value
    flush()
    return _Parsed(OFFSHOOT, version, [destination] if destination else [], items, unsupported)


# -----------------------------------------------------------------------------
# Resolution against a directory on disk
# -----------------------------------------------------------------------------


@dataclass
class ResolvedRoot:
    """
    A report's entries under one directory, checked against disk. `files` are
    complete records: root-relative posix path spelled as found on disk, exact
    size from disk, the report's dates (disk's where it has none), and one hash
    entry per canonical format the report carries, stamped with the report's
    hashdate.
    """

    root: str
    files: "list[MediaRecord]"
    directories: "list[str]"  # rel paths of the report's directory rows (optional in ShotPutPro)
    # (rel path, reason) - OS metadata the suite never records, and rows the
    # exclude patterns match
    skipped: "list[tuple[str, str]]"
    missing: "list[str]"  # rel paths of files the report lists that are not on disk
    # rel paths of directories the report lists that are not on disk
    missing_directories: "list[str]"
    absent_empty_directories: "list[str]"
    formats: "list[str]"  # the canonical digest formats every file carries, report order
    date_source: str  # the report's (see TransferReport.date_source)
    # the gitignore-syntax patterns whose rows were left out, disclosed in the manifest
    exclude_patterns: "list[str]" = field(default_factory=list)

    @property
    def absent(self) -> "list[tuple[str, str]]":
        """
        Every listed path absent from disk that makes the root unusable, as (rel
        path, 'file' | 'directory'). Absent empty directories are not among
        them.
        """
        absent = [(rel, "directory") for rel in self.missing_directories] + [(rel, "file") for rel in self.missing]
        return sorted(absent, key=lambda a: sort_key(a[0], is_dir=a[1] == "directory"))


def resolve_root(report: TransferReport, root: str, exclude_patterns: "Sequence[str]" = ()) -> ResolvedRoot:
    """
    Collect every destination entry and check it against disk: regular files are
    kept with their stat (exact size and mtime), OS metadata is skipped, absent
    paths are reported as missing. A path whose Unicode normalization form
    differs on disk is adopted in the on-disk spelling. Raises ReportError when
    the files do not all carry the same digest formats.

    A row `exclude_patterns` (gitignore syntax, root-relative) matches - or
    whose parent directory it matches, as for a seal's walk - is skipped as
    excluded, present or not: it is left out of the manifest, not missing from
    disk. An absent row is a directory when the report lists rows beneath it.

    Nothing beyond the report's own rows is looked for: the manifest attests to
    what the report lists, and a walk of the destination could pick up content
    added since. That is why `directories` is only the report's directory rows.
    """
    root = os.path.normpath(os.path.abspath(root))
    patterns = list(dict.fromkeys(exclude_patterns))
    spec = exclude_spec(patterns)
    files: list[MediaRecord] = []
    directories: list[str] = []
    skipped: list[tuple[str, str]] = []
    missing: list[str] = []
    missing_directories: list[str] = []
    absent_empty_directories: list[str] = []
    seen: set[str] = set()
    by_path = {os.path.normpath(e.path): e for item in report.items for e in item.destinations}
    listed = sorted(by_path)

    for item in report.items:
        for entry in item.destinations:
            abs_path = os.path.normpath(entry.path)
            if abs_path in seen:
                continue
            seen.add(abs_path)
            if abs_path == root:
                continue
            exists = os.path.lexists(abs_path)
            if not exists and (variant := normalization_variant_on_disk(abs_path)) is not None:
                abs_path, exists = variant, True
            rel = relative_posix(abs_path, root)
            is_dir = os.path.isdir(abs_path) if exists else bool(_rows_beneath(abs_path, listed))
            if is_excluded(spec, rel, is_dir=is_dir):
                skipped.append((rel, "excluded"))
                continue
            if not exists:
                if _holds_no_file(abs_path, listed, by_path):
                    absent_empty_directories.append(rel)
                elif is_dir:
                    missing_directories.append(rel)
                else:
                    missing.append(rel)
                continue
            if is_dir:
                directories.append(rel)
            elif is_os_junk(os.path.basename(abs_path)):
                skipped.append((rel, "OS metadata"))
            else:
                stat_result = os.stat(abs_path, follow_symlinks=False)
                disk_created, disk_modified = file_dates(stat_result)
                hashed = [HashEntry(fmt, digest, hashdate=report.hashdate) for fmt, digest in entry.digests.items()]
                files.append(
                    MediaRecord(
                        path=rel,
                        size=stat_result.st_size,
                        creation_date=_iso_or_none(entry.created) or disk_created,
                        last_modification_date=_iso_or_none(entry.modified) or disk_modified,
                        entries=hashed,
                    )
                )

    files.sort(key=lambda f: sort_key(f.path))
    directories.sort(key=lambda d: sort_key(d, is_dir=True))
    skipped.sort(key=lambda s: sort_key(s[0]))
    missing.sort(key=sort_key)
    missing_directories.sort(key=lambda d: sort_key(d, is_dir=True))
    absent_empty_directories.sort(key=lambda d: sort_key(d, is_dir=True))

    formats = list(files[0].digests) if files else []
    for f in files:
        if set(f.digests) != set(formats):
            raise ReportError(f"lacks {', '.join(formats)} (inconsistent checksum columns)", subject=f.path)
    return ResolvedRoot(
        root,
        files,
        directories,
        skipped,
        missing,
        missing_directories,
        absent_empty_directories,
        formats,
        report.date_source,
        patterns,
    )


def _holds_no_file(path: str, listed: "list[str]", by_path: "dict[str, ReportEntry]") -> bool:
    """
    Whether the report shows `path` to hold no file: every row at or below it
    that has no row beneath it - `path` itself when it is such a row - carries
    only its formats' digests of no input. ShotPut's folder digest is the ASC
    content hash of the folder's children, so an empty folder's is that of
    nothing, and a folder of empty folders lists them beneath it. `listed` is
    every destination path, sorted; `by_path` their entries.
    """
    below = _rows_beneath(path, listed)
    subtree = [path, *below]
    leaves = [p for p in subtree if not any(q.startswith(p + os.sep) for q in below)]
    return all(
        bool(by_path[leaf].digests) and all(_is_empty_digest(f, d) for f, d in by_path[leaf].digests.items())
        for leaf in leaves
    )


def _rows_beneath(path: str, listed: "list[str]") -> "list[str]":
    """The paths in `listed` (sorted) strictly below `path`."""
    prefix = path + os.sep
    start = bisect.bisect_left(listed, prefix)
    below = []
    for other in listed[start:]:
        if not other.startswith(prefix):
            break
        below.append(other)
    return below


def _is_empty_digest(fmt: str, digest: str) -> bool:
    """Whether `digest` is `fmt`'s digest of no input (hex case-insensitively, C4 exactly)."""
    algo = ALGORITHMS[fmt]
    empty = algo.factory().hexdigest()
    return digest.lower() == empty if algo.hex_encoded else digest == empty


# -----------------------------------------------------------------------------
# Writing a manifest from a resolved report
# -----------------------------------------------------------------------------
# The records come from the report (digests, dates) and disk (exact size, dates
# the report lacks); every field the report did not supply verbatim is disclosed
# in the manifest's free text.


def manifest_provenance(report: TransferReport, resolved: ResolvedRoot, *, creation_date: bool = False) -> str:
    """
    The manifest's account of where its facts came from: every field the report
    did not supply verbatim, then the patterns of any rows left out (seal's
    own `excluded:` clause).
    """
    disclosures = {"lastmodificationdate": resolved.date_source}
    if creation_date:
        disclosures["creationdate"] = resolved.date_source
    disclosures["size"] = "from disk at refactor time"
    return "; ".join(filter(None, [report.provenance(disclosures), exclusion_note(resolved.exclude_patterns)]))


def _require_files(resolved: ResolvedRoot) -> None:
    """Refuse a root under which the report lists no file."""
    if not resolved.files:
        raise ReportError(f"the report lists no files under '{resolved.root}'", code=ExitCode.ERROR)


def write_ascmhl_history(report: TransferReport, resolved: ResolvedRoot, *, on_line: "OnLine | None" = None) -> "Path":
    """
    Write an ASC MHL history from the report in the resolved root. The
    provenance is disclosed in creatorinfo's <comment>.
    """
    _require_files(resolved)
    if not resolved.formats:
        raise ReportError(f"the report carries no checksum an ASC MHL can record ({', '.join(sorted(ASC_FORMATS))})")
    return initiate_from_records(
        resolved.root,
        resolved.files,
        algorithms=resolved.formats,
        comment=manifest_provenance(report, resolved, creation_date=True),
        on_line=on_line,
    )


def write_classic_mhl(
    report: TransferReport,
    resolved: ResolvedRoot,
    *,
    output_dir: "str | None" = None,
    on_line: "OnLine | None" = None,
    on_warning: "OnLine | None" = None,
) -> SealResult:
    """
    Write a classic MHL of the resolved root from the report, its provenance in
    <log>. Digests a classic MHL cannot record are dropped, one `on_warning`
    line each.
    """
    _require_files(resolved)
    representable = [fmt for fmt in resolved.formats if ALGORITHMS[fmt].classic_representable]
    if on_warning is not None:
        for fmt in resolved.formats:
            if fmt not in representable:
                on_warning(f"[WARNING] {fmt} digests cannot be recorded in a classic MHL; ignored")
    if not representable:
        raise ReportError(
            "the report carries no checksum a classic MHL can record (md5, sha1, xxh64)",
            hint="mhl refactor asc records xxh3, xxh128 and c4 in an ASC MHL.",
        )
    records = [replace(f, entries=[e for e in f.entries if e.fmt in representable]) for f in resolved.files]
    return seal_classic_records(
        resolved.root, records, log=manifest_provenance(report, resolved), output_dir=output_dir, on_line=on_line
    )


# -----------------------------------------------------------------------------
# Report dates
# -----------------------------------------------------------------------------

# A locale-formatted date with an optional time: three numeric date fields (the
# year the 4-digit one, first or last), then HH:MM[:SS] with an optional AM/PM
# (12-hour locales; the separator may be a narrow no-break space).
_YEAR_DIGITS = 4
_LOCAL_DATETIME = re.compile(
    r"^(\d{1,4})[./-](\d{1,2})[./-](\d{1,4})(?:,?\s+(\d{1,2}):(\d{2})(?::(\d{2}))?\s*([AaPp]\.?[Mm]\.?)?)?$"
)


def parse_local_datetime(text: str, day_first: bool) -> "datetime | None":
    """
    A locale-formatted date[, time] as a naive datetime, reading the two
    non-year fields as day/month (`day_first`) or month/day; None when the text
    is not a date or the fields make no valid one.
    """
    match = _LOCAL_DATETIME.match(text.strip())
    if match is None:
        return None
    first, second, third = (int(match.group(i)) for i in (1, 2, 3))
    if len(match.group(1)) == _YEAR_DIGITS:  # year first: always year-month-day
        year, month, day = first, second, third
    else:
        year = third
        day, month = (first, second) if day_first else (second, first)
    hour, minute, seconds = (int(match.group(i) or 0) for i in (4, 5, 6))
    meridiem = match.group(7)
    if meridiem:
        hour = hour % 12 + (12 if meridiem[0] in "pP" else 0)
    try:
        # Naive on purpose: the report prints the reporting machine's local time
        # with no zone, and the manifest passes it on as such.
        return datetime(year, month, day, hour, minute, seconds)  # noqa: DTZ001
    except ValueError:
        return None


def _date_order(hints: "list[str]", printed: "list[str]", report_date: "date") -> "bool | None":
    """
    Whether a .txt's locale prints the day before the month - what its printed
    dates need before they can be read. Two facts settle it: any printed date
    that reads under one order only (a day above 12), or a header date (`hints`:
    Replication Start/Finish Date) that reads as `report_date` - the report
    file's own date - under one order only, ShotPut writing the report as the
    transfer ends. None when neither does: the dates then have to come from
    disk, disclosed.
    """
    orders = (True, False)
    for text in (*hints, *printed):
        valid = [order for order in orders if parse_local_datetime(text, order) is not None]
        if len(valid) == 1:
            return valid[0]
    for hint in hints:
        matching = [
            o for o in orders if (value := parse_local_datetime(hint, o)) is not None and value.date() == report_date
        ]
        if len(matching) == 1:
            return matching[0]
    return None


def _iso_or_none(value: "datetime | None") -> "str | None":
    """
    A report date as the manifest writes it: ISO-8601 with seconds, the offset
    when the report had one.
    """
    return None if value is None else value.isoformat(timespec="seconds")
