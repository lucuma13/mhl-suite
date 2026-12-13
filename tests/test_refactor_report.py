"""
The refactor engine's input side: ShotPut Pro's two formats and OffShoot's log
parse to the same model, checksum labels map to the suite's algorithm names, and
resolution against disk keeps files, sets directories apart and reports what is
missing.
"""

import hashlib
import os
import unicodedata
from datetime import datetime
from pathlib import Path

import pytest
import xxhash

from mhl_suite.algorithms import asc_canonical_name
from mhl_suite.record import file_dates
from mhl_suite.refactor_report import (
    DATES_FROM_DISK_AMBIGUOUS,
    DATES_FROM_DISK_NONE,
    DATES_FROM_REPORT,
    ReportError,
    _is_within,
    group_jobs,
    load_job,
    parse_local_datetime,
    parse_report,
    resolve_root,
)
from tests.helpers import REPORT_CREATED, REPORT_MODIFIED, make_offshoot_report, make_shotput_report, make_tree

FIXTURES = Path(__file__).parent / "fixtures"


def _native(paths):
    """The fixtures' macOS paths as the platform spells them: the parser hands them to os.path."""
    return [os.path.normpath(p) for p in paths]


class TestParse:
    @pytest.mark.parametrize("suffix", ["txt", "csv"])
    def test_shotput_fixture(self, suffix):
        """
        The ShotPut fixture is the default layout (no root or folder rows - an
        opt-in setting) with every checksum type selected and two destinations.
        """
        report = parse_report(str(FIXTURES / f"shotputpro_report_example.{suffix}"))
        assert report.destinations == _native(["/Volumes/RAID/Transfer", "/Volumes/SHUTTLE/Transfer"])
        assert [i.source.path.rsplit("/", 1)[-1] for i in report.items] == [
            "Clip 2.mov",
            "Clip 2.xml",
            "Clip 1.mov",
            "Clip 1.xml",
        ]
        clip = report.items[-1]
        assert clip.source.path == "/Volumes/CARD_A001/Transfer/Clip 1.xml"
        assert [d.path for d in clip.destinations] == [
            "/Volumes/RAID/Transfer/Clip 1.xml",
            "/Volumes/SHUTTLE/Transfer/Clip 1.xml",
        ]
        assert clip.destinations[1].digests == clip.source.digests
        digests = clip.source.digests
        assert set(digests) == {"md5", "sha1", "xxh64", "xxh3", "xxh128", "c4"}
        assert digests["md5"] == "6d45e23ef0dec3a2fed19a83db3a3705"
        assert digests["xxh64"] == "258f79145e04b771"
        assert digests["c4"].startswith("c4")
        assert len(digests["c4"]) == 90
        assert (len(digests["xxh3"]), len(digests["xxh128"])) == (16, 32)
        media = report.items[0]
        assert set(media.source.digests) == set(media.destinations[0].digests) == set(digests)
        assert sorted(report.unsupported_labels) == ["CRC-32", "SHA-2 256", "SHA-2 512"]

    def test_txt_and_csv_agree(self):
        txt = parse_report(str(FIXTURES / "shotputpro_report_example.txt"))
        csv = parse_report(str(FIXTURES / "shotputpro_report_example.csv"))
        # Same paths and digests; the dates differ in form (see TestDates).
        assert [(e.path, e.digests) for i in txt.items for e in (i.source, *i.destinations)] == [
            (e.path, e.digests) for i in csv.items for e in (i.source, *i.destinations)
        ]
        assert txt.destinations == csv.destinations
        assert (txt.tool, csv.tool) == ("ShotPutPro", "ShotPutPro")
        assert (txt.app_version, csv.app_version) == ("2026.3.1", None)

    def test_offshoot_fixture(self):
        report = parse_report(str(FIXTURES / "offshoot_report_example.txt"))
        assert (report.tool, report.app_version) == ("OffShoot", "26.2.2 (2045)")
        assert report.destinations == _native(["/Volumes/RAID/Transfer"])
        assert _native(i.source.path for i in report.items) == _native(
            [
                "/Volumes/CARD_A001/Transfer/subfolder/Clip 2.mov",
                "/Volumes/CARD_A001/Transfer/subfolder/Clip 2.xml",
                "/Volumes/CARD_A001/Transfer/Clip 1.mov",
                "/Volumes/CARD_A001/Transfer/Clip 1.xml",
            ]
        )
        first = report.items[0]
        assert _native(d.path for d in first.destinations) == _native(["/Volumes/RAID/Transfer/subfolder/Clip 2.mov"])
        # `Hash:` is labelled by the header's `Hash type: XXH64BE`; the extra `md5:` line rides along.
        assert first.destinations[0].digests == {"xxh64": "2ca6c1a89b2fba1a", "md5": "231fac30f3857071ae4e3f2b00fff7f7"}
        assert report.unsupported_labels == []
        assert "OffShoot 26.2.2 (2045) report offshoot_report_example.txt" in report.provenance({})

    def test_offshoot_other_sections_are_ignored(self, tmp_path):
        src, dst = tmp_path / "card", tmp_path / "copy"
        make_tree(dst, {"a.bin": b"a"})
        report = make_offshoot_report(tmp_path / "log.txt", src, dst, ["a.bin"])
        report.write_text(report.read_text() + "\n-- Skipped files --\n#1: junk\nPath: junk.bin\nStatus: skipped\n")
        parsed = parse_report(str(report))
        assert [i.destinations[0].path for i in parsed.items] == [str(dst / "a.bin")]

    def test_provenance_names_the_report(self):
        report = parse_report(str(FIXTURES / "shotputpro_report_example.txt"))
        assert report.provenance({"size": "from disk"}) == (
            "digests refactored from ShotPutPro 2026.3.1 report shotputpro_report_example.txt; "
            "size from disk; hashdate is the report's modification time"
        )
        assert report.hashdate.startswith("2")

    def test_not_a_report(self, tmp_path):
        other = tmp_path / "notes.txt"
        other.write_text("just some notes\n")
        with pytest.raises(ReportError, match="not a transfer report"):
            parse_report(str(other))

    def test_a_report_without_rows(self, tmp_path):
        empty = tmp_path / "job.csv"
        empty.write_text("Group,Name,Path,Size,Date Created,Date Modified,Status,MD5,Reference File\n")
        with pytest.raises(ReportError, match="lists no files"):
            parse_report(str(empty))

    def test_csv_date_cell_that_is_not_iso_is_no_date(self, tmp_path):
        src, dst = tmp_path / "card", tmp_path / "copy"
        make_tree(dst, {"a.mov": b"a"})
        report = make_shotput_report(tmp_path / "job.csv", src, [dst], ["a.mov"])
        report.write_text(report.read_text().replace(REPORT_MODIFIED, "N/A"))
        assert parse_report(str(report)).items[-1].destinations[0].modified is None

    def test_offshoot_block_without_a_path_is_an_error(self, tmp_path):
        src, dst = tmp_path / "card", tmp_path / "copy"
        make_tree(dst, {"a.mov": b"a"})
        report = make_offshoot_report(tmp_path / "log.txt", src, dst, ["a.mov"])
        report.write_text(report.read_text().replace("Path: a.mov\n", ""))
        with pytest.raises(ReportError, match="without a path"):
            parse_report(str(report))

    def test_unreadable_report(self, tmp_path):
        with pytest.raises(ReportError, match="cannot be read"):
            parse_report(str(tmp_path / "absent.csv"))

    @pytest.mark.parametrize("suffix", ["txt", "csv"])
    def test_malformed_digest_is_an_error(self, tmp_path, suffix):
        src, dst = tmp_path / "card", tmp_path / "copy"
        make_tree(dst, {"a.bin": b"a"})
        report = make_shotput_report(
            tmp_path / f"r.{suffix}", src, [dst], ["a.bin"], digests={"a.bin": {"MD5": "not-a-digest"}}
        )
        with pytest.raises(ReportError, match="malformed MD5 digest"):
            parse_report(str(report))

    @pytest.mark.parametrize("suffix", ["txt", "csv"])
    def test_unsupported_labels_are_collected(self, tmp_path, suffix):
        src, dst = tmp_path / "card", tmp_path / "copy"
        make_tree(dst, {"a.bin": b"a"})
        report = make_shotput_report(tmp_path / f"r.{suffix}", src, [dst], ["a.bin"], labels=("SHA-2 256", "MD5"))
        parsed = parse_report(str(report))
        assert parsed.unsupported_labels == ["SHA-2 256"]
        assert list(parsed.items[-1].source.digests) == ["md5"]


class TestLabels:
    @pytest.mark.parametrize(
        ("label", "name"),
        [
            ("MD5", "md5"),
            ("SHA-1", "sha1"),
            ("xxHash64", "xxh64"),
            ("XXHash-64", "xxh64"),
            ("xxHash64BE", "xxh64"),
            ("XXH64BE", "xxh64"),
            ("XXHash3-64", "xxh3"),
            ("xxHash3", "xxh3"),
            ("XXHash-128", "xxh128"),
            ("C4", "c4"),
            ("xxHash3-64", "xxh3"),
            ("SHA-2 256", None),
            ("SHA-2 512", None),
            ("CRC-32", None),
        ],
    )
    def test_asc_canonical_name(self, label, name):
        assert asc_canonical_name(label) == name


class TestResolve:
    def test_offshoot_files_resolve_and_nothing_beyond_the_log_is_looked_for(self, tmp_path):
        """An OffShoot log names no folder as such; a folder holding no file is not reported at all."""
        src, dst = tmp_path / "card", tmp_path / "copy"
        make_tree(dst, {"Clips/a.mov": b"aaa", "Clips/empty": None, "b.txt": b"b", "added-later.txt": b"x"})
        report = make_offshoot_report(tmp_path / "log.txt", src, dst, ["Clips/a.mov", "b.txt"])
        resolved = resolve_root(parse_report(str(report)), str(dst))
        assert [f.path for f in resolved.files] == ["Clips/a.mov", "b.txt"]
        assert resolved.files[0].digests == {"xxh64": xxhash.xxh64(b"aaa").hexdigest()}
        assert (resolved.directories, resolved.missing, resolved.formats) == ([], [], ["xxh64"])

    def test_files_directories_and_junk(self, tmp_path):
        src, dst = tmp_path / "card", tmp_path / "copy"
        make_tree(dst, {"Clips/a.mov": b"aaa", "Clips/empty": None, "b.txt": b"b", ".DS_Store": b"junk"})
        (dst / "Clips" / "empty").mkdir(exist_ok=True)
        report = make_shotput_report(
            tmp_path / "r.csv", src, [dst], ["Clips/a.mov", "Clips/empty", "b.txt", ".DS_Store"]
        )
        resolved = resolve_root(parse_report(str(report)), str(dst))
        assert [f.path for f in resolved.files] == ["Clips/a.mov", "b.txt"]
        assert resolved.files[0].size == 3
        assert resolved.files[0].digests == {"md5": hashlib.md5(b"aaa").hexdigest()}
        assert resolved.directories == ["Clips", "Clips/empty"]
        assert resolved.skipped == [(".DS_Store", "OS metadata")]
        assert resolved.missing == []
        assert resolved.formats == ["md5"]

    def test_missing_files_are_listed(self, tmp_path):
        src, dst = tmp_path / "card", tmp_path / "copy"
        make_tree(dst, {"a.bin": b"a", "b.bin": b"b"})
        report = make_shotput_report(tmp_path / "r.txt", src, [dst], ["a.bin", "b.bin"])
        (dst / "b.bin").unlink()
        resolved = resolve_root(parse_report(str(report)), str(dst))
        assert [f.path for f in resolved.files] == ["a.bin"]
        assert resolved.missing == ["b.bin"]

    def test_normalization_variant_on_disk_is_adopted(self, tmp_path, monkeypatch):
        """
        A report spelling that exists on disk only in the other normalization
        form (observable on a sensitive filesystem - APFS resolves both, so
        the report's spelling is modelled as absent) is recorded as disk has it.
        """
        src, dst = tmp_path / "card", tmp_path / "copy"
        nfd = unicodedata.normalize("NFD", "rosé.mov")
        nfc = unicodedata.normalize("NFC", "rosé.mov")
        make_tree(dst, {nfd: b"r"})
        report = make_shotput_report(
            tmp_path / "r.csv", src, [dst], [nfc], digests={nfc: {"MD5": hashlib.md5(b"r").hexdigest()}}
        )
        real_lexists = os.path.lexists
        monkeypatch.setattr(os.path, "lexists", lambda p: p != str(dst / nfc) and real_lexists(p))
        resolved = resolve_root(parse_report(str(report)), str(dst))
        assert resolved.missing == []
        assert [f.path for f in resolved.files] == [nfd]

    def test_inconsistent_columns_are_an_error(self, tmp_path):
        src, dst = tmp_path / "card", tmp_path / "copy"
        make_tree(dst, {"a.bin": b"a", "b.bin": b"b"})
        report = make_shotput_report(
            tmp_path / "r.csv",
            src,
            [dst],
            ["a.bin", "b.bin"],
            labels=("MD5", "xxHash64"),
            digests={"b.bin": {"MD5": hashlib.md5(b"b").hexdigest(), "xxHash64": ""}},
        )
        with pytest.raises(ReportError, match="inconsistent checksum columns"):
            resolve_root(parse_report(str(report)), str(dst))

    @pytest.mark.parametrize(
        ("path", "root", "inside"),
        [
            ("/Volumes/A", "/Volumes/A", True),
            ("/Volumes/A/clip.mov", "/Volumes/A", True),
            ("/Volumes/AB/clip.mov", "/Volumes/A", False),
            ("/Volumes/A/clip.mov", "/", True),
            ("/", "/", True),
        ],
    )
    def test_destination_containment(self, path, root, inside):
        """
        A destination at the filesystem root contains every path, as any other
        root contains its own.
        """
        assert _is_within(os.path.normpath(path), os.path.normpath(root)) == inside


def disk_dates(path):
    """(modified, created) as the record carries them when taken from disk."""
    created, modified = file_dates(os.lstat(path))
    return modified, created


class TestDates:
    """
    A file's dates are the report's own, passed on as given: the .csv's exact
    ones verbatim, the .txt's at the minute it printed them once its locale's
    day/month order is settled from the header, disk's only when the report
    offers nothing usable - and ResolvedRoot.date_source says which.
    """

    @pytest.mark.parametrize(
        ("text", "day_first", "expected"),
        [
            ("15/09/2026, 19:33", True, "2026-09-15T19:33:00"),
            ("9/15/2026, 7:33 PM", False, "2026-09-15T19:33:00"),
            ("9/15/2026, 12:05 AM", False, "2026-09-15T00:05:00"),
            ("9/15/2026, 12:05\u202fPM", False, "2026-09-15T12:05:00"),  # narrow no-break space
            ("15.09.2026, 19:33:34", True, "2026-09-15T19:33:34"),
            ("2026-09-15 19:33", False, "2026-09-15T19:33:00"),
            ("18/09/2026", True, "2026-09-18T00:00:00"),
            ("15/09/2026, 19:33", False, None),  # month 15
            ("not a date", True, None),
        ],
    )
    def test_parse_local_datetime(self, text, day_first, expected):
        """Naive local-clock times, as the report prints them (no zone to attach)."""
        parsed = parse_local_datetime(text, day_first)
        assert (None if parsed is None else parsed.isoformat()) == expected

    def test_csv_dates_are_verbatim(self, tmp_path):
        src, dst = tmp_path / "card", tmp_path / "copy"
        make_tree(dst, {"a.mov": b"a"})
        report = make_shotput_report(tmp_path / "job.csv", src, [dst], ["a.mov"])
        resolved = resolve_root(parse_report(str(report)), str(dst))
        assert (resolved.files[0].last_modification_date, resolved.files[0].creation_date) == (
            REPORT_MODIFIED,
            REPORT_CREATED,
        )
        assert resolved.date_source == DATES_FROM_REPORT

    @pytest.mark.parametrize("day_first", [True, False])
    def test_txt_dates_are_read_in_the_locales_order(self, tmp_path, day_first):
        """
        `15/09/2026, 19:33` and `9/15/2026, 7:33 PM` (a day of 15 settles the
        order) land on the same minute.
        """
        src, dst = tmp_path / "card", tmp_path / "copy"
        make_tree(dst, {"a.mov": b"a"})
        report = make_shotput_report(tmp_path / "job.txt", src, [dst], ["a.mov"], day_first=day_first)
        resolved = resolve_root(parse_report(str(report)), str(dst))
        assert (resolved.files[0].last_modification_date, resolved.files[0].creation_date) == (
            "2026-09-15T19:33:00",
            "2026-09-15T14:29:00",
        )
        assert resolved.date_source == DATES_FROM_REPORT

    def test_header_date_settles_ambiguous_dates(self, tmp_path):
        """
        Every printed date reads both ways (5 Sep / 9 May), but the header's
        Replication Finish Date reads as the report file's own date under one
        order only - ShotPut writes the report as the transfer ends.
        """
        src, dst = tmp_path / "card", tmp_path / "copy"
        make_tree(dst, {"a.mov": b"a"})
        report = make_shotput_report(tmp_path / "job.txt", src, [dst], ["a.mov"])
        text = report.read_text().replace("15/09/2026", "05/09/2026")
        text = "\n".join(
            f"\t{line.strip().split(':')[0]}: 06/09/2026" if "Replication " in line and " Date:" in line else line
            for line in text.splitlines()
        )
        report.write_text(text)
        finished = datetime(2026, 9, 6, 12, 0).astimezone()  # 6 Sep - the day the report was written
        os.utime(report, (finished.timestamp(), finished.timestamp()))
        resolved = resolve_root(parse_report(str(report)), str(dst))
        assert resolved.files[0].last_modification_date == "2026-09-05T19:33:00"
        assert resolved.date_source == DATES_FROM_REPORT

    def test_txt_ambiguous_dates_fall_back_to_disk(self, tmp_path):
        """Every printed date reads both ways (5 Sep / 9 May) and there is no header date: the report does not say."""
        src, dst = tmp_path / "card", tmp_path / "copy"
        make_tree(dst, {"a.mov": b"a"})
        report = make_shotput_report(tmp_path / "job.txt", src, [dst], ["a.mov"], header_dates=False)
        report.write_text(report.read_text().replace("15/09/2026", "05/09/2026"))
        resolved = resolve_root(parse_report(str(report)), str(dst))
        assert (resolved.files[0].last_modification_date, resolved.files[0].creation_date) == disk_dates(dst / "a.mov")
        assert resolved.date_source == DATES_FROM_DISK_AMBIGUOUS

    def test_offshoot_has_no_dates(self, tmp_path):
        src, dst = tmp_path / "card", tmp_path / "copy"
        make_tree(dst, {"a.mov": b"a"})
        report = make_offshoot_report(tmp_path / "log.txt", src, dst, ["a.mov"])
        resolved = resolve_root(parse_report(str(report)), str(dst))
        assert (resolved.files[0].last_modification_date, resolved.files[0].creation_date) == disk_dates(dst / "a.mov")
        assert resolved.date_source == DATES_FROM_DISK_NONE


class TestGroupJobs:
    """
    group_jobs splits the reports passed to `refactor` into jobs: one folder and
    one name make one job.
    """

    def test_same_folder_same_name_is_one_job_in_the_order_given(self, tmp_path):
        paths = [str(tmp_path / n) for n in ("a.txt", "b.txt", "a.csv", "c/a.csv")]
        assert group_jobs(paths) == [[paths[0], paths[2]], [paths[1]], [paths[3]]]

    def test_a_path_named_twice_counts_once(self, tmp_path):
        (tmp_path / "a.txt").write_text("")
        assert group_jobs([str(tmp_path / "a.txt"), str(tmp_path / "." / "a.txt")]) == [[str(tmp_path / "a.txt")]]


class TestJob:
    """
    load_job builds one account of a job from its report - or from both of a
    ShotPut job's, given explicitly: the .txt names the roots and the version,
    the .csv has the exact dates, and a manifest built from both takes each
    fact from the report that has it exactly.
    """

    @pytest.mark.parametrize("first", ["txt", "csv"])
    def test_pair_merges_in_either_order(self, first):
        other = "csv" if first == "txt" else "txt"
        paths = [str(FIXTURES / f"shotputpro_report_example.{s}") for s in (first, other)]
        report = load_job(paths)
        assert report.name == f"shotputpro_report_example.{first} and shotputpro_report_example.{other}"
        assert report.app_version == "2026.3.1"  # the .txt's
        assert report.destinations == _native(["/Volumes/RAID/Transfer", "/Volumes/SHUTTLE/Transfer"])  # the .txt's
        entry = report.items[-1].destinations[0]
        assert entry.modified == datetime.fromisoformat("2026-09-15T19:33:34+01:00")  # the .csv's, exact
        assert "reports shotputpro_report_example" in report.provenance({})

    def test_a_lone_report_stands_alone(self, tmp_path):
        src, dst = tmp_path / "card", tmp_path / "copy"
        make_tree(dst, {"a.mov": b"a"})
        make_shotput_report(tmp_path / "job.txt", src, [dst], ["a.mov"])  # beside it, but not asked for
        report = load_job([str(make_shotput_report(tmp_path / "job.csv", src, [dst], ["a.mov"]))])
        assert (report.companion, report.name) == (None, "job.csv")
        assert report.explicit_destinations is False

    def test_two_reports_must_both_be_shotputs(self, tmp_path):
        src, dst = tmp_path / "card", tmp_path / "copy"
        make_tree(dst, {"a.mov": b"a"})
        csv = make_shotput_report(tmp_path / "job.csv", src, [dst], ["a.mov"])
        log = make_offshoot_report(tmp_path / "log.txt", src, dst, ["a.mov"])
        with pytest.raises(ReportError, match="not both ShotPut Pro reports"):
            load_job([str(csv), str(log)])

    def test_more_than_two_reports_are_refused(self, tmp_path):
        src, dst = tmp_path / "card", tmp_path / "copy"
        make_tree(dst, {"a.mov": b"a"})
        paths = [str(make_shotput_report(tmp_path / f"job{n}.csv", src, [dst], ["a.mov"])) for n in range(3)]
        with pytest.raises(ReportError, match="pass one report, or both"):
            load_job(paths)

    def test_two_reports_describing_other_digests_are_refused(self, tmp_path):
        src, dst = tmp_path / "card", tmp_path / "copy"
        make_tree(dst, {"a.mov": b"a"})
        txt = make_shotput_report(tmp_path / "job.txt", src, [dst], ["a.mov"], digests={"a.mov": {"MD5": "0" * 32}})
        csv = make_shotput_report(tmp_path / "job.csv", src, [dst], ["a.mov"])
        with pytest.raises(ReportError, match="do not describe the same files and digests"):
            load_job([str(txt), str(csv)])

    def test_the_merged_pair_yields_exact_dates_and_explicit_roots(self, tmp_path):
        src, dst = tmp_path / "card", tmp_path / "copy"
        make_tree(dst, {"a.mov": b"a"})
        txt = make_shotput_report(tmp_path / "job.txt", src, [dst], ["a.mov"], header_dates=False)
        csv = make_shotput_report(tmp_path / "job.csv", src, [dst], ["a.mov"])
        resolved = resolve_root(load_job([str(txt), str(csv)]), str(dst))
        assert (resolved.files[0].last_modification_date, resolved.files[0].creation_date) == (
            REPORT_MODIFIED,
            REPORT_CREATED,
        )
        assert resolved.date_source == DATES_FROM_REPORT
