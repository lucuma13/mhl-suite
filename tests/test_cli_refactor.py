"""
`mhl refactor asc|classic`: turn offload tools' transfer reports into MHLs.

TestRefactorContract runs what both dialects share (locating the directory, the
provenance text, the refusals) against both; the other classes pin what each
writes.
"""

import hashlib
import shlex
import shutil
from types import SimpleNamespace

import pytest
import xxhash
from lxml import etree

from mhl_suite import hashing
from tests.helpers import (
    REPORT_CREATED,
    REPORT_MODIFIED,
    make_offshoot_report,
    make_shotput_report,
    make_tree,
    terminal,
)

# (tool, report suffix) pairs `report_job` can render; the ShotPut ones take
# several destinations, an OffShoot log describes exactly one. "shotput-files"
# is the ShotPut layout without its opt-in root/folder rows.
REPORT_FORMATS = [
    ("shotput", "txt"),
    ("shotput", "csv"),
    ("shotput-files", "txt"),
    ("shotput-files", "csv"),
    ("offshoot", "txt"),
]


def report_job(
    tmp_path,
    rel_paths=("Clips/a.mov", "Clips/empty/", "b.txt"),
    fmt=("shotput", "csv"),
    labels=("MD5",),
    destinations=1,
    beside=0,
):
    """
    A copied tree at tmp_path/copy (and copy2...; or at the tmp_path-relative
    dirs `destinations` names) plus a transfer report of the job in the format
    `fmt`, in a `<dest>_Reports` folder beside destination `beside`, where the
    offload tools put it. A trailing slash marks a directory: ShotPut gives it a
    row of its own (with a folder digest), OffShoot names directories only
    inside file paths.
    """
    tool, suffix = fmt
    src = tmp_path / "card"
    if isinstance(destinations, int):
        destinations = ["copy" if n == 1 else f"copy{n}" for n in range(1, destinations + 1)]
    dests = [tmp_path / d for d in destinations]
    reports = dests[beside].parent / f"{dests[beside].name}_Reports"
    reports.mkdir(parents=True, exist_ok=True)
    for dest in dests:
        make_tree(
            dest, {rel.rstrip("/"): None if rel.endswith("/") else f"data of {rel}".encode() for rel in rel_paths}
        )
    files = [r for r in rel_paths if not r.endswith("/")]
    if tool == "offshoot":
        assert len(dests) == 1
        report = make_offshoot_report(
            reports / f"job.{suffix}", src, dests[0], files, hash_type=labels[0], extra_labels=labels[1:]
        )
    else:
        report = make_shotput_report(
            reports / f"job.{suffix}",
            src,
            dests,
            [r.rstrip("/") for r in rel_paths],
            labels=labels,
            folder_rows=tool == "shotput",
        )
    return dests, report


def _find(parent, path) -> etree._Element:
    element = parent.find(path)
    assert element is not None, path
    return element


def _job(tmp_path, **kwargs):
    """
    report_job with xxHash64 digests (a format both dialects record), for a
    single destination.
    """
    (dest,), report = report_job(tmp_path, labels=kwargs.pop("labels", ("xxHash64",)), **kwargs)
    return dest, report


@pytest.fixture(params=["classic", "asc"])
def dialect(request, mhl):
    """
    One dialect of `mhl refactor` plus where it writes and how its manifest
    carries the provenance text.
    """
    if request.param == "classic":
        return SimpleNamespace(
            refactor=lambda *argv: mhl(["refactor", "classic", *argv]),
            records_directories=False,
            manifests=lambda dest: sorted(dest.glob("*.mhl")),
            provenance=lambda manifest: etree.parse(str(manifest)).findtext(".//log") or "",
        )
    return SimpleNamespace(
        refactor=lambda *argv: mhl(["refactor", "asc", *argv]),
        records_directories=True,
        manifests=lambda dest: sorted((dest / "ascmhl").glob("*.mhl")),
        provenance=lambda manifest: etree.parse(str(manifest)).findtext(".//{urn:ASC:MHL:v2.0}comment") or "",
    )


class TestRefactorContract:
    def test_single_file_job_writes_into_the_files_directory(self, dialect, tmp_path):
        """
        A .csv of a one-file job names that file as the destination; the
        manifest goes beside it.
        """
        (dest,), report = report_job(tmp_path, rel_paths=("a.mov",), fmt=("shotput-files", "csv"))
        rc, _, err = dialect.refactor(report)
        assert (rc, err) == (0, "")
        assert len(dialect.manifests(dest)) == 1

    @pytest.mark.parametrize(
        ("fmt", "name", "dates"),
        [
            (("shotput", "csv"), "ShotPutPro report job.csv", "from the report"),
            (("shotput", "txt"), "ShotPutPro 2026.3.1 report job.txt", "from the report"),
            (
                ("offshoot", "txt"),
                "OffShoot 26.2.2 (2045) report job.txt",
                "from disk at refactor time (the report has no per-file dates)",
            ),
        ],
    )
    def test_provenance_names_the_report_and_discloses_what_it_lacked(self, dialect, tmp_path, fmt, name, dates):
        (dest,), report = report_job(tmp_path, fmt=fmt)
        assert dialect.refactor(report)[0] == 0
        provenance = dialect.provenance(dialect.manifests(dest)[0])
        assert (
            f"digests refactored from {name}; lastmodificationdate {dates}; " in provenance
        )  # after <log>'s seal context
        assert "; size from disk at refactor time; " in provenance
        assert provenance.endswith("hashdate is the report's modification time")

    def test_a_jobs_two_reports_are_used_together(self, dialect, tmp_path):
        """Given both the .txt and the .csv: the manifest names both and carries the .csv's exact dates."""
        (dest,), txt = report_job(tmp_path, fmt=("shotput", "txt"))
        _, csv = report_job(tmp_path, fmt=("shotput", "csv"))
        assert dialect.refactor(txt, csv)[0] == 0
        provenance = dialect.provenance(dialect.manifests(dest)[0])
        assert "reports job.txt and job.csv; lastmodificationdate from the report; " in provenance

    def test_no_media_is_read(self, dialect, tmp_path, monkeypatch):
        (dest,), report = report_job(tmp_path)
        real = hashing.get_hashes

        def guard(path, *args, **kwargs):
            if not str(path).endswith(".mhl"):  # an ASC MHL history hashes only the manifest itself, for the chain
                pytest.fail(f"media was hashed: {path}")
            return real(path, *args, **kwargs)

        monkeypatch.setattr(hashing, "get_hashes", guard)
        assert dialect.refactor(report)[0] == 0
        assert len(dialect.manifests(dest)) == 1

    def test_verbose_lists_directories_and_junk_then_files(self, dialect, tmp_path):
        (_dest,), report = report_job(tmp_path, rel_paths=("Clips/a.mov", "Clips/empty/", "b.txt", ".DS_Store"))
        rc, out, _ = dialect.refactor("-v", report)
        assert rc == 0
        lines = out.splitlines()
        assert lines[:3] == [
            "[SKIP] Clips (directory)",
            terminal("[SKIP] Clips/empty (directory)"),
            "[SKIP] .DS_Store (OS metadata)",
        ]
        assert [line.split("  ")[0] for line in lines[3:5]] in (
            [terminal("[OK] Clips/a.mov"), "[OK] b.txt"],
            [terminal("[NEW] Clips/a.mov"), "[NEW] b.txt"],
        )
        assert lines[5].startswith("Created ")

    def test_a_job_of_directories_only_is_an_error(self, dialect, tmp_path):
        (dest,), report = report_job(tmp_path, rel_paths=("empty/",))
        rc, _, err = dialect.refactor(report)
        assert rc == 1
        assert "lists no files under" in err
        assert dialect.manifests(dest) == []

    def test_inconsistent_checksum_columns_are_an_error(self, dialect, tmp_path):
        (dest,), report = report_job(tmp_path, labels=("MD5", "xxHash64"))
        report.write_text(report.read_text().replace(xxhash.xxh64(b"data of b.txt").hexdigest(), ""))
        rc, _, err = dialect.refactor(report)
        assert rc == 2
        assert "inconsistent checksum columns" in err
        assert dialect.manifests(dest) == []

    def test_manifest_goes_into_the_destination_beside_the_report(self, dialect, tmp_path):
        """
        The report names two destinations; only the one beside it is written to,
        and it is where the report says.
        """
        (dest1, dest2), report = report_job(tmp_path, destinations=("A/copy", "B/copy"), beside=1)
        rc, _, err = dialect.refactor(report)
        assert (rc, err) == (0, "")
        assert dialect.manifests(dest1) == []
        assert len(dialect.manifests(dest2)) == 1

    @pytest.mark.parametrize("fmt", REPORT_FORMATS)
    def test_report_moved_with_its_media_finds_it_beside_itself(self, dialect, tmp_path, fmt):
        """
        The report's folder and the copy moved together: the copy beside the
        report is read.
        """
        dests, report = report_job(tmp_path, fmt=fmt, destinations=1 + (fmt[0] != "offshoot"))
        shuttle = tmp_path / "shuttle"
        shutil.move(report.parent, shuttle / report.parent.name)
        shutil.move(dests[0], shuttle / "copy")
        rc, _, err = dialect.refactor(shuttle / report.parent.name / report.name)
        assert (rc, err) == (0, "")
        assert len(dialect.manifests(shuttle / "copy")) == 1
        assert all(dialect.manifests(dest) == [] for dest in dests[1:])

    @pytest.mark.parametrize("suffix", ["txt", "csv"])
    def test_absent_empty_folder_does_not_stop_the_manifest(self, dialect, tmp_path, suffix):
        """
        An empty folder the report lists but the disk lacks, or one holding only
        empty folders: the manifest records files only, so it is still written.
        A classic MHL could never have named them ([SKIP] under -v); an ASC MHL
        of the transfer would have, so the ASC MHL refactor warns.
        """
        rel_paths = ("Clips/a.mov", "Clips/empty/", "General/Sony/Planning/", "b.txt")
        (dest,), report = report_job(tmp_path, rel_paths=rel_paths, fmt=("shotput", suffix))
        (dest / "Clips" / "empty").rmdir()
        shutil.rmtree(dest / "General")
        rc, out, err = dialect.refactor("-v", report)
        absent = [terminal(rel) for rel in ("Clips/empty", "General", "General/Sony", "General/Sony/Planning")]
        assert rc == 0
        assert len(dialect.manifests(dest)) == 1
        if dialect.records_directories:
            assert err.splitlines() == [f"[WARNING] {len(absent)} missing empty directories: {', '.join(absent)}"]
            assert "not on disk" not in out
        else:
            assert err == ""
            assert sorted(line for line in out.splitlines() if "not on disk" in line) == [
                f"[SKIP] {rel} (empty directory, not on disk)" for rel in absent
            ]

    def test_single_absent_empty_folder_uses_singular_noun(self, dialect, tmp_path):
        (dest,), report = report_job(tmp_path, rel_paths=("Clips/a.mov", "Clips/empty/"))
        (dest / "Clips" / "empty").rmdir()
        rc, _, err = dialect.refactor(report)
        assert rc == 0
        if dialect.records_directories:
            assert err.splitlines() == [terminal("[WARNING] 1 missing empty directory: Clips/empty")]
        else:
            assert err == ""

    def test_multi_root_source_shotput_txt_resolves_parent_destination(self, dialect, tmp_path):
        """
        When ShotPut Pro offloads multiple root sources from a volume (e.g.
        SONY/ and XDROOT/ from /Volumes/Untitled) into one destination its .txt
        has one `Details for root source:` block per root source and
        `Untitled_Reports/` sits inside A005/ beside them.
        """
        card = tmp_path / "Untitled"
        dest1 = tmp_path / "backup" / "A005"
        dest2 = tmp_path / "master" / "A005"
        shuttle = tmp_path / "shuttle" / "A005"
        make_tree(shuttle / "XDROOT", {"Clip/a.mov": b"clip-data"})
        r_sony = make_shotput_report(
            tmp_path / "sony.txt",
            card / "SONY",
            [dest1 / "SONY", dest2 / "SONY"],
            ["PRO/LUT"],
            labels=("xxHash64",),
        )
        r_xdroot = make_shotput_report(
            tmp_path / "xdroot.txt",
            card / "XDROOT",
            [dest1 / "XDROOT", dest2 / "XDROOT"],
            ["Clip/a.mov"],
            labels=("xxHash64",),
            digests={"Clip/a.mov": {"xxHash64": xxhash.xxh64(b"clip-data").hexdigest()}},
        )
        second_part = (
            "Details for root source: XDROOT" + r_xdroot.read_text().split("Details for root source: XDROOT", 1)[1]
        )
        reports_dir = shuttle / "Untitled_Reports"
        reports_dir.mkdir(parents=True)
        report = reports_dir / "Untitled.txt"
        report.write_text(r_sony.read_text() + "\n" + second_part)

        rc, _out, err = dialect.refactor(report)
        assert rc == 0
        assert len(dialect.manifests(shuttle)) == 1
        if dialect.records_directories:
            assert err.splitlines() == [terminal("[WARNING] 3 missing empty directories: SONY, SONY/PRO, SONY/PRO/LUT")]
        else:
            assert err == ""

    def test_missing_file_or_directory_writes_nothing_and_exits_10(self, dialect, tmp_path):
        """
        A listed folder absent with the files it held: each is named for what it
        is, on stderr.
        """
        (dest,), report = report_job(tmp_path, rel_paths=("Clips/a.mov", "b.txt", "c.txt"))
        (dest / "b.txt").unlink()
        shutil.rmtree(dest / "Clips")
        rc, out, err = dialect.refactor(report)
        assert (rc, out) == (10, "")
        assert err.splitlines() == [
            "[ERROR] missing directory: Clips",
            terminal("[ERROR] missing file: Clips/a.mov"),
            "[ERROR] missing file: b.txt",
        ]
        assert dialect.manifests(dest) == []

    def test_unsupported_checksum_is_warned_and_the_rest_used(self, dialect, tmp_path):
        (dest,), report = report_job(tmp_path, labels=("SHA-2 256", "MD5"))
        rc, _, err = dialect.refactor(report)
        assert rc == 0
        assert err == "[WARNING] SHA-2 256 digests cannot be recorded in an MHL; ignored\n"
        assert len(dialect.manifests(dest)) == 1

    def test_only_unsupported_checksums_is_an_error(self, dialect, tmp_path):
        (dest,), report = report_job(tmp_path, labels=("SHA-2 256",))
        rc, _, err = dialect.refactor(report)
        assert rc == 2
        assert "no checksum a" in err  # "...a classic MHL can record" / "...an ASC MHL can record"
        assert dialect.manifests(dest) == []

    def test_not_a_report(self, dialect, tmp_path):
        other = tmp_path / "notes.txt"
        other.write_text("hello\n")
        rc, _, err = dialect.refactor(other)
        assert rc == 2
        assert "not a transfer report" in err

    def test_each_job_gets_its_own_manifest(self, dialect, tmp_path):
        """
        Reports of several jobs: one manifest per job, a ShotPut .txt and .csv
        of one job read together.
        """
        (dest1,), txt = report_job(tmp_path / "one", fmt=("shotput", "txt"))
        _, csv = report_job(tmp_path / "one", fmt=("shotput", "csv"))
        (dest2,), log = report_job(tmp_path / "two", fmt=("offshoot", "txt"))
        rc, _, err = dialect.refactor(txt, log, csv)
        assert (rc, err) == (0, "")
        (manifest1,) = dialect.manifests(dest1)
        assert "reports job.txt and job.csv; " in dialect.provenance(manifest1)
        assert len(dialect.manifests(dest2)) == 1

    def test_a_failed_job_does_not_stop_the_others(self, dialect, tmp_path):
        """The exit code is the first non-zero one."""
        (dest1,), report1 = report_job(tmp_path / "one")
        (dest2,), report2 = report_job(tmp_path / "two")
        (dest3,), report3 = report_job(tmp_path / "three")
        (dest1 / "b.txt").unlink()
        report3.write_text("hello\n")
        rc, _, err = dialect.refactor(report1, report2, report3)
        assert rc == 10
        assert err.splitlines() == [
            "[ERROR] missing file: b.txt",
            f"Error: '{report3}' is not a transfer report (ShotPut Pro .txt/.csv, OffShoot .txt)",
        ]
        assert (dialect.manifests(dest1), len(dialect.manifests(dest2)), dialect.manifests(dest3)) == ([], 1, [])

    def test_root_is_refused_for_several_jobs(self, dialect, tmp_path):
        (dest1,), report1 = report_job(tmp_path / "one")
        _, report2 = report_job(tmp_path / "two")
        rc, _, err = dialect.refactor("--root", dest1, report1, report2)
        assert rc == 2
        assert "--root names the directory of one job" in err
        assert dialect.manifests(dest1) == []

    def test_a_report_named_twice_is_one_job(self, dialect, tmp_path):
        (dest,), report = report_job(tmp_path)
        rc, _, err = dialect.refactor(report, report)
        assert (rc, err) == (0, "")
        assert len(dialect.manifests(dest)) == 1


class TestRefactorDialect:
    def test_asc_initiates_an_asc_history(self, mhl, tmp_path):
        (dest,), report = report_job(tmp_path)
        rc, _, err = mhl(["refactor", "asc", report])
        assert (rc, err) == (0, "")
        assert len(list((dest / "ascmhl").glob("*.mhl"))) == 1
        assert not list(dest.glob("*.mhl"))

    def test_classic_writes_a_classic_mhl(self, mhl, tmp_path):
        (dest,), report = report_job(tmp_path)
        rc, _, err = mhl(["refactor", "classic", report])
        assert (rc, err) == (0, "")
        assert len(list(dest.glob("*.mhl"))) == 1
        assert not (dest / "ascmhl").exists()

    def test_no_dialect_is_asc(self, mhl, tmp_path):
        (dest,), report = report_job(tmp_path)
        rc, _, err = mhl(["refactor", report])
        assert (rc, err) == (0, "")
        assert len(list((dest / "ascmhl").glob("*.mhl"))) == 1
        assert not list(dest.glob("*.mhl"))

    @pytest.mark.parametrize("option", ["-o", "-e"])
    def test_output_dir_and_excludes_are_classic_only(self, mhl, tmp_path, option):
        (dest,), report = report_job(tmp_path)
        rc, _, err = mhl(["refactor", "asc", option, dest, report])
        assert rc == 2
        assert f"unrecognized arguments: {option}" in err
        assert not (dest / "ascmhl").exists()


class TestRefactorClassic:
    """
    What `refactor classic` writes: a classic manifest from the report's
    digests.
    """

    @pytest.mark.parametrize("fmt", REPORT_FORMATS)
    def test_manifest_verifies_and_validates(self, mhl, tmp_path, fmt):
        (dest,), report = report_job(tmp_path, fmt=fmt, labels=("MD5", "xxHash64"))
        assert mhl(["refactor", "classic", report])[0] == 0
        manifest = next(dest.glob("*.mhl"))
        tree = etree.parse(str(manifest))
        assert [e.text for e in tree.iter("file")] == ["Clips/a.mov", "b.txt"]
        assert [e.text for e in tree.iter("size")] == [str(len(b"data of Clips/a.mov")), str(len(b"data of b.txt"))]
        assert tree.findtext(".//hash/md5") == hashlib.md5(b"data of Clips/a.mov").hexdigest()
        assert tree.findtext(".//hash/xxhash64be") == xxhash.xxh64(b"data of Clips/a.mov").hexdigest()
        expected_dates = {
            ("shotput", "csv"): REPORT_MODIFIED,
            ("shotput", "txt"): REPORT_MODIFIED[:17] + "00",
            ("shotput-files", "csv"): REPORT_MODIFIED,
            ("shotput-files", "txt"): REPORT_MODIFIED[:17] + "00",
        }
        if fmt in expected_dates:
            assert tree.findtext(".//hash/lastmodificationdate") == expected_dates[fmt]
        assert mhl(["verify", "-a", "all", manifest])[0] == 0
        assert mhl(["xsd", manifest])[0] == 0

    def test_asc_only_checksum_is_warned_and_the_rest_used(self, mhl, tmp_path):
        (dest,), report = report_job(tmp_path, labels=("xxHash128", "MD5"))
        rc, _, err = mhl(["refactor", "classic", report])
        assert rc == 0
        assert err == "[WARNING] xxh128 digests cannot be recorded in a classic MHL; ignored\n"
        assert etree.parse(str(next(dest.glob("*.mhl")))).find(".//hash/xxh128") is None

    def test_no_classic_checksum_points_to_the_asc_refactor(self, mhl, tmp_path):
        (dest,), report = report_job(tmp_path, labels=("xxHash128",))
        rc, _, err = mhl(["refactor", "classic", report])
        assert rc == 2
        assert err.endswith(
            "Error: the report carries no checksum a classic MHL can record (md5, sha1, xxh64)\n"
            "  mhl refactor asc records xxh3, xxh128 and c4 in an ASC MHL.\n"
        )
        assert list(dest.glob("*.mhl")) == []
        assert not (dest / "ascmhl").exists()

    def test_output_dir_must_be_an_ancestor(self, mhl, tmp_path):
        (_dest,), report = report_job(tmp_path)
        rc, _, err = mhl(["refactor", "classic", "-o", tmp_path, report])
        assert (rc, err) == (0, "")
        manifest = next(tmp_path.glob("*.mhl"))
        assert [e.text for e in etree.parse(str(manifest)).iter("file")] == ["copy/Clips/a.mov", "copy/b.txt"]
        assert mhl(["verify", manifest])[0] == 0
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        assert mhl(["refactor", "classic", "-o", elsewhere, report])[0] == 2

    def test_empty_file_is_refused(self, mhl, tmp_path):
        """
        The classic XSD's <size> is a positiveInteger. Removing the file is no
        remedy - the report lists it, so it would read as missing - which leaves
        excluding it.
        """
        (dest,), report = report_job(tmp_path)
        (dest / "b.txt").write_bytes(b"")
        rc, _, err = mhl(["refactor", "classic", report])
        assert rc == 2
        assert err.splitlines()[-2:] == [
            "Error: 'b.txt' is empty and cannot be sealed",
            "  Exclude them with: -e /b.txt",
        ]
        assert list(dest.glob("*.mhl")) == []

    def test_following_the_exclude_hint_writes_a_schema_valid_manifest(self, mhl, tmp_path):
        """
        The excluded row is left out, the patterns disclosed in <log> as a
        seal's are, and `diff` given the same patterns finds no difference.
        """
        (dest,), report = report_job(tmp_path)
        (dest / "b.txt").write_bytes(b"")
        flags = shlex.split(mhl(["refactor", "classic", report])[2].splitlines()[-1].split("Exclude them with: ", 1)[1])
        rc, out, err = mhl(["refactor", "classic", "-v", *flags, report])
        assert (rc, err) == (0, "")
        assert "[SKIP] b.txt (excluded)" in out
        manifest = next(dest.glob("*.mhl"))
        tree = etree.parse(str(manifest))
        assert [e.text for e in tree.iter("file")] == ["Clips/a.mov"]
        assert (tree.findtext(".//log") or "").endswith("; excluded: /b.txt")
        assert mhl(["xsd", manifest])[0] == 0
        assert mhl(["verify", manifest])[0] == 0
        rc, _, err = mhl(["diff", "-v", manifest])
        assert (rc, "[WARNING] unknown file: b.txt" in err) == (21, True)
        assert mhl(["diff", *flags, manifest])[0] == 0

    def test_excluded_rows_are_neither_recorded_nor_missing(self, mhl, tmp_path):
        """A directory pattern leaves out the rows beneath it, present on disk or not."""
        (dest,), report = report_job(tmp_path)
        shutil.rmtree(dest / "Clips")
        assert mhl(["refactor", "classic", report])[0] == 10
        rc, _, err = mhl(["refactor", "classic", "-e", "Clips/", report])
        assert (rc, err) == (0, "")
        assert [e.text for e in etree.parse(str(next(dest.glob("*.mhl")))).iter("file")] == ["b.txt"]


class TestRefactorAscmhl:
    """
    What `refactor` writes by default: generation 0001 of an ASC MHL history
    from the report's digests.
    """

    NS = "{urn:ASC:MHL:v2.0}"

    @pytest.mark.parametrize("fmt", REPORT_FORMATS)
    def test_generation_checks_out_by_real_hashing(self, mhl, tmp_path, fmt):
        rel_paths = ("Clips/a.mov", "Clips/empty/", "b.txt") if fmt[0] == "shotput" else ("Clips/a.mov", "b.txt")
        dest, report = _job(tmp_path, rel_paths=rel_paths, fmt=fmt, labels=("MD5", "xxHash64"))
        assert mhl(["refactor", "asc", report])[0] == 0
        assert mhl(["xsd", next((dest / "ascmhl").glob("*.mhl"))])[0] == 0
        rc, out, _ = mhl(["generate", "-v", "-a", "md5", dest])
        assert rc == 0, out
        assert mhl(["verify", "-a", "xxh64", dest])[0] == 0

    def test_manifest_content(self, mhl, tmp_path):
        dest, report = _job(tmp_path)
        assert mhl(["refactor", "asc", report])[0] == 0
        tree = etree.parse(str(next((dest / "ascmhl").glob("*.mhl"))))
        assert tree.findtext(f".//{self.NS}process") == "transfer"
        hashes = tree.findall(f".//{self.NS}hash")
        assert [h.findtext(f"{self.NS}path") for h in hashes] == ["Clips/a.mov", "b.txt"]
        path = _find(hashes[0], f"{self.NS}path")
        assert path.get("size") == str(len(b"data of Clips/a.mov"))
        assert (path.get("lastmodificationdate"), path.get("creationdate")) == (REPORT_MODIFIED, REPORT_CREATED)
        digest = _find(hashes[0], f"{self.NS}xxh64")
        assert (digest.text, digest.get("action")) == (xxhash.xxh64(b"data of Clips/a.mov").hexdigest(), "original")
        assert digest.get("hashdate") is not None
        assert "Thumbs.db" in [p.text for p in tree.findall(f".//{self.NS}pattern")]

    @pytest.mark.parametrize("fmt", REPORT_FORMATS)
    def test_only_what_the_report_lists_is_recorded(self, mhl, tmp_path, fmt):
        """
        The generation attests to the report.
        """
        dest, report = _job(tmp_path, fmt=fmt)
        (dest / "added-later.txt").write_bytes(b"x")
        assert mhl(["refactor", "asc", report])[0] == 0
        tree = etree.parse(str(next((dest / "ascmhl").glob("*.mhl"))))
        assert [h.findtext(f"{self.NS}path") for h in tree.findall(f".//{self.NS}hash")] == ["Clips/a.mov", "b.txt"]
        assert tree.findall(f".//{self.NS}directoryhash") == []
        assert tree.find(f".//{self.NS}roothash") is None

    def test_existing_history_is_refused(self, mhl, tmp_path):
        dest, report = _job(tmp_path)
        assert mhl(["refactor", "asc", report])[0] == 0
        rc, _, err = mhl(["refactor", "asc", report])
        assert rc == 2
        assert "already has an ASC MHL history" in err
        assert len(list((dest / "ascmhl").glob("*.mhl"))) == 1
