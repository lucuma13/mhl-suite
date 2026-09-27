"""
What simple-mhl and advanced-mhl share at the terminal, run against both tools.
"""

import shutil
from types import SimpleNamespace

import pytest
import xxhash
from lxml import etree

from mhl_suite import hashing

from .helpers import make_offshoot_report, make_shotput_report, make_tree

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
    offload tools put it. A trailing slash marks a directory: ShotPut gives it
    a row of its own (with a folder digest), OffShoot names directories only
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


@pytest.fixture(params=["simple-mhl", "advanced-mhl"])
def tool(request, mhl_cli, ascmhl_cli):
    """One of the two CLIs plus where it writes and how its manifest carries the provenance text."""
    if request.param == "simple-mhl":
        return SimpleNamespace(
            run=mhl_cli,
            write_verb="seal",
            records_directories=False,
            manifests=lambda dest: sorted(dest.glob("*.mhl")),
            provenance=lambda manifest: etree.parse(str(manifest)).findtext(".//log") or "",
        )
    return SimpleNamespace(
        run=ascmhl_cli,
        write_verb="generate",
        records_directories=True,
        manifests=lambda dest: sorted((dest / "ascmhl").glob("*.mhl")),
        provenance=lambda manifest: etree.parse(str(manifest)).findtext(".//{urn:ASC:MHL:v2.0}comment") or "",
    )


class TestBareDispatch:
    """The bare-invocation rule (cli._common.dispatch_bare_argument)."""

    def test_leading_global_flag_is_transparent(self, tool, tmp_path):
        """`tool -v <dir>` dispatches like `tool <dir> -v`."""
        root = tmp_path / "card"
        make_tree(root, {"a.txt": b"x"})
        rc, out, _ = tool.run(["-v", root])
        assert rc == 0
        assert len(tool.manifests(root)) == 1
        assert "a.txt" in out

    def test_bare_file_that_is_no_manifest_is_invalid_choice(self, tool, tmp_path):
        """
        Only a directory or a .mhl is inferred; anything else reaches argparse
        as an unknown verb.
        """
        plain = tmp_path / "plain_text_file.txt"
        plain.write_text("data")
        rc, _, err = tool.run([plain])
        assert rc == 2
        assert "invalid choice" in err

    def test_explicit_verb_is_not_intercepted(self, tool, tmp_path):
        """
        A recognised verb first is passed through untouched, even when what
        follows looks dispatchable.
        """
        root = tmp_path / "card"
        make_tree(root, {"a.txt": b"x"})
        rc, _, err = tool.run(["xsd-schema-check", root])
        assert rc == 2
        assert "is a directory" in err  # xsd-schema-check's own argument check ran, not seal/generate


class TestAlgorithmHelpHint:
    """
    `verb -h <algo>` might slip for `verb -a <algo>` ('-h' for "hash") and the
    mistake would otherwise silently print help and ignore the rest.
    """

    def test_hint_points_to_algorithm_flag_then_shows_help(self, tool, tmp_path):
        rc, out, err = tool.run([tool.write_verb, "-h", "md5", tmp_path])
        assert rc == 2
        assert "Did you mean '-a md5' (-a / --algorithm)?" in err
        assert "--algorithm" in out  # the verb's normal help still prints

    def test_bare_help_is_unchanged(self, tool):
        rc, _, err = tool.run([tool.write_verb, "-h"])
        assert rc == 0
        assert "Did you mean" not in err

    def test_verb_without_dash_a_gets_no_hint(self, tool):
        """
        A name after -h only means -a where -a exists; xsd-schema-check takes
        none.
        """
        rc, _, err = tool.run(["xsd-schema-check", "-h", "md5"])
        assert rc == 0
        assert "Did you mean" not in err


class TestRefactorContract:
    def test_single_file_job_writes_into_the_files_directory(self, tool, tmp_path):
        """A .csv of a one-file job names that file as the destination; the manifest goes beside it."""
        (dest,), report = report_job(tmp_path, rel_paths=("a.mov",), fmt=("shotput-files", "csv"))
        rc, _, err = tool.run(["refactor", report])
        assert (rc, err) == (0, "")
        assert len(tool.manifests(dest)) == 1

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
    def test_provenance_names_the_report_and_discloses_what_it_lacked(self, tool, tmp_path, fmt, name, dates):
        (dest,), report = report_job(tmp_path, fmt=fmt)
        assert tool.run(["refactor", report])[0] == 0
        provenance = tool.provenance(tool.manifests(dest)[0])
        assert (
            f"digests refactored from {name}; lastmodificationdate {dates}; " in provenance
        )  # after <log>'s seal context
        assert "; size from disk at refactor time; " in provenance
        assert provenance.endswith("hashdate is the report's modification time")

    def test_a_jobs_two_reports_are_used_together(self, tool, tmp_path):
        """Given both the .txt and the .csv: the manifest names both and carries the .csv's exact dates."""
        (dest,), txt = report_job(tmp_path, fmt=("shotput", "txt"))
        _, csv = report_job(tmp_path, fmt=("shotput", "csv"))
        assert tool.run(["refactor", txt, csv])[0] == 0
        provenance = tool.provenance(tool.manifests(dest)[0])
        assert "reports job.txt and job.csv; lastmodificationdate from the report; " in provenance

    def test_no_media_is_read(self, tool, tmp_path, monkeypatch):
        (dest,), report = report_job(tmp_path)
        real = hashing.get_hashes

        def guard(path, *args, **kwargs):
            if not str(path).endswith(".mhl"):  # advanced-mhl hashes only the manifest itself, for the chain
                pytest.fail(f"media was hashed: {path}")
            return real(path, *args, **kwargs)

        monkeypatch.setattr(hashing, "get_hashes", guard)
        assert tool.run(["refactor", report])[0] == 0
        assert len(tool.manifests(dest)) == 1

    def test_verbose_lists_directories_and_junk_then_files(self, tool, tmp_path):
        (_dest,), report = report_job(tmp_path, rel_paths=("Clips/a.mov", "Clips/empty/", "b.txt", ".DS_Store"))
        rc, out, _ = tool.run(["refactor", "-v", report])
        assert rc == 0
        lines = out.splitlines()
        assert lines[:3] == [
            "[SKIP] Clips (directory)",
            "[SKIP] Clips/empty (directory)",
            "[SKIP] .DS_Store (OS metadata)",
        ]
        assert [line.split("  ")[0] for line in lines[3:5]] in (
            ["[OK] Clips/a.mov", "[OK] b.txt"],
            ["[NEW] Clips/a.mov", "[NEW] b.txt"],
        )
        assert lines[5].startswith("Created ")

    def test_a_job_of_directories_only_is_an_error(self, tool, tmp_path):
        (dest,), report = report_job(tmp_path, rel_paths=("empty/",))
        rc, _, err = tool.run(["refactor", report])
        assert rc == 1
        assert "lists no files under" in err
        assert tool.manifests(dest) == []

    def test_inconsistent_checksum_columns_are_an_error(self, tool, tmp_path):
        (dest,), report = report_job(tmp_path, labels=("MD5", "xxHash64"))
        report.write_text(report.read_text().replace(xxhash.xxh64(b"data of b.txt").hexdigest(), ""))
        rc, _, err = tool.run(["refactor", report])
        assert rc == 2
        assert "inconsistent checksum columns" in err
        assert tool.manifests(dest) == []

    def test_manifest_goes_into_the_destination_beside_the_report(self, tool, tmp_path):
        """
        The report names two destinations; only the one beside it is written
        to, and it is where the report says.
        """
        (dest1, dest2), report = report_job(tmp_path, destinations=("A/copy", "B/copy"), beside=1)
        rc, _, err = tool.run(["refactor", report])
        assert (rc, err) == (0, "")
        assert tool.manifests(dest1) == []
        assert len(tool.manifests(dest2)) == 1

    @pytest.mark.parametrize("fmt", REPORT_FORMATS)
    def test_report_moved_with_its_media_finds_it_beside_itself(self, tool, tmp_path, fmt):
        """
        The report's folder and the copy moved together: the copy beside the
        report is read.
        """
        dests, report = report_job(tmp_path, fmt=fmt, destinations=1 + (fmt[0] != "offshoot"))
        shuttle = tmp_path / "shuttle"
        shutil.move(report.parent, shuttle / report.parent.name)
        shutil.move(dests[0], shuttle / "copy")
        rc, _, err = tool.run(["refactor", shuttle / report.parent.name / report.name])
        assert (rc, err) == (0, "")
        assert len(tool.manifests(shuttle / "copy")) == 1
        assert all(tool.manifests(dest) == [] for dest in dests[1:])

    @pytest.mark.parametrize("suffix", ["txt", "csv"])
    def test_absent_empty_folder_does_not_stop_the_manifest(self, tool, tmp_path, suffix):
        """
        An empty folder the report lists but the disk lacks, or one holding only
        empty folders: the manifest records files only, so it is still written.
        A classic MHL could never have named them ([SKIP] under -v); an ASC MHL
        of the transfer would have, so advanced-mhl warns.
        """
        rel_paths = ("Clips/a.mov", "Clips/empty/", "General/Sony/Planning/", "b.txt")
        (dest,), report = report_job(tmp_path, rel_paths=rel_paths, fmt=("shotput", suffix))
        (dest / "Clips" / "empty").rmdir()
        shutil.rmtree(dest / "General")
        rc, out, err = tool.run(["refactor", "-v", report])
        absent = ["Clips/empty", "General", "General/Sony", "General/Sony/Planning"]
        assert rc == 0
        assert len(tool.manifests(dest)) == 1
        if tool.records_directories:
            assert sorted(err.splitlines()) == [f"[WARNING] missing directory: {rel}" for rel in absent]
            assert "not on disk" not in out
        else:
            assert err == ""
            assert sorted(line for line in out.splitlines() if "not on disk" in line) == [
                f"[SKIP] {rel} (empty directory, not on disk)" for rel in absent
            ]

    def test_missing_file_or_directory_writes_nothing_and_exits_10(self, tool, tmp_path):
        """
        A listed folder absent with the files it held: each is named for what it
        is.
        """
        (dest,), report = report_job(tmp_path, rel_paths=("Clips/a.mov", "b.txt", "c.txt"))
        (dest / "b.txt").unlink()
        shutil.rmtree(dest / "Clips")
        rc, out, _ = tool.run(["refactor", report])
        assert rc == 10
        assert out.splitlines() == [
            "[ERROR] missing directory: Clips",
            "[ERROR] missing file: Clips/a.mov",
            "[ERROR] missing file: b.txt",
        ]
        assert tool.manifests(dest) == []

    def test_unsupported_checksum_is_warned_and_the_rest_used(self, tool, tmp_path):
        (dest,), report = report_job(tmp_path, labels=("SHA-2 256", "MD5"))
        rc, _, err = tool.run(["refactor", report])
        assert rc == 0
        assert err == "[WARNING] SHA-2 256 digests cannot be recorded in an MHL; ignored\n"
        assert len(tool.manifests(dest)) == 1

    def test_only_unsupported_checksums_is_an_error(self, tool, tmp_path):
        (dest,), report = report_job(tmp_path, labels=("SHA-2 256",))
        rc, _, err = tool.run(["refactor", report])
        assert rc == 2
        assert "no checksum a" in err  # "...a classic MHL can record" / "...an ASC MHL can record"
        assert tool.manifests(dest) == []

    def test_not_a_report(self, tool, tmp_path):
        other = tmp_path / "notes.txt"
        other.write_text("hello\n")
        rc, _, err = tool.run(["refactor", other])
        assert rc == 2
        assert "not a transfer report" in err
