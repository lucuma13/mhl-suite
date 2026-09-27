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
):
    """
    A copied tree at tmp_path/copy (and copy2...) plus a transfer report of the
    job in the format `fmt`. A trailing slash marks a directory: ShotPut gives
    it a row of its own (with a folder digest), OffShoot names directories only
    inside file paths.
    """
    tool, suffix = fmt
    src = tmp_path / "card"
    dests = [tmp_path / ("copy" if n == 1 else f"copy{n}") for n in range(1, destinations + 1)]
    for dest in dests:
        make_tree(
            dest, {rel.rstrip("/"): None if rel.endswith("/") else f"data of {rel}".encode() for rel in rel_paths}
        )
    files = [r for r in rel_paths if not r.endswith("/")]
    if tool == "offshoot":
        assert destinations == 1
        report = make_offshoot_report(
            tmp_path / f"job.{suffix}", src, dests[0], files, hash_type=labels[0], extra_labels=labels[1:]
        )
    else:
        report = make_shotput_report(
            tmp_path / f"job.{suffix}",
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
            manifests=lambda dest: sorted(dest.glob("*.mhl")),
            provenance=lambda manifest: etree.parse(str(manifest)).findtext(".//log") or "",
        )
    return SimpleNamespace(
        run=ascmhl_cli,
        write_verb="generate",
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

    def test_one_manifest_per_existing_destination(self, tool, tmp_path):
        (dest1, dest2), report = report_job(tmp_path, destinations=2)
        rc, _, err = tool.run(["refactor", report])
        assert (rc, err) == (0, "")
        assert len(tool.manifests(dest1)) == 1
        assert len(tool.manifests(dest2)) == 1

    def test_absent_destination_is_warned_about(self, tool, tmp_path):
        (dest1, dest2), report = report_job(tmp_path, destinations=2)
        shutil.rmtree(dest2)
        rc, _, err = tool.run(["refactor", report])
        assert rc == 0
        assert err == f"[WARNING] destination not found: {dest2}\n"
        assert len(tool.manifests(dest1)) == 1

    def test_no_destination_present_is_an_error(self, tool, tmp_path):
        (dest,), report = report_job(tmp_path)
        shutil.rmtree(dest)
        rc, _, err = tool.run(["refactor", report])
        assert rc == 1
        assert "none of the report's destinations exists" in err

    def test_missing_file_writes_nothing_and_exits_10(self, tool, tmp_path):
        (dest,), report = report_job(tmp_path)
        (dest / "b.txt").unlink()
        rc, out, _ = tool.run(["refactor", report])
        assert rc == 10
        assert out == "[ERROR] missing file: b.txt\n"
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
