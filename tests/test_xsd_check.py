"""
The `mhl xsd` command: schema validation for both
dialects, file by file.
"""

import os
import re
from pathlib import Path

import pytest

from mhl_suite import xsd_check
from mhl_suite.ascmhl_ops import flatten_ascmhl
from mhl_suite.testing import seal_helper
from tests.helpers import make_package, make_tree


class TestSchemaCheck:
    """`mhl xsd <file>`: a standalone file alone, a History's member file its History."""

    def test_standalone_file_is_validated_alone_by_its_kind(self, mhl, tmp_path):
        make_tree(tmp_path / "classic", {"a.bin": b"hello"})
        classic = seal_helper(mhl, tmp_path / "classic")
        rc, out, _ = mhl(["xsd", classic])
        assert (rc, out.count("schema valid: "), classic.name in out) == (0, 1, True)

    def test_history_member_file_validates_its_history(self, mhl, tmp_path):
        """
        A chain or generation file stands for its History: every file of the
        ascmhl/ folder is validated, each on its own.
        """
        pkg = make_package(tmp_path / "pkg", {"a.mov": b"x" * 100})
        generation = next((pkg / "ascmhl").glob("*.mhl"))
        chain = pkg / "ascmhl" / "ascmhl_chain.xml"
        for target in (generation, chain):
            rc, out, _ = mhl(["xsd", target])
            assert (rc, out.count("schema valid: "), generation.name in out, chain.name in out) == (0, 2, True, True)
        broken = pkg / "ascmhl" / "0002_pkg_2026-01-01_000000Z.mhl"
        broken.write_text("<not valid xml")
        for target in (generation, chain, broken):
            rc, _, err = mhl(["xsd", target])
            assert (rc, broken.name in err) == (40, True), target

    def test_verbose_flag_is_accepted_on_either_side(self, mhl, tmp_path):
        make_tree(tmp_path, {"a.bin": b"hello"})
        manifest = seal_helper(mhl, tmp_path)
        assert mhl(["-v", "xsd", manifest])[0] == 0
        assert mhl(["xsd", manifest, "-v"])[0] == 0

    def test_malformed_xml_is_40(self, mhl, tmp_path):
        """Malformed XML is rejected before schema validation."""
        bad = tmp_path / "bad.mhl"
        bad.write_text("<not valid xml")
        rc, _, err = mhl(["xsd", bad])
        assert rc == 40
        assert re.search(r"' is not well-formed XML: .+, line 1, column \d+\n", err)

    @pytest.mark.parametrize(
        ("content", "message"),
        [
            (
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<hashlist version="1.1">\n  <fake_tag>This breaks the schema</fake_tag>\n</hashlist>\n',
                "does not match the XSD",
            ),
            ('<?xml version="1.0"?><hashlist version="2.0"/>', "does not match the ASC MHL schema"),
        ],
        ids=["classic", "asc"],
    )
    def test_schema_violation_is_41(self, mhl, tmp_path, content, message):
        bad = tmp_path / "invalid.mhl"
        bad.write_text(content)
        rc, _, err = mhl(["xsd", bad])
        assert rc == 41
        assert "schema non-compliant" in err.lower()
        assert message in err

    def test_a_stray_xml_is_reported_non_compliant(self, mhl, tmp_path):
        stray = tmp_path / "foo.xml"
        stray.write_text("<x/>")
        rc, _, err = mhl(["xsd", stray])
        assert rc == 41
        assert "non-compliant" in err


class TestSchemaCheckArguments:
    def test_path_is_required(self, mhl):
        rc, _, err = mhl(["xsd"])
        assert rc == 2
        assert "path" in err

    def test_missing_argument_is_a_usage_error(self, mhl, tmp_path):
        rc, _, err = mhl(["xsd", tmp_path / "ghost.mhl"])
        assert rc == 2
        assert "not found" in err

    def test_a_file_that_is_no_manifest_is_a_usage_error(self, mhl, tmp_path):
        notes = tmp_path / "notes.txt"
        notes.write_text("<x/>")
        rc, _, err = mhl(["xsd", notes])
        assert rc == 2
        assert "is not a .mhl or .xml file" in err


class TestSchemaCheckDirectory:
    """`mhl xsd <dir>`: every MHL file under it, each validated on its own."""

    def test_a_directory_validates_every_mhl_file_by_its_kind(self, mhl, tmp_path):
        """
        Every .mhl and every chain and collection file gets one line, in path
        order. Nothing folds the way verify folds a History: a nested History's
        files and a packing list outside any ascmhl/ folder are validated like
        the rest. Other XML (a camera sidecar) is no MHL file, and no media is
        read.
        """
        make_tree(tmp_path / "a001", {"a.mov": b"a"})
        classic = seal_helper(mhl, tmp_path / "a001")
        (tmp_path / "a001/a.mov").unlink()
        (tmp_path / "a001/a.xml").write_text("<x/>")
        make_package(tmp_path / "b001/sub", {"b.mov": b"b"})
        make_package(tmp_path / "b001", {"c.mov": b"c"})
        flatten_ascmhl(tmp_path / "b001", tmp_path / "flat")
        expected = [
            classic,
            *(tmp_path / "b001/ascmhl").iterdir(),
            *(tmp_path / "b001/sub/ascmhl").iterdir(),
            *(tmp_path / "flat").iterdir(),
        ]
        rc, out, err = mhl(["xsd", "-r", tmp_path])
        assert (rc, err) == (0, "")
        checked = [Path(line.split(": ", 1)[1]) for line in out.splitlines() if "schema valid: " in line]
        assert checked == sorted(expected)
        assert out.splitlines()[-1] == "✨️ All MHL files are schema valid."

    def test_every_file_is_checked_and_the_first_failure_is_the_exit_code(self, mhl, tmp_path):
        """
        A failing file does not stop the walk: the files after it are still
        validated, and the exit code is the first failure's, in path order.
        """
        make_tree(tmp_path / "a001", {"a.mov": b"a"})
        seal_helper(mhl, tmp_path / "a001").write_text("<hashlist")
        make_package(tmp_path / "b001", {"b.mov": b"b"})
        (tmp_path / "b001/ascmhl/ascmhl_chain.xml").write_text("<ascmhlchain><bogus/></ascmhlchain>")
        rc, out, err = mhl(["xsd", "-r", tmp_path])
        assert rc == 40
        assert "Malformed XML" in err
        assert out.count("ASC MHL schema valid: ") == 1  # the generation between the two failures
        assert "ascmhl_chain.xml does not match the ASC MHL schema" in err
        assert err.splitlines()[-1] == "❌ Schema check failed for some of the MHL files. See details above."

    def test_a_directory_without_manifests_warns(self, mhl, tmp_path):
        """
        A directory - even one named like a manifest - is searched, not
        parsed; finding nothing is a warning, not a failure or a summary.
        """
        empty = tmp_path / "broken.mhl"
        empty.mkdir()
        rc, out, err = mhl(["xsd", empty])
        assert rc == 0
        assert f"No MHL files found under '{empty}'" in err
        assert out == ""


class TestSchemaCheckUnreadable:
    def test_oserror_inside_validation_is_exit_1(self, tmp_path, monkeypatch):
        """
        A read failure the argparse gate could not foresee is an error (1), not
        malformed XML (40), and leaves no descriptor open.
        """
        opened = []
        real_open = os.open

        def recording_open(*args, **kwargs):
            opened.append(real_open(*args, **kwargs))
            return opened[-1]

        monkeypatch.setattr(os, "open", recording_open)
        d = tmp_path / "dir.mhl"
        d.mkdir()
        code, (line,) = xsd_check.classic_schema_report(d)
        assert code == 1
        assert line.startswith(f"Error: '{d}' cannot be read: ")
        assert line.count(str(d)) == 1
        for fd in opened:
            with pytest.raises(OSError, match="Bad file descriptor"):
                os.fstat(fd)
