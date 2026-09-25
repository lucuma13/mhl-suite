"""
The advanced-mhl CLI: argument handling, smart dispatch, rendering, and the
exit-code contract (generate semantics vs verify semantics, pinned ASC codes).
"""

import os
import sys
import unicodedata

import pytest
import xxhash
from lxml import etree

from mhl_suite.ascmhl_history import load_history

from .helpers import REPORT_CREATED, REPORT_MODIFIED, make_tree
from .test_cli_common import REPORT_FORMATS, report_job


def generated_tree(ascmhl_cli, tmp_path, spec):
    root = tmp_path / "pkg"
    make_tree(root, spec)
    rc, _, _ = ascmhl_cli(["generate", root])
    assert rc == 0
    return root


def generation_count(root):
    return len(list((root / "ascmhl").glob("*.mhl")))


class TestGenerate:
    def test_generate_initiates_a_history(self, ascmhl_cli, tmp_path):
        root = tmp_path / "card"
        make_tree(root, {"Clips/a.mov": b"aa"})
        rc, out, err = ascmhl_cli(["generate", root])
        assert (rc, err) == (0, "")
        assert out == ""  # quiet on success, like simple-mhl
        assert generation_count(root) == 1

    def test_generate_on_managed_appends_a_generation(self, ascmhl_cli, tmp_path):
        root = generated_tree(ascmhl_cli, tmp_path, {"a.txt": b"x"})
        rc, _, _ = ascmhl_cli(["generate", root])
        assert rc == 0
        assert generation_count(root) == 2

    def test_generate_records_new_files_without_failing(self, ascmhl_cli, tmp_path):
        root = generated_tree(ascmhl_cli, tmp_path, {"a.txt": b"x"})
        (root / "b.txt").write_bytes(b"y")
        rc, _, _ = ascmhl_cli(["generate", root])
        assert rc == 0  # recording additions is the point (generate semantics)
        assert generation_count(root) == 2

    def test_verbose_generate_reports_each_file_as_it_is_hashed(self, ascmhl_cli, tmp_path):
        """
        -v gives one line per file in the suite's one order (mhl_suite.sorting:
        a subtree ahead of its parent's own files), streamed as each file is
        hashed rather than grouped by outcome at the end. The CLI renders
        recorded paths with the platform separator for the terminal.
        """
        root = generated_tree(ascmhl_cli, tmp_path, {"zebra.mov": b"z"})
        make_tree(root, {"alpha.mov": b"a", "Clips/mid.mov": b"m"})
        rc, out, _ = ascmhl_cli(["generate", "-v", root])
        assert rc == 0
        reported = [line.split()[1] for line in out.splitlines() if line.startswith(("[OK]", "[NEW]"))]
        assert reported == [os.path.join("Clips", "mid.mov"), "alpha.mov", "zebra.mov"]
        assert "Created new generation:" in out

    def test_verbose_generate_keeps_failures_below_the_streamed_lines(self, ascmhl_cli, tmp_path):
        """
        A file that fails is reported in the final block with the other
        failures.
        """
        root = generated_tree(ascmhl_cli, tmp_path, {"a.txt": b"x", "b.txt": b"y"})
        (root / "a.txt").write_bytes(b"changed")
        rc, out, _ = ascmhl_cli(["generate", "-v", root])
        assert rc == 11
        lines = out.splitlines()
        failed = [i for i, line in enumerate(lines) if "hash mismatch: a.txt" in line]
        passed = [i for i, line in enumerate(lines) if line.startswith("[OK]")]
        assert min(failed) > max(passed)

    def test_algorithm_selection_and_rejection(self, ascmhl_cli, tmp_path):
        root = tmp_path / "card"
        make_tree(root, {"a.txt": b"x"})
        rc, _, _ = ascmhl_cli(["generate", root, "-a", "md5,c4"])
        assert rc == 0
        manifest = next((root / "ascmhl").glob("*.mhl")).read_text()
        assert "<md5" in manifest
        assert "<c4" in manifest

        rc, _, err = ascmhl_cli(["generate", root, "-a", "sha256"])
        assert rc == 2
        assert "is not a supported algorithm" in err

    def test_default_algorithm_is_xxh128_for_a_new_history(self, ascmhl_cli, tmp_path):
        root = generated_tree(ascmhl_cli, tmp_path, {"a.txt": b"x"})
        assert "<xxh128" in next((root / "ascmhl").glob("*.mhl")).read_text()

    def test_default_algorithm_follows_an_existing_history(self, ascmhl_cli, tmp_path):
        root = tmp_path / "card"
        make_tree(root, {"a.txt": b"x"})
        assert ascmhl_cli(["generate", root, "-a", "xxh64"])[0] == 0
        (root / "b.txt").write_bytes(b"y")
        assert ascmhl_cli(["generate", root])[0] == 0
        text = max((root / "ascmhl").glob("*.mhl")).read_text()
        assert text.count("<xxh64 ") == 2
        assert "<xxh128" not in text

    def test_ignore_option_is_recorded_and_applied(self, ascmhl_cli, tmp_path):
        root = tmp_path / "card"
        make_tree(root, {"a.txt": b"x", "junk.tmp": b"j"})
        rc, _, _ = ascmhl_cli(["generate", root, "-i", "*.tmp"])
        assert rc == 0
        history = load_history(root)
        assert "*.tmp" in history.latest_ignore_patterns()
        assert "junk.tmp" not in {r.path for r in history.generations[0].records}

    def test_no_directory_hashes_flag(self, ascmhl_cli, tmp_path):
        root = tmp_path / "card"
        make_tree(root, {"Clips/a.mov": b"aa"})
        rc, _, _ = ascmhl_cli(["generate", root, "--no-directory-hashes"])
        assert rc == 0
        assert "<roothash>" not in next((root / "ascmhl").glob("*.mhl")).read_text()

    def test_tamper_reports_failure(self, ascmhl_cli, tmp_path):
        root = generated_tree(ascmhl_cli, tmp_path, {"a.txt": b"good"})
        (root / "a.txt").write_bytes(b"evil")
        rc, out, _ = ascmhl_cli(["generate", root])
        assert rc == 11
        assert "[ERROR] hash mismatch: a.txt" in out


class TestCheck:
    def test_check_writes_nothing(self, ascmhl_cli, tmp_path):
        root = generated_tree(ascmhl_cli, tmp_path, {"a.txt": b"x"})
        rc, _, _ = ascmhl_cli(["check", root])
        assert rc == 0
        assert generation_count(root) == 1

    def test_all_checks_every_recorded_format(self, ascmhl_cli, tmp_path):
        """`check -a all` verifies each recorded format, as simple-mhl verify does; the keyword supersedes names."""
        root = tmp_path / "pkg"
        make_tree(root, {"a.txt": b"x"})
        assert ascmhl_cli(["generate", root, "-a", "md5,xxh64"])[0] == 0
        rc, out, _ = ascmhl_cli(["check", "-v", "-a", "all", root])
        assert rc == 0
        assert "md5" in out
        assert "xxh64" in out
        rc, out, _ = ascmhl_cli(["check", "-v", "-a", "md5", "-a", "all", root])
        assert rc == 0
        assert "xxh64" in out

    def test_all_is_check_only(self, ascmhl_cli, tmp_path):
        """`all` names nothing to write; generate rejects it, listing the real names."""
        root = tmp_path / "pkg"
        make_tree(root, {"a.txt": b"x"})
        rc, _, err = ascmhl_cli(["generate", root, "-a", "all"])
        assert rc == 2
        assert "'all' is not a supported algorithm (choose from xxh128, xxh3, xxh64, md5, sha1, c4)" in err

    def test_new_files_exit_21_under_verify_semantics(self, ascmhl_cli, tmp_path):
        root = generated_tree(ascmhl_cli, tmp_path, {"a.txt": b"x"})
        (root / "b.txt").write_bytes(b"y")
        rc, out, _ = ascmhl_cli(["check", root])
        assert rc == 21
        assert "unknown file: b.txt" in out
        assert generation_count(root) == 1  # read-only

    def test_check_without_history_is_exit_30(self, ascmhl_cli, tmp_path):
        (tmp_path / "bare").mkdir()
        rc, _, err = ascmhl_cli(["check", tmp_path / "bare"])
        assert rc == 30
        assert "has no ASC MHL history" in err

    def test_unchained_generation_is_exit_34_for_check_and_generate(self, ascmhl_cli, tmp_path):
        """
        Neither verb proceeds over a generation file the chain does not list;
        generate writes nothing.
        """
        root = generated_tree(ascmhl_cli, tmp_path, {"a.txt": b"x"})
        manifest = next((root / "ascmhl").glob("*.mhl"))
        manifest.with_name(manifest.name.replace("0001", "0002", 1)).write_bytes(manifest.read_bytes())
        for verb in ("check", "generate"):
            rc, out, err = ascmhl_cli([verb, root])
            assert rc == 34, verb
            assert "not recorded in the chain" in out + err, verb
        assert generation_count(root) == 2  # the orphan and 0001; no 0003 was written

    def test_missing_file_exit_10(self, ascmhl_cli, tmp_path):
        root = generated_tree(ascmhl_cli, tmp_path, {"a.txt": b"x", "b.txt": b"y"})
        (root / "b.txt").unlink()
        rc, out, _ = ascmhl_cli(["check", root])
        assert rc == 10
        assert "missing file: b.txt" in out

    def test_size_only_skips_hashing_and_passes(self, ascmhl_cli, tmp_path):
        root = generated_tree(ascmhl_cli, tmp_path, {"a.txt": b"x"})
        rc, _, _ = ascmhl_cli(["check", "--size-only", root])
        assert rc == 0

    def test_size_only_detects_size_change(self, ascmhl_cli, tmp_path):
        root = generated_tree(ascmhl_cli, tmp_path, {"a.txt": b"x"})
        (root / "a.txt").write_bytes(b"much longer content")
        rc, _, _ = ascmhl_cli(["check", "-S", root])
        assert rc == 13


class TestDiff:
    def test_diff_reports_without_writing(self, ascmhl_cli, tmp_path):
        root = generated_tree(ascmhl_cli, tmp_path, {"a.txt": b"x"})
        (root / "new.txt").write_bytes(b"n")
        rc, out, _ = ascmhl_cli(["diff", root])
        assert rc == 21
        assert "unknown file: new.txt" in out
        assert generation_count(root) == 1


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks require elevated privileges on Windows")
class TestSkippedEntries:
    """
    What a walk passes over without a finding - a symlink, say - is neither
    recorded nor an unknown file, but it must not vanish without a trace
    either: generate, check and diff all list it as "[SKIP] path (reason)"
    under -v, the line classic seal prints for the same entry.
    """

    def _card(self, tmp_path):
        root = tmp_path / "card"
        make_tree(root, {"Clips/a.mov": b"aa", "Nested/b.mov": b"bb"})
        (root / "Clips" / "alias.mov").symlink_to(root / "Clips" / "a.mov")
        return root

    def test_generate_check_and_diff_list_skips_under_verbose_only(self, ascmhl_cli, tmp_path):
        root = self._card(tmp_path)
        skip_line = f"[SKIP] {os.path.join('Clips', 'alias.mov')} (not a regular file)"

        rc, out, _ = ascmhl_cli(["generate", "-v", root])
        assert rc == 0
        assert skip_line in out
        assert "alias.mov" not in next((root / "ascmhl").glob("*.mhl")).read_text()
        for verb in ("check", "diff"):
            rc, out, _ = ascmhl_cli([verb, "-v", root])
            assert (rc, skip_line in out) == (0, True), (verb, out)
            rc, out, _ = ascmhl_cli([verb, root])
            assert (rc, "[SKIP]" in out) == (0, False), (verb, out)

    def test_skips_inside_a_nested_history_are_scoped_to_the_root(self, ascmhl_cli, tmp_path):
        root = self._card(tmp_path)
        assert ascmhl_cli(["generate", root / "Nested"])[0] == 0
        (root / "Nested" / "link.mov").symlink_to(root / "Nested" / "b.mov")

        rc, out, _ = ascmhl_cli(["generate", "-v", root])
        assert rc == 0
        assert f"[SKIP] {os.path.join('Nested', 'link.mov')} (not a regular file)" in out


class TestRename:
    def test_rename_records_and_reports(self, ascmhl_cli, tmp_path):
        root = generated_tree(ascmhl_cli, tmp_path, {"a.txt": b"x"})
        rc, out, _ = ascmhl_cli(["rename", "-v", root / "a.txt", root / "b.txt"])
        assert rc == 0
        assert "Created new generation:" in out
        assert (root / "b.txt").exists()
        assert generation_count(root) == 2

    def test_rename_aborts_and_writes_nothing_on_mismatch(self, ascmhl_cli, tmp_path):
        root = generated_tree(ascmhl_cli, tmp_path, {"a.txt": b"x"})
        (root / "a.txt").write_bytes(b"tampered")
        rc, out, _ = ascmhl_cli(["rename", "-v", root / "a.txt", root / "b.txt"])
        assert rc == 11
        assert "rename aborted" in out
        assert "Created new generation:" not in out
        assert not (root / "b.txt").exists()
        assert generation_count(root) == 1

    def test_rename_outside_history_is_exit_30(self, ascmhl_cli, tmp_path):
        (tmp_path / "a.txt").write_bytes(b"x")
        rc, _, err = ascmhl_cli(["rename", tmp_path / "a.txt", tmp_path / "b.txt"])
        assert rc == 30
        assert "has no ASC MHL history" in err

    def test_rename_usage_errors_exit_2(self, ascmhl_cli, tmp_path):
        root = generated_tree(ascmhl_cli, tmp_path, {"a.txt": b"x", "b.txt": b"y"})
        rc, _, err = ascmhl_cli(["rename", root / "a.txt", root / "b.txt"])
        assert rc == 2
        assert "already exists" in err


class TestFlatten:
    def test_flatten_writes_packinglist_and_prints_it(self, ascmhl_cli, tmp_path):
        root = generated_tree(ascmhl_cli, tmp_path, {"a.txt": b"x"})
        rc, out, _ = ascmhl_cli(["flatten", root, tmp_path / "out"])
        assert rc == 0
        assert "Created packing list:" in out
        assert list((tmp_path / "out").glob("packinglist__*.mhl"))
        assert (tmp_path / "out" / "ascmhl_collection.xml").exists()


class TestCheckAgainstPackingList:
    """`check <dir> --manifest <file>`"""

    def _packing_list(self, ascmhl_cli, tmp_path):
        root = generated_tree(ascmhl_cli, tmp_path, {"a.txt": b"x", "sub/b.txt": b"yy"})
        assert ascmhl_cli(["flatten", root, tmp_path / "out"])[0] == 0
        return root, next((tmp_path / "out").glob("packinglist__*.mhl"))

    def test_delivery_copy_verifies_against_the_packing_list(self, ascmhl_cli, tmp_path):
        """The media may carry no history of its own: the packing list is the record, the root is given."""
        _, packing_list = self._packing_list(ascmhl_cli, tmp_path)
        copy = tmp_path / "delivery"
        make_tree(copy, {"a.txt": b"x", "sub/b.txt": b"yy"})
        rc, out, _ = ascmhl_cli(["check", copy, "--manifest", packing_list, "-v"])
        assert rc == 0
        assert "[OK] a.txt" in out
        assert "[OK] sub/b.txt" in out
        assert not (copy / "ascmhl").exists()  # nothing written

    def test_mismatch_missing_and_unknown_files_keep_their_codes(self, ascmhl_cli, tmp_path):
        root, packing_list = self._packing_list(ascmhl_cli, tmp_path)
        (root / "a.txt").write_bytes(b"X")
        rc, out, _ = ascmhl_cli(["check", root, "--manifest", packing_list])
        assert rc == 11
        assert "a.txt" in out
        (root / "a.txt").write_bytes(b"x")
        (root / "extra.txt").write_bytes(b"")
        assert ascmhl_cli(["check", root, "--manifest", packing_list])[0] == 21
        (root / "extra.txt").unlink()
        (root / "sub" / "b.txt").unlink()
        assert ascmhl_cli(["check", root, "--manifest", packing_list])[0] == 10

    def test_size_only_works_against_a_packing_list(self, ascmhl_cli, tmp_path):
        root, packing_list = self._packing_list(ascmhl_cli, tmp_path)
        assert ascmhl_cli(["check", "-S", root, "--manifest", packing_list])[0] == 0

    def test_the_history_on_disk_is_not_consulted(self, ascmhl_cli, tmp_path):
        """
        An unchained generation would be exit 34 through the history; the
        packing list route never loads it.
        """
        root, packing_list = self._packing_list(ascmhl_cli, tmp_path)
        manifest = next((root / "ascmhl").glob("*.mhl"))
        manifest.with_name(manifest.name.replace("0001", "0002", 1)).write_bytes(manifest.read_bytes())
        assert ascmhl_cli(["check", root])[0] == 34
        assert ascmhl_cli(["check", root, "--manifest", packing_list])[0] == 0

    @pytest.mark.parametrize(
        ("content", "code", "text"),
        [
            ("<x/>", 1, "is not an ASC MHL manifest"),
            ('<hashlist version="1.1"><hash><file>a.txt</file><md5>0</md5></hash></hashlist>', 1, "is not an ASC MHL"),
            ("<hashlist", 40, "not well-formed"),
        ],
    )
    def test_a_manifest_that_is_no_asc_manifest_is_refused(self, ascmhl_cli, tmp_path, content, code, text):
        """Zero records read out of the wrong kind of file must not become a verdict about the media."""
        root = generated_tree(ascmhl_cli, tmp_path, {"a.txt": b"x"})
        bad = tmp_path / "list.mhl"
        bad.write_text(content)
        rc, _, err = ascmhl_cli(["check", root, "--manifest", bad])
        assert rc == code
        assert text in err

    def test_missing_manifest_is_a_usage_error(self, ascmhl_cli, tmp_path):
        root = generated_tree(ascmhl_cli, tmp_path, {"a.txt": b"x"})
        rc, _, err = ascmhl_cli(["check", root, "--manifest", tmp_path / "nope.mhl"])
        assert rc == 2
        assert "cannot be read" in err


class TestSchemaCheck:
    def test_validates_manifest_and_chain(self, ascmhl_cli, tmp_path):
        root = generated_tree(ascmhl_cli, tmp_path, {"a.txt": b"x"})
        manifest = next((root / "ascmhl").glob("*.mhl"))
        assert ascmhl_cli(["xsd-schema-check", manifest])[0] == 0
        assert ascmhl_cli(["xsd-schema-check", root / "ascmhl" / "ascmhl_chain.xml"])[0] == 0

    def test_invalid_document_fails(self, ascmhl_cli, tmp_path):
        bad = tmp_path / "bad.mhl"
        bad.write_text('<?xml version="1.0"?><hashlist version="2.0"/>')
        rc, _, err = ascmhl_cli(["xsd-schema-check", bad])
        assert rc == 41
        assert err


class TestSealContextMetadata:
    """
    Every generation records where its byte-verbatim paths came from - OS,
    kernel, source volume filesystem - as a namespaced mhls:sealcontext
    element inside the hashlist-level <metadata> slot (the schema's anyType
    wildcard, so the manifest stays valid against the official XSD and other
    readers skip it as unknown vendor metadata).
    """

    def test_generation_records_namespaced_sealcontext(self, ascmhl_cli, tmp_path):
        root = generated_tree(ascmhl_cli, tmp_path, {"a.txt": b"x"})
        manifest = next((root / "ascmhl").glob("*.mhl"))
        text = manifest.read_text(encoding="utf-8")
        assert 'xmlns:mhls="urn:mhl-suite:sealcontext:1"' in text
        assert "mhls:sealcontext" in text
        assert 'os="' in text
        assert 'kernel="' in text
        # And the manifest still validates against the official ASC XSD.
        assert ascmhl_cli(["xsd-schema-check", manifest])[0] == 0

    def test_own_reader_ignores_the_metadata(self, ascmhl_cli, tmp_path):
        root = generated_tree(ascmhl_cli, tmp_path, {"a.txt": b"x"})
        rc, out, err = ascmhl_cli(["check", root])
        assert (rc, out, err) == (0, "", "")


class TestSmartDispatch:
    def test_bare_directory_without_history_generates(self, ascmhl_cli, tmp_path):
        root = tmp_path / "card"
        make_tree(root, {"a.txt": b"x"})
        rc, _, _ = ascmhl_cli([root])
        assert rc == 0
        assert generation_count(root) == 1

    def test_bare_directory_with_history_appends(self, ascmhl_cli, tmp_path):
        root = generated_tree(ascmhl_cli, tmp_path, {"a.txt": b"x"})
        rc, _, _ = ascmhl_cli([root])
        assert rc == 0
        assert generation_count(root) == 2  # generate appended

    def test_bare_generation_file_stands_for_its_history(self, ascmhl_cli, tmp_path):
        """A generation .mhl stands for its history, as in mhlver: bare it generates; check/diff/flatten take it too."""
        root = generated_tree(ascmhl_cli, tmp_path, {"a.txt": b"x"})
        manifest = next((root / "ascmhl").glob("*.mhl"))
        assert ascmhl_cli([manifest])[0] == 0
        assert generation_count(root) == 2
        assert ascmhl_cli(["check", manifest])[0] == 0
        assert ascmhl_cli(["diff", manifest])[0] == 0
        assert ascmhl_cli(["flatten", manifest, tmp_path / "out"])[0] == 0
        assert generation_count(root) == 2  # none of those wrote

    def test_classic_manifest_is_a_usage_error_pointing_at_simple_mhl(self, ascmhl_cli, tmp_path):
        classic = tmp_path / "card.mhl"
        classic.write_text('<?xml version="1.0"?><hashlist version="1.1"></hashlist>')
        rc, _, err = ascmhl_cli(["check", classic])
        assert rc == 2
        assert f"'{classic}' is not an ASC MHL manifest\n  Use: simple-mhl verify <file>" in err

    def test_standalone_manifest_is_a_usage_error_pointing_at_check_manifest(self, ascmhl_cli, tmp_path):
        """A packing list is ASC MHL, so the classic hint would mislead; the way in is `check --manifest`."""
        root = generated_tree(ascmhl_cli, tmp_path, {"a.txt": b"x"})
        assert ascmhl_cli(["flatten", root, tmp_path / "out"])[0] == 0
        packing_list = next((tmp_path / "out").glob("packinglist__*.mhl"))
        for verb in ([], ["generate"], ["check"]):
            rc, _, err = ascmhl_cli([*verb, packing_list])
            assert rc == 2
            assert (
                f"'{packing_list}' is not a generation of an ASC MHL history"
                "\n  Use: advanced-mhl check <root_directory> --manifest <file>"
            ) in err
            assert "simple-mhl" not in err

    def test_version_flag(self, ascmhl_cli):
        rc, out, _ = ascmhl_cli(["--version"])
        assert rc == 0
        assert out.strip()


class TestUnicodeForms:
    """
    The verbatim-path contract and its verify-side counterpart, end to end.

    Seal records the walk's bytes untouched (byte-exact verifiers match <path>
    against readdir literally). Verify then reconciles a name whose
    normalization form drifted in a later round-trip (here simulated with an
    in-place rename to the equivalent byte form) via the gated NFC-equivalence
    fallback: check and diff stay clean, and a follow-up generate appends
    `verified`, not a fresh original. Names are explicit escapes - a source
    literal's byte form is host-dependent.
    """

    _NFC = "ros\u00e9.txt"
    _NFD = "rose\u0301.txt"

    def _card(self, ascmhl_cli, tmp_path, name):
        root = tmp_path / "card"
        root.mkdir()
        (root / name).write_bytes(b"payload")
        (root / "plain.txt").write_bytes(b"control")
        rc, _, _ = ascmhl_cli(["generate", root])
        assert rc == 0
        return root

    def _drift(self, root, old, new):
        """
        Rename old -> new (equivalent byte forms); skip when the host filesystem
        does not let the byte form change (it would make the drift assertions
        vacuous).
        """
        os.rename(root / old, root / new)
        if new not in os.listdir(root):
            pytest.skip("host filesystem does not preserve the renamed normalization form")

    def test_generate_records_walked_bytes_verbatim(self, ascmhl_cli, tmp_path):
        root = self._card(ascmhl_cli, tmp_path, self._NFD)
        walked = next(n for n in os.listdir(root) if unicodedata.normalize("NFC", n) == self._NFC)
        manifest = next((root / "ascmhl").glob("0001*.mhl")).read_bytes()
        other = self._NFC if walked == self._NFD else self._NFD
        assert walked.encode("utf-8") in manifest
        assert other.encode("utf-8") not in manifest

    def test_check_and_diff_stay_clean_after_form_drift(self, ascmhl_cli, tmp_path):
        """
        The nfd-fixture regression: a drifted name must neither read as an
        unknown file nor leave its record missing.
        """
        root = self._card(ascmhl_cli, tmp_path, self._NFC)
        self._drift(root, self._NFC, self._NFD)

        rc, out, err = ascmhl_cli(["check", root])
        assert (rc, out, err) == (0, "", "")
        rc, out, err = ascmhl_cli(["diff", root])
        assert (rc, out, err) == (0, "", "")

    def test_generate_appends_verified_after_form_drift(self, ascmhl_cli, tmp_path):
        """
        A drifted name matches its record by identity: the new generation
        verifies it rather than restarting its lineage as an original.
        """
        root = self._card(ascmhl_cli, tmp_path, self._NFC)
        self._drift(root, self._NFC, self._NFD)

        rc, _, _ = ascmhl_cli(["generate", root])
        assert rc == 0
        gen2 = next((root / "ascmhl").glob("0002*.mhl")).read_bytes()
        assert b'action="verified"' in gen2
        assert b'action="original"' not in gen2


class TestGenerateUnicodeCollisionGuard:
    """
    Two walked names sharing one NFC identity abort generate before hashing
    (mirrors the classic seal guard). The pair coexists only on a
    normalization-sensitive filesystem, so scandir is wrapped to surface one
    real file under both spellings.
    """

    _NFC = "ros\u00e9.txt"
    _NFD = "rose\u0301.txt"

    class _TwinEntry:
        """A DirEntry double presenting a real entry under another name."""

        def __init__(self, real, name, path):
            self._real = real
            self.name = name
            self.path = path

        def is_dir(self, follow_symlinks=True):
            return self._real.is_dir(follow_symlinks=follow_symlinks)

        def is_file(self, follow_symlinks=True):
            return self._real.is_file(follow_symlinks=follow_symlinks)

        def stat(self, follow_symlinks=True):
            return self._real.stat(follow_symlinks=follow_symlinks)

    def test_generate_aborts_on_equivalent_names(self, ascmhl_cli, tmp_path, monkeypatch):
        root = tmp_path / "card"
        root.mkdir()
        (root / self._NFD).write_bytes(b"payload")
        (root / "plain.txt").write_bytes(b"control")

        real_scandir = os.scandir

        class _Listing(list):
            """
            os.scandir result double: iterable, iterator, and a context
            manager, so it serves `list(os.scandir(d))`, os.walk's `with`
            form, and the bare next() calls os.walk makes on Python <= 3.11
            (3.12+ iterates with a for loop instead).
            """

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def __next__(self):
                if not hasattr(self, "_it"):
                    self._it = iter(list(self))
                return next(self._it)

        def twin_scandir(d):
            entries = _Listing(real_scandir(d))
            if os.path.abspath(os.fspath(d)) == str(root):
                for e in list(entries):
                    if unicodedata.normalize("NFC", e.name) == self._NFC:
                        twin = self._NFC if e.name != self._NFC else self._NFD
                        entries.append(self._TwinEntry(e, twin, os.path.join(os.fspath(d), twin)))
            return entries

        monkeypatch.setattr(os, "scandir", twin_scandir)

        rc, _, err = ascmhl_cli(["generate", root])
        assert rc == 2
        assert "Unicode-equivalent" in err
        assert not (root / "ascmhl").exists(), "aborted generate must write no history"


def _find(parent, path) -> etree._Element:
    element = parent.find(path)
    assert element is not None, path
    return element


class TestRefactor:
    """What `refactor` writes: generation 0001 from the report's digests (the shared contract: test_cli_common)."""

    NS = "{urn:ASC:MHL:v2.0}"

    @pytest.mark.parametrize("fmt", REPORT_FORMATS)
    def test_generation_checks_out_by_real_hashing(self, ascmhl_cli, tmp_path, fmt):
        rel_paths = ("Clips/a.mov", "Clips/empty/", "b.txt") if fmt[0] == "shotput" else ("Clips/a.mov", "b.txt")
        dest, report = _job(tmp_path, rel_paths=rel_paths, fmt=fmt, labels=("MD5", "xxHash64"))
        assert ascmhl_cli(["refactor", report])[0] == 0
        assert ascmhl_cli(["xsd-schema-check", next((dest / "ascmhl").glob("*.mhl"))])[0] == 0
        rc, out, _ = ascmhl_cli(["generate", "-v", "-a", "md5", dest])
        assert rc == 0, out
        assert ascmhl_cli(["check", "-a", "xxh64", dest])[0] == 0

    def test_manifest_content(self, ascmhl_cli, tmp_path):
        dest, report = _job(tmp_path)
        assert ascmhl_cli(["refactor", report])[0] == 0
        tree = etree.parse(str(next((dest / "ascmhl").glob("*.mhl"))))
        assert tree.findtext(f".//{self.NS}process") == "transfer"
        assert "; directory hashes derived from the report's digests; " in (tree.findtext(f".//{self.NS}comment") or "")
        hashes = tree.findall(f".//{self.NS}hash")
        assert [h.findtext(f"{self.NS}path") for h in hashes] == ["Clips/a.mov", "b.txt"]
        path = _find(hashes[0], f"{self.NS}path")
        assert path.get("size") == str(len(b"data of Clips/a.mov"))
        assert (path.get("lastmodificationdate"), path.get("creationdate")) == (REPORT_MODIFIED, REPORT_CREATED)
        digest = _find(hashes[0], f"{self.NS}xxh64")
        assert (digest.text, digest.get("action")) == (xxhash.xxh64(b"data of Clips/a.mov").hexdigest(), "original")
        assert digest.get("hashdate") is not None
        assert tree.find(f".//{self.NS}roothash") is not None
        assert "Thumbs.db" in [p.text for p in tree.findall(f".//{self.NS}pattern")]

    @pytest.mark.parametrize(
        ("fmt", "directories"), [(("shotput", "csv"), ["Clips", "Clips/empty"]), (("offshoot", "txt"), ["Clips"])]
    )
    def test_only_what_the_report_lists_is_recorded(self, ascmhl_cli, tmp_path, fmt, directories):
        """
        The generation attests to the report. ShotPut's optional folder rows get
        the empty one recorded; an OffShoot log names directories only inside
        file paths, so the empty folder is absent.
        """
        dest, report = _job(tmp_path, fmt=fmt)
        (dest / "added-later.txt").write_bytes(b"x")
        assert ascmhl_cli(["refactor", report])[0] == 0
        tree = etree.parse(str(next((dest / "ascmhl").glob("*.mhl"))))
        assert [h.findtext(f"{self.NS}path") for h in tree.findall(f".//{self.NS}hash")] == ["Clips/a.mov", "b.txt"]
        assert [d.findtext(f"{self.NS}path") for d in tree.findall(f".//{self.NS}directoryhash")] == directories

    def test_no_directory_hashes(self, ascmhl_cli, tmp_path):
        dest, report = _job(tmp_path)
        assert ascmhl_cli(["refactor", "--no-directory-hashes", report])[0] == 0
        tree = etree.parse(str(next((dest / "ascmhl").glob("*.mhl"))))
        assert tree.find(f".//{self.NS}roothash") is None
        assert tree.findall(f".//{self.NS}directoryhash") == []

    def test_existing_history_is_refused(self, ascmhl_cli, tmp_path):
        dest, report = _job(tmp_path)
        assert ascmhl_cli(["refactor", report])[0] == 0
        rc, _, err = ascmhl_cli(["refactor", report])
        assert rc == 2
        assert "already has an ASC MHL history" in err
        assert generation_count(dest) == 1


def _job(tmp_path, **kwargs):
    """report_job with xxHash64 digests (advanced-mhl's default format), for a single destination."""
    (dest,), report = report_job(tmp_path, labels=kwargs.pop("labels", ("xxHash64",)), **kwargs)
    return dest, report
