"""
`mhl diff`: unknown and missing files plus a recorded-size stat, for ASC MHL
histories, standalone ASC MHL manifests and classic manifests alike. Discovery
follows verify: a directory means its History and the MHLs directly in it; -r
walks the whole tree.
"""

import os
import sys

import pytest

from tests.helpers import make_tree


def generation_count(root):
    return len(list((root / "ascmhl").glob("*.mhl")))


def generated_tree(mhl, tmp_path, spec):
    root = tmp_path / "pkg"
    make_tree(root, spec)
    assert mhl(["generate", root])[0] == 0
    return root


def sealed_roll(mhl, root, spec):
    make_tree(root, spec)
    assert mhl(["generate", "classic", root])[0] == 0
    return next(root.glob("*.mhl"))


class TestDiff:
    def test_diff_reports_unknown_files_without_writing(self, mhl, tmp_path):
        """
        An unknown file is 21, a warning as in verify: counted by default,
        listed under -v.
        """
        root = generated_tree(mhl, tmp_path, {"a.txt": b"x"})
        (root / "new.txt").write_bytes(b"n")
        rc, _, err = mhl(["diff", root])
        assert rc == 21
        assert f"⚠️ No differences, with unknown files: {root}" in err
        assert "[WARNING] 1 unknown file (list with -v)" in err
        assert "new.txt" not in err
        assert "⚠️ No differences found, but unknown files were found. See details above." in err
        assert "❌" not in err
        rc, _, err = mhl(["diff", "-v", root])
        assert (rc, "[WARNING] unknown file: new.txt" in err) == (21, True)
        assert generation_count(root) == 1

    def test_diff_reports_missing_files(self, mhl, tmp_path):
        root = generated_tree(mhl, tmp_path, {"a.txt": b"x", "b.txt": b"y"})
        (root / "b.txt").unlink()
        rc, _, err = mhl(["diff", root])
        assert rc == 10
        assert "[ERROR] missing file: b.txt" in err

    def test_diff_reports_size_mismatch_details_under_verbose(self, mhl, tmp_path):
        root = generated_tree(mhl, tmp_path, {"a.txt": b"x"})
        (root / "a.txt").write_bytes(b"xyz")
        detail = "(calc size: 3 | stored size: 1)"
        rc, _, err = mhl(["diff", root])
        assert (rc, "[ERROR] size mismatch: a.txt" in err, detail in err) == (13, True, False)
        rc, _, err = mhl(["diff", "-v", root])
        assert (rc, detail in err) == (13, True)

    def test_diff_success_output(self, mhl, tmp_path):
        """
        Same size, different content: diff hashes nothing, so it stays clean.
        """
        root = generated_tree(mhl, tmp_path, {"a.txt": b"x"})
        (root / "a.txt").write_bytes(b"y")
        rc, out, err = mhl(["diff", root])
        assert (rc, err) == (0, "")
        assert f"✅ No differences: {root}" in out
        assert "✨️ No differences found." in out

    def test_a_history_member_file_stands_for_its_history(self, mhl, tmp_path):
        root = generated_tree(mhl, tmp_path, {"a.txt": b"x"})
        (root / "new.txt").write_bytes(b"n")
        for member in (next((root / "ascmhl").glob("*.mhl")), root / "ascmhl" / "ascmhl_chain.xml"):
            rc, _, err = mhl(["diff", member])
            assert (rc, f"⚠️ No differences, with unknown files: {root}" in err) == (21, True), member
        assert generation_count(root) == 1

    def test_standalone_manifest_diffs_against_the_named_root(self, mhl, tmp_path):
        root = generated_tree(mhl, tmp_path, {"a.txt": b"x", "b.txt": b"y"})
        assert mhl(["flatten", root, tmp_path / "flat"])[0] == 0
        packinglist = next((tmp_path / "flat").glob("packinglist*.mhl"))
        assert mhl(["diff", packinglist, "--root", root])[0] == 0
        (root / "b.txt").unlink()
        rc, _, err = mhl(["diff", packinglist, "--root", root])
        assert (rc, "[ERROR] missing file: b.txt" in err) == (10, True)

    def test_standalone_manifest_found_by_discovery_gets_a_hint(self, mhl, tmp_path):
        root = generated_tree(mhl, tmp_path, {"a.txt": b"x"})
        assert mhl(["flatten", root, tmp_path / "flat"])[0] == 0
        rc, _, err = mhl(["diff", tmp_path / "flat"])
        assert rc == 1
        assert "Standalone ASC MHL manifest, cannot be diffed on its own" in err
        assert "Use: mhl diff <file> --root <root_directory>" in err
        assert "❌ Some MHL files could not be diffed. See details above." in err
        assert "Differences found" not in err

    def test_root_takes_a_standalone_manifest_only(self, mhl, tmp_path):
        root = generated_tree(mhl, tmp_path, {"a.txt": b"x"})
        rc, _, err = mhl(["diff", next((root / "ascmhl").glob("*.mhl")), "--root", root])
        assert (rc, "is not a standalone ASC MHL manifest" in err) == (2, True)

    def test_exclude_patterns_leave_a_history_to_its_recorded_ignores(self, mhl, tmp_path):
        root = generated_tree(mhl, tmp_path, {"a.txt": b"x"})
        (root / "new.txt").write_bytes(b"n")
        rc, _, err = mhl(["diff", "-v", "-e", "new.txt", root])
        assert rc == 21
        assert "[WARNING] unknown file: new.txt" in err
        notice = "[NOTICE] exclude patterns apply to classic MHLs only; ASC MHLs use their recorded ignore patterns"
        assert err.count(notice) == 1


class TestDiffClassic:
    def test_fresh_seal_diffs_clean(self, mhl, tmp_path):
        manifest = sealed_roll(mhl, tmp_path / "roll", {"a.mov": b"a", "Sub/b.mov": b"b", ".DS_Store": b"j"})
        rc, out, err = mhl(["diff", manifest])
        assert (rc, err) == (0, "")
        assert f"✅ No differences: {manifest.name}" in out

    def test_missing_outranks_unknown(self, mhl, tmp_path):
        root = tmp_path / "roll"
        manifest = sealed_roll(mhl, root, {"a.mov": b"a", "b.mov": b"b"})
        (root / "b.mov").unlink()
        (root / "c.mov").write_bytes(b"c")
        rc, _, err = mhl(["diff", "-v", manifest])
        assert rc == 10
        assert "[WARNING] unknown file: c.mov" in err
        assert "[ERROR] missing file: b.mov" in err

    def test_size_mismatch_outranks_unknown(self, mhl, tmp_path):
        root = tmp_path / "roll"
        manifest = sealed_roll(mhl, root, {"a.mov": b"a"})
        (root / "a.mov").write_bytes(b"aa")
        (root / "c.mov").write_bytes(b"c")
        rc, _, err = mhl(["diff", manifest])
        assert (rc, "[ERROR] size mismatch: a.mov" in err) == (13, True)

    def test_other_mhl_files_are_unknown_to_an_older_manifest(self, mhl, tmp_path):
        # Plain facts: the older manifest never recorded the newer one.
        root = tmp_path / "roll"
        older = sealed_roll(mhl, root, {"a.mov": b"a"})
        newer = root / "later.mhl"
        newer.write_bytes(older.read_bytes())
        rc, _, err = mhl(["diff", "-v", older])
        assert (rc, "[WARNING] unknown file: later.mhl" in err) == (21, True)

    def test_a_directory_diffs_each_manifest_alone(self, mhl, tmp_path):
        root = tmp_path / "roll"
        sealed_roll(mhl, root, {"a.mov": b"a"})
        (root / "a.mov").unlink()
        rc, _, err = mhl(["diff", root])
        assert (rc, "[ERROR] missing file: a.mov" in err) == (10, True)

    def test_a_seals_exclude_patterns_given_again_leave_its_excluded_files_out(self, mhl, tmp_path):
        """
        A classic manifest only notes its seal's patterns in free text, so diff
        takes them again; without them the excluded files are plain unknowns.
        """
        root = tmp_path / "roll"
        make_tree(root, {"a.mov": b"a", "Proxy/a.mp4": b"p", "notes.txt": b"n"})
        spec = tmp_path / "excludes"
        spec.write_text("notes.txt\n")
        assert mhl(["generate", "classic", root, "-e", "Proxy/", "--exclude-from", spec])[0] == 0
        manifest = next(root.glob("*.mhl"))
        rc, _, err = mhl(["diff", "-v", manifest])
        assert rc == 21
        assert "[WARNING] unknown file: Proxy/a.mp4" in err
        assert "[WARNING] unknown file: notes.txt" in err
        rc, out, err = mhl(["diff", "-v", "-e", "Proxy/", "--exclude-from", spec, manifest])
        assert (rc, err) == (0, "")
        assert "[SKIP] Proxy (excluded)" in out

    @pytest.mark.skipif(sys.platform == "win32" or os.getuid() == 0, reason="POSIX file modes, not root")
    def test_unreadable_manifest_cannot_be_diffed(self, mhl, tmp_path):
        manifest = sealed_roll(mhl, tmp_path / "roll", {"a.mov": b"a"})
        manifest.chmod(0)
        try:
            rc, out, err = mhl(["diff", manifest])
        finally:
            manifest.chmod(0o644)
        assert rc == 1
        assert f"🚨 Cannot diff: {manifest.name}" in out + err
        assert f"'{manifest}' cannot be read: Permission denied" in err


class TestDiffDiscovery:
    @pytest.fixture
    def tree(self, mhl, tmp_path):
        """
        A folder with no MHL of its own: one classic roll and one ASC package
        below.
        """
        sealed_roll(mhl, tmp_path / "Day1" / "roll", {"a.mov": b"a"})
        make_tree(tmp_path / "Day1" / "pkg", {"b.mov": b"b"})
        assert mhl(["generate", tmp_path / "Day1" / "pkg"])[0] == 0
        return tmp_path / "Day1"

    def test_a_directory_without_mhls_points_at_recursive(self, mhl, tree):
        rc, _, err = mhl(["diff", tree])
        assert rc == 0
        assert f"No MHL files directly under '{tree}' (2 found below; use -r for recursive search)" in err

    def test_recursive_diffs_every_mhl_below(self, mhl, tree):
        (tree / "pkg" / "new.mov").write_bytes(b"n")
        rc, out, err = mhl(["diff", "-v", "-r", tree])
        assert rc == 21
        assert "✅ No differences:" in out
        assert "[WARNING] unknown file: new.mov" in err

    def test_closing_line_tells_differences_from_undiffable_items(self, mhl, tree):
        assert mhl(["flatten", tree / "pkg", tree / "flat"])[0] == 0
        (tree / "pkg" / "b.mov").unlink()
        rc, _, err = mhl(["diff", "-r", tree])
        assert rc == 1  # the standalone manifest sorts first
        assert "❌ Differences found, and some MHL files could not be diffed. See details above." in err

    def test_an_empty_directory_warns_without_a_hint(self, mhl, tmp_path):
        rc, _, err = mhl(["diff", "-r", tmp_path])
        assert (rc, f"No MHL files found under '{tmp_path}'" in err) == (0, True)


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks require elevated privileges on Windows")
def test_diff_lists_skips_under_verbose_only(mhl, tmp_path):
    """
    What the walk passes over without a finding (a symlink) is neither recorded
    nor an unknown file: diff lists it as "[SKIP] path (reason)" under -v only,
    the line generate and seal print for the same entry.
    """
    root = generated_tree(mhl, tmp_path, {"Clips/a.mov": b"aa"})
    (root / "Clips" / "alias.mov").symlink_to(root / "Clips" / "a.mov")
    rc, out, _ = mhl(["diff", "-v", root])
    assert (rc, f"[SKIP] {os.path.join('Clips', 'alias.mov')} (not a regular file)" in out) == (0, True)
    rc, out, _ = mhl(["diff", root])
    assert (rc, "[SKIP]" in out) == (0, False)


def test_diff_stays_clean_after_form_drift(mhl, tmp_path):
    """
    A name whose normalization form drifted after generate (simulated with an
    in-place rename to the equivalent byte form) neither reads as an unknown
    file nor leaves its record missing: the gated NFC-equivalence fallback.
    """
    nfc, nfd = "ros\u00e9.txt", "rose\u0301.txt"
    root = generated_tree(mhl, tmp_path, {nfc: b"payload", "plain.txt": b"control"})
    os.rename(root / nfc, root / nfd)
    if nfd not in os.listdir(root):
        pytest.skip("host filesystem does not preserve the renamed normalization form")
    rc, _, err = mhl(["diff", root])
    assert (rc, err) == (0, "")
