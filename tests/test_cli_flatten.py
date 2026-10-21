"""
`mhl flatten`: consolidate an ASC MHL history into a packing list (spec 5.6.7).
"""

import pytest

from tests.helpers import make_tree


def generation_count(root):
    return len(list((root / "ascmhl").glob("*.mhl")))


def generated_tree(mhl, tmp_path, spec):
    root = tmp_path / "pkg"
    make_tree(root, spec)
    assert mhl(["generate", root])[0] == 0
    return root


class TestFlatten:
    def test_flatten_writes_packinglist_and_prints_it(self, mhl, tmp_path):
        root = generated_tree(mhl, tmp_path, {"a.txt": b"x"})
        rc, out, _ = mhl(["flatten", root, tmp_path / "out"])
        assert rc == 0
        assert "Created packing list:" in out
        assert "Updated collection:" not in out
        assert list((tmp_path / "out").glob("packinglist__*.mhl"))
        assert (tmp_path / "out" / "ascmhl_collection.xml").exists()
        assert generation_count(root) == 1  # spec 5.6.7: the consolidation is not appended

    def test_verbose_flatten_also_names_the_collection(self, mhl, tmp_path):
        root = generated_tree(mhl, tmp_path, {"a.txt": b"x"})
        rc, out, _ = mhl(["flatten", "-v", root, tmp_path / "out"])
        assert rc == 0
        assert "Updated collection:" in out

    def test_a_generation_file_stands_for_its_history(self, mhl, tmp_path):
        root = generated_tree(mhl, tmp_path, {"a.txt": b"x"})
        assert mhl(["flatten", next((root / "ascmhl").glob("*.mhl")), tmp_path / "out"])[0] == 0
        assert list((tmp_path / "out").glob("packinglist__*.mhl"))
        assert generation_count(root) == 1


class TestFlattenClassicInputRefused:
    @pytest.fixture
    def classic_roll(self, mhl, tmp_path):
        root = tmp_path / "roll"
        make_tree(root, {"a.mov": b"a"})
        assert mhl(["generate", "classic", root])[0] == 0
        return root

    def test_a_classic_manifest_is_refused(self, mhl, tmp_path, classic_roll):
        rc, _, err = mhl(["flatten", next(classic_roll.glob("*.mhl")), tmp_path / "out"])
        assert rc == 2
        assert "flatten works on ASC MHL histories only" in err
        assert not (tmp_path / "out").exists()

    def test_a_directory_of_classic_mhls_is_refused(self, mhl, tmp_path, classic_roll):
        rc, _, err = mhl(["flatten", classic_roll, tmp_path / "out"])
        assert rc == 2
        assert "flatten works on ASC MHL histories only" in err
        assert not (tmp_path / "out").exists()


class TestFlattenSubset:
    """
    `mhl flatten --subset PATH... DEST` (spec 5.6.7, "just a (user-defined)
    subset"): no history PATH, the one positional is the destination, and the
    history is the closest one holding the paths.
    """

    @staticmethod
    def _day(mhl, tmp_path):
        root = tmp_path / "Day01"
        make_tree(root, {"A001/C1.mov": b"a1", "A001/C2.mov": b"a2", "B002/C3.mov": b"b3", "notes.txt": b"n"})
        assert mhl(["generate", root / "B002"])[0] == 0
        assert mhl(["generate", root])[0] == 0
        return root.resolve()

    def test_the_packing_list_covers_the_subset_and_says_so(self, mhl, tmp_path, monkeypatch):
        root = self._day(mhl, tmp_path)
        monkeypatch.chdir(tmp_path)
        rc, out, err = mhl(["flatten", "--subset", "Day01/A001", "--subset", root / "B002" / "C3.mov", "out"])
        assert (rc, err) == (0, "")
        packinglist = next((tmp_path / "out").glob("packinglist__*.mhl"))
        assert f"Created packing list: {packinglist} (subset: 3 of 4 files)" in out
        text = packinglist.read_text(encoding="utf-8")
        assert all(name in text for name in ("A001/C1.mov", "A001/C2.mov", "B002/C3.mov"))
        assert "notes.txt" not in text
        assert generation_count(root) == 1  # not appended, as any flatten

        rc, out, _ = mhl(["flatten", "-v", "--subset", root / "B002" / "C3.mov", tmp_path / "out"])
        assert rc == 0
        assert "(subset: 1 of 1 file)" in out  # B002's own History
        assert "Updated collection:" in out

    def test_a_path_names_the_history_to_consolidate(self, mhl, tmp_path):
        """
        `flatten PATH DEST --subset`: PATH's History rather than the closest
        one, so the packing list carries PATH-relative paths.
        """
        root = self._day(mhl, tmp_path)
        assert mhl(["generate", root / "A001"])[0] == 0  # A001's own History
        rc, out, err = mhl(["flatten", root, tmp_path / "out", "--subset", root / "A001" / "C1.mov"])
        assert (rc, err) == (0, "")
        packinglist = next((tmp_path / "out").glob("packinglist__*.mhl"))
        assert f"Created packing list: {packinglist} (subset: 1 of 4 files)" in out
        assert "A001/C1.mov" in packinglist.read_text(encoding="utf-8")
        rc, out, _ = mhl(["flatten", root / "A001", tmp_path / "out2", "--subset", root / "A001" / "C1.mov"])
        assert (rc, "(subset: 1 of 2 files)" in out) == (0, True)
        packinglist = next((tmp_path / "out2").glob("packinglist__*.mhl"))
        text = packinglist.read_text(encoding="utf-8")
        assert ("C1.mov" in text, "A001/" in text) == (True, False)

    def test_what_a_subset_cannot_honour_is_refused(self, mhl, tmp_path):
        root = self._day(mhl, tmp_path)
        out = tmp_path / "out"
        rc, _, err = mhl(["flatten", root / "A001", out, "--subset", root / "B002" / "C3.mov"])
        assert (rc, err) == (2, f"Error: '{root / 'B002' / 'C3.mov'}' is outside '{root / 'A001'}'\n")
        rc, _, err = mhl(["flatten", root, out, "--subset", "A001"])  # relative to the cwd, never to PATH
        assert (rc, err) == (2, f"Error: 'A001' is outside '{root}'\n")
        rc, _, err = mhl(["flatten", "gs://bkt/Day01", out, "--subset", root / "A001"])
        assert (rc, "PATH and --subset are both local paths or both gs:// URLs" in err) == (2, True)

        other = tmp_path / "Day02"
        make_tree(other, {"X/x.mov": b"x"})
        assert mhl(["generate", other])[0] == 0
        rc, _, err = mhl(["flatten", "--subset", root / "A001", "--subset", other / "X", out])
        assert (rc, "a packing list consolidates one ASC MHL history" in err) == (2, True)

        rc, _, err = mhl(["flatten", "--subset", tmp_path / "elsewhere" / "x.mov", out])
        assert (rc, "has no ASC MHL history above it" in err) == (2, True)
        rc, _, err = mhl(["flatten", "--subset", root / "A001" / "ghost.mov", out])
        assert (rc, f"'{root / 'A001' / 'ghost.mov'}' is neither recorded in the history nor on disk" in err) == (
            2,
            True,
        )
        rc, _, err = mhl(["flatten", "--subset", root / "A001"])
        assert (rc, "the following arguments are required: destination" in err) == (2, True)
        assert not out.exists()
