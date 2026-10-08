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
