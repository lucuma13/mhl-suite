"""`mhl rename`: rename a file or directory and update every MHL that records it."""

import shutil

import pytest

from mhl_suite.testing import seal_helper
from tests.helpers import make_tree


def generated_card(mhl, tmp_path, spec):
    """A card whose files an ASC MHL history records (`mhl generate`)."""
    card = tmp_path / "card"
    make_tree(card, spec)
    assert mhl(["generate", card])[0] == 0
    return card


def generation_count(card):
    return len(list((card / "ascmhl").glob("*.mhl")))


class TestRenameClassic:
    """Classic MHLs above the item get their <file> paths rewritten in place."""

    def test_rename_success_output(self, mhl, tmp_path):
        card = tmp_path / "A001"
        make_tree(card, {"a.mov": b"aa"})
        manifest = seal_helper(mhl, card)
        rc, out, err = mhl(["rename", "-v", card / "a.mov", card / "b.mov"])
        assert (rc, err) == (0, "")
        assert f"Updated MHL: {manifest} (1 entry renamed)" in out
        assert (card / "b.mov").exists()
        rc, out, _ = mhl(["rename", card / "b.mov", card / "c.mov"])
        assert (rc, out) == (0, f"Updated MHL: {manifest} (1 entry renamed)\n")  # edits listed even without -v

        assert mhl(["generate", "classic", card])[0] == 0  # a second seal records the first manifest
        second = next(m for m in card.glob("*.mhl") if m != manifest)
        rc, out, _ = mhl(["rename", card / "c.mov", card / "d.mov"])
        assert rc == 0
        assert sorted(out.splitlines()) == sorted(
            [
                f"Updated MHL: {manifest} (1 entry renamed)",
                f"Updated MHL: {second} (1 entry renamed, 1 MHL record re-hashed)",
            ]
        )

    def test_rename_aborts_on_failed_size_check(self, mhl, tmp_path):
        card = tmp_path / "A001"
        make_tree(card, {"a.mov": b"aa"})
        manifest = seal_helper(mhl, card)
        before = manifest.read_bytes()
        (card / "a.mov").write_bytes(b"longer")
        rc, out, _ = mhl(["rename", card / "a.mov", card / "b.mov"])
        assert rc == 13
        assert "rename aborted: size check failed" in out
        assert "Updated MHL" not in out
        assert not (card / "b.mov").exists()
        assert manifest.read_bytes() == before


class TestRenameAscmhl:
    """The closest ASC MHL history gets a generation recording previousPath."""

    def test_rename_records_and_reports(self, mhl, tmp_path):
        card = generated_card(mhl, tmp_path, {"a.txt": b"x"})
        rc, out, _ = mhl(["rename", "-v", card / "a.txt", card / "b.txt"])
        assert rc == 0
        assert "Created new generation:" in out
        assert (card / "b.txt").exists()
        assert generation_count(card) == 2

    def test_rename_aborts_and_writes_nothing_on_mismatch(self, mhl, tmp_path):
        card = generated_card(mhl, tmp_path, {"a.txt": b"x"})
        (card / "a.txt").write_bytes(b"tampered")
        rc, out, _ = mhl(["rename", "-v", card / "a.txt", card / "b.txt"])
        assert rc == 11
        assert "rename aborted" in out
        assert "Created new generation:" not in out
        assert not (card / "b.txt").exists()
        assert generation_count(card) == 1


class TestRenameBothDialects:
    def test_dual_written_card_is_renamed_in_both(self, mhl, tmp_path):
        card = tmp_path / "card"
        make_tree(card, {"Clips/a.mov": b"a"})
        # As an offload tool leaves it: neither dialect records the other.
        assert mhl(["generate", "classic", card])[0] == 0
        classic = next(card.glob("*.mhl"))
        aside = shutil.move(classic, tmp_path / classic.name)
        assert mhl(["generate", card])[0] == 0
        shutil.move(aside, classic)
        rc, out, _ = mhl(["rename", "-v", card / "Clips/a.mov", card / "Clips/b.mov"])
        assert rc == 0
        assert "Updated MHL:" in out
        assert "Created new generation:" in out
        assert "Clips/b.mov" in classic.read_text()


class TestRenameRefusals:
    def test_unrecorded_item_is_refused(self, mhl, tmp_path):
        """
        Nothing records it - no history, no classic MHL above it: a usage error,
        nothing moved.
        """
        (tmp_path / "a.mov").write_bytes(b"aa")
        rc, _, err = mhl(["rename", tmp_path / "a.mov", tmp_path / "b.mov"])
        assert rc == 2
        assert err == f"Error: '{tmp_path / 'a.mov'}' is not recorded in any ASC MHL history or classic MHL above it\n"
        assert (tmp_path / "a.mov").exists()

    def test_existing_destination_is_refused(self, mhl, tmp_path):
        card = generated_card(mhl, tmp_path, {"a.txt": b"x", "b.txt": b"y"})
        rc, _, err = mhl(["rename", card / "a.txt", card / "b.txt"])
        assert rc == 2
        assert "already exists" in err
        assert generation_count(card) == 1

    @pytest.mark.parametrize("dialect", ["asc", "classic"])
    def test_new_name_no_manifest_can_record_is_refused(self, mhl, tmp_path, dialect):
        card = tmp_path / "card"
        make_tree(card, {"a.mov": b"aa"})
        assert mhl(["generate", dialect, card])[0] == 0
        rc, _, err = mhl(["rename", card / "a.mov", card / "b\x01.mov"])
        assert rc == 2
        assert err == "Error: 1 name cannot be recorded in an MHL:\n           b'b\\x01.mov'  (control character)\n"
        assert (card / "a.mov").exists()
