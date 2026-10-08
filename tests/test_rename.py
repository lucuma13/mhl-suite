"""
Rename across both dialects: the dialect follows what records the item.
"""

import os
import shutil
from pathlib import Path

import pytest
from lxml import etree

from mhl_suite import ascmhl_ops, classic_rename
from mhl_suite.ascmhl_history import verify_ascmhl
from mhl_suite.classic_seal import seal_classic
from mhl_suite.classic_verify import verify_classic
from mhl_suite.errors import MhlError
from mhl_suite.rename import rename
from tests.helpers import make_package, make_tree

FILES = {"Clips/a.mov": b"aaaa", "Clips/b.mov": b"bbbb"}


def classic_card(card):
    make_tree(card, FILES)
    return Path(seal_classic(str(card), ["xxh64"]).manifest_path)


def dual_card(tmp_path):
    """
    A card as an offload tool leaves it: a classic MHL and an ASC MHL history
    side by side, each recording the media only (neither records the other).
    """
    card = tmp_path / "A001"
    manifest = classic_card(card)
    aside = shutil.move(manifest, tmp_path / manifest.name)
    make_package(card, {})
    return card, Path(shutil.move(aside, manifest))


def snapshot(card):
    """Every file under `card` with its bytes."""
    return {p.relative_to(card): p.read_bytes() for p in sorted(card.rglob("*")) if p.is_file()}


def asc_findings(card):
    """{path: status} of a read-only ASC MHL verify of `card`."""
    return {e.path: str(e.status) for e in verify_ascmhl(card).entries}


def file_paths(manifest):
    return [e.text for e in etree.parse(str(manifest)).iter("file")]


class TestDialectDetection:
    def test_classic_only_item_rewrites_the_classic_mhl(self, tmp_path):
        card = tmp_path / "A001"
        manifest = classic_card(card)
        result = rename(card / "Clips" / "a.mov", card / "Clips" / "c.mov")
        assert result.code == 0
        assert result.generation is None
        assert [Path(e.path) for e in result.edits] == [manifest]
        assert "Clips/c.mov" in file_paths(manifest)

    def test_asc_only_item_appends_a_generation(self, tmp_path):
        card = make_package(tmp_path / "A001", FILES)
        result = rename(card / "Clips" / "a.mov", card / "Clips" / "c.mov")
        assert result.code == 0
        assert result.edits == []
        assert result.generation is not None
        assert result.generation.parent == card / "ascmhl"
        assert verify_ascmhl(card).code == 0

    def test_classic_mhl_beside_a_history_that_does_not_record_the_item(self, tmp_path):
        """
        A history above that records nothing at the item leaves the rename
        classic-only.
        """
        card = tmp_path / "A001"
        make_package(card, {"other.mov": b"o"})
        (card / "Clips").mkdir()
        manifest = classic_card(card / "Clips")
        result = rename(card / "Clips" / "Clips" / "a.mov", card / "Clips" / "Clips" / "c.mov")
        assert result.code == 0
        assert result.generation is None
        assert [Path(e.path) for e in result.edits] == [manifest]

    def test_item_nothing_records_is_refused(self, tmp_path):
        card = tmp_path / "A001"
        make_tree(card, {"loose.mov": b"l"})
        with pytest.raises(MhlError, match="is not recorded in any ASC MHL history or classic MHL above it"):
            rename(card / "loose.mov", card / "l2.mov")


class TestDualWritten:
    def test_rename_updates_both_dialects(self, tmp_path):
        card, manifest = dual_card(tmp_path)
        result = rename(card / "Clips", card / "Footage")
        assert result.code == 0
        assert [r.code for r in result.reports] == [0, 0]
        assert [Path(e.path) for e in result.edits] == [manifest]
        assert result.generation is not None
        assert sorted(file_paths(manifest)) == ["Footage/a.mov", "Footage/b.mov"]
        assert verify_classic(str(manifest)).code == 0
        assert asc_findings(card) == {"Footage/a.mov": "ok", "Footage/b.mov": "ok", manifest.name: "new"}

    def test_failed_asc_verification_leaves_everything_untouched(self, tmp_path):
        """
        Same size, other bytes: the classic stat gate passes, the ASC MHL hash
        check does not.
        """
        card, _manifest = dual_card(tmp_path)
        (card / "Clips" / "a.mov").write_bytes(b"AAAA")
        before = snapshot(card)
        result = rename(card / "Clips", card / "Footage")
        assert result.code == 11
        assert result.edits == []
        assert result.generation is None
        assert snapshot(card) == before

    def test_failed_classic_gate_leaves_everything_untouched(self, tmp_path):
        card, _manifest = dual_card(tmp_path)
        (card / "Clips" / "b.mov").write_bytes(b"bbbbbb")
        before = snapshot(card)
        result = rename(card / "Clips", card / "Footage")
        assert result.code == 13  # the classic stat gate is a size-only check
        assert snapshot(card) == before

    def test_classic_mhl_recorded_by_the_history_is_refused(self, tmp_path):
        """
        The history would keep the old hash of the rewritten classic MHL:
        refused before anything changes.
        """
        card = tmp_path / "A001"
        classic_card(card)
        make_package(card, {})  # records the classic MHL as media
        before = snapshot(card)
        with pytest.raises(MhlError, match="is recorded in the ASC MHL history at"):
            rename(card / "Clips" / "a.mov", card / "Clips" / "c.mov")
        assert snapshot(card) == before

    def test_classic_mhl_recording_the_chain_is_refused(self, tmp_path):
        """
        A rename generation rewrites the chain file a classic MHL recorded:
        refused before anything changes.
        """
        card = make_package(tmp_path / "A001", FILES)
        seal_classic(str(card), ["xxh64"])  # records ascmhl/ascmhl_chain.xml
        before = snapshot(card)
        with pytest.raises(MhlError, match="which the ASC MHL rename generation rewrites"):
            rename(card / "Clips" / "a.mov", card / "Clips" / "c.mov")
        assert snapshot(card) == before

    def test_failed_generation_write_rolls_the_move_back(self, tmp_path, monkeypatch):
        card, _manifest = dual_card(tmp_path)
        before = snapshot(card)

        def no_space(*_args, **_kwargs):
            raise OSError(28, "No space left on device")

        monkeypatch.setattr(ascmhl_ops, "append_generation", no_space)
        with pytest.raises(MhlError, match="the rename was undone"):
            rename(card / "Clips", card / "Footage")
        assert snapshot(card) == before
        assert not any(p.name.endswith(".tmp") for p in card.iterdir())

    def test_failed_classic_swap_removes_the_generation_and_rolls_back(self, tmp_path, monkeypatch):
        card, _manifest = dual_card(tmp_path)
        before = snapshot(card)
        real_replace = os.replace

        def fails_for_mhl(src, dst):
            if str(dst).endswith(".mhl") and "ascmhl" not in str(dst):
                raise OSError(28, "No space left on device")
            real_replace(src, dst)

        monkeypatch.setattr(classic_rename.os, "replace", fails_for_mhl)
        with pytest.raises(MhlError, match="the rename was undone"):
            rename(card / "Clips", card / "Footage")
        monkeypatch.undo()
        assert snapshot(card) == before
