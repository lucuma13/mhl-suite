"""
Classic MHL rename: the item moves and every classic manifest above it that
records it has its <file> paths rewritten.
"""

import os
import unicodedata
from datetime import UTC, datetime
from pathlib import Path

import pytest
from lxml import etree

from mhl_suite import __version__, classic_rename, hashing
from mhl_suite.classic_seal import seal_classic
from mhl_suite.classic_verify import verify_classic
from mhl_suite.errors import MhlError
from mhl_suite.record import iso_timestamp
from mhl_suite.rename import rename
from mhl_suite.verify import Status
from mhl_suite.xsd_check import classic_schema_report
from tests.helpers import make_tree, statuses

FIXTURES = Path(__file__).parent / "fixtures"
NOTE = f"some files renamed by mhl-suite {__version__}"


def sealed(root, spec):
    make_tree(root, spec)
    return Path(seal_classic(str(root), ["xxh64"]).manifest_path)


def file_paths(manifest):
    return [e.text for e in etree.parse(str(manifest)).iter("file")]


def case_insensitive(directory):
    probe = directory / "CaseProbe"
    probe.write_bytes(b"")
    try:
        return (directory / "caseprobe").exists()
    finally:
        probe.unlink()


class TestRename:
    def test_file_rename_rewrites_only_its_file_path(self, tmp_path):
        card = tmp_path / "A001"
        manifest = sealed(card, {"Clips/a.mov": b"aa", "Clips/b.mov": b"bb"})
        before = manifest.read_bytes()

        result = rename(card / "Clips" / "a.mov", card / "Clips" / "c.mov")

        assert result.code == 0
        assert [(Path(e.path), e.renamed) for e in result.edits] == [(manifest, 1)]
        assert not (card / "Clips" / "a.mov").exists()
        assert (card / "Clips" / "c.mov").read_bytes() == b"aa"
        expected = before.replace(b"<file>Clips/a.mov</file>", b"<file>Clips/c.mov</file>")
        expected = expected.replace(b"</log>", f"\n{NOTE}</log>".encode())  # our seal writes a <log>
        assert manifest.read_bytes() == expected
        assert verify_classic(str(manifest)).code == 0

    def test_directory_rename_maps_every_entry_beneath_it(self, tmp_path):
        card = tmp_path / "A001"
        manifest = sealed(card, {"Clips/a.mov": b"aa", "Clips/Sub/b.mov": b"bb", "Clipsy/c.mov": b"cc"})

        result = rename(card / "Clips", card / "Footage")

        assert result.edits[0].renamed == 2
        assert file_paths(manifest) == ["Footage/Sub/b.mov", "Footage/a.mov", "Clipsy/c.mov"]
        assert verify_classic(str(manifest)).code == 0

    def test_third_party_manifest_keeps_every_other_byte(self, tmp_path):
        """
        Header, digests, <hashdate>, indentation and CRLF line endings of a
        manifest another tool wrote all survive: only the <file> texts change,
        plus a <log> closing the header since this one has none.
        """
        manifest = tmp_path / "silverstack.mhl"
        before = (FIXTURES / "silverstack_classicmhl_example.mhl").read_bytes().replace(b"\n", b"\r\n")
        manifest.write_bytes(before)
        tree = etree.parse(str(manifest))
        for h in tree.iter("hash"):
            media = tmp_path / h.findtext("file")
            media.parent.mkdir(parents=True, exist_ok=True)
            with open(media, "wb") as fh:
                fh.truncate(int(h.findtext("size") or 0))

        result = rename(tmp_path / "Card" / "Clip" / "A001", tmp_path / "Card" / "Clip" / "A001_reshoot")

        assert result.code == 0
        expected = before.replace(b"<file>Card/Clip/A001/", b"<file>Card/Clip/A001_reshoot/").replace(
            b"</finishdate>\r\n", f"</finishdate>\r\n    <log>{NOTE}</log>\r\n".encode(), 1
        )
        assert manifest.read_bytes() == expected
        assert classic_schema_report(str(manifest))[0] == 0

    def test_log_note_is_one_line_that_gains_each_new_version(self, tmp_path, monkeypatch):
        card = tmp_path / "A001"
        manifest = sealed(card, {"a.mov": b"aa"})
        rename(card / "a.mov", card / "b.mov")
        rename(card / "b.mov", card / "c.mov")  # same version: nothing added
        monkeypatch.setattr(classic_rename, "__version__", "11.4.0")  # contains the first as a substring
        rename(card / "c.mov", card / "d.mov")
        rename(card / "d.mov", card / "e.mov")

        log = etree.parse(str(manifest)).findtext("creatorinfo/log") or ""
        assert log.splitlines()[1:] == [f"{NOTE}, 11.4.0"]
        assert classic_schema_report(str(manifest))[0] == 0

    def test_empty_log_element_takes_the_note(self, tmp_path):
        card = tmp_path / "A001"
        manifest = sealed(card, {"a.mov": b"aa"})
        text = manifest.read_bytes()
        manifest.write_bytes(text[: text.index(b"<log>")] + b"<log/>" + text[text.index(b"</log>") + 6 :])
        rename(card / "a.mov", card / "b.mov")
        assert etree.parse(str(manifest)).findtext("creatorinfo/log") == NOTE

    def test_every_manifest_above_is_updated_and_inner_ones_left_alone(self, tmp_path):
        day = tmp_path / "day"
        inner = sealed(day / "A001" / "Clips", {"a.mov": b"aa"})
        top = Path(seal_classic(str(day / "A001"), ["xxh64"], str(day)).manifest_path)
        card = Path(seal_classic(str(day / "A001"), ["xxh64"]).manifest_path)
        inner_before = inner.read_bytes()

        result = rename(day / "A001" / "Clips", day / "A001" / "Footage")

        assert sorted(Path(e.path) for e in result.edits) == sorted([card, top])
        moved_inner = day / "A001" / "Footage" / inner.name
        assert moved_inner.read_bytes() == inner_before  # paths relative to itself: untouched
        for manifest in (moved_inner, card, top):
            assert verify_classic(str(manifest)).code == 0, manifest

    def test_content_is_not_rehashed_and_verify_still_catches_it(self, tmp_path, monkeypatch):
        """
        Same-size corruption passes the gate, and its recorded digest follows it
        to the new path where the next verify reports it.
        """
        card = tmp_path / "A001"
        manifest = sealed(card, {"a.mov": b"aa"})
        (card / "a.mov").write_bytes(b"XX")

        def no_hashing(*_args, **_kwargs):
            raise AssertionError("rename must not hash")

        monkeypatch.setattr(hashing, "run_hash_jobs", no_hashing)
        monkeypatch.setattr(hashing, "get_hashes", no_hashing)
        assert rename(card / "a.mov", card / "b.mov").code == 0
        monkeypatch.undo()

        report = verify_classic(str(manifest))
        assert report.code == 11
        assert statuses(report) == {"b.mov": Status.MISMATCH}

    @pytest.mark.parametrize(
        ("damage", "code", "status"),
        [(lambda f: f.unlink(), 10, Status.MISSING), (lambda f: f.write_bytes(b"longer"), 13, Status.MISMATCH)],
        ids=["missing", "resized"],
    )
    def test_failed_size_gate_aborts_with_nothing_changed(self, tmp_path, damage, code, status):
        card = tmp_path / "A001"
        manifest = sealed(card, {"Clips/a.mov": b"aa", "Clips/b.mov": b"bb"})
        before = manifest.read_bytes()
        damage(card / "Clips" / "b.mov")

        result = rename(card / "Clips", card / "Footage")

        (report,) = result.reports
        assert (report.code, result.edits) == (code, [])
        assert statuses(report) == {"Clips/a.mov": Status.OK, "Clips/b.mov": status}
        assert report.notices == ["[ERROR] rename aborted: size check failed, nothing was renamed"]
        assert (card / "Clips").is_dir()
        assert not (card / "Footage").exists()
        assert manifest.read_bytes() == before

    def test_recorded_name_matches_across_unicode_forms(self, tmp_path):
        nfd, nfc = unicodedata.normalize("NFD", "Clíps"), unicodedata.normalize("NFC", "Clíps")
        card = tmp_path / "A001"
        manifest = sealed(card, {f"{nfd}/a.mov": b"aa"})
        if not (card / nfc).exists():
            pytest.skip("volume is not normalization-insensitive")

        rename(card / nfc, card / "Footage")

        assert file_paths(manifest) == ["Footage/a.mov"]
        assert verify_classic(str(manifest)).code == 0

    def test_case_only_rename(self, tmp_path):
        card = tmp_path / "A001"
        manifest = sealed(card, {"clip.mov": b"aa"})
        if not case_insensitive(card):
            pytest.skip("volume is case-sensitive")

        assert rename(card / "clip.mov", card / "CLIP.mov").code == 0

        assert os.listdir(card).count("CLIP.mov") == 1
        assert file_paths(manifest) == ["CLIP.mov"]


class TestNestedManifests:
    """
    A folder sealed after the card inside it records the card's manifest. The
    rename rewrites that manifest, so its record above is re-hashed too.
    """

    def test_record_of_a_rewritten_manifest_is_rehashed(self, tmp_path):
        day = tmp_path / "day"
        make_tree(day / "A001", {"a.mov": b"aa"})
        card = Path(seal_classic(str(day / "A001"), ["xxh64", "md5"]).manifest_path)
        top = Path(seal_classic(str(day), ["xxh64", "md5"]).manifest_path)

        result = rename(day / "A001" / "a.mov", day / "A001" / "b.mov")

        (report,) = result.reports
        assert report.code == 0
        assert {Path(e.path): (e.renamed, e.rehashed) for e in result.edits} == {card: (1, 0), top: (1, 1)}
        assert statuses(report)[f"A001/{card.name}"] == Status.OK
        record = next(h for h in etree.parse(str(top)).iter("hash") if h.findtext("file") == f"A001/{card.name}")
        mtime = iso_timestamp(datetime.fromtimestamp(card.stat().st_mtime, UTC))
        assert record.findtext("hashdate") == record.findtext("lastmodificationdate") == mtime
        assert record.findtext("size") == str(card.stat().st_size)
        assert NOTE in (etree.parse(str(top)).findtext("creatorinfo/log") or "")
        for manifest in (card, top):
            assert verify_classic(str(manifest), algorithm="all").code == 0, manifest

    def test_refresh_cascades_to_every_level(self, tmp_path):
        week = tmp_path / "week"
        card = sealed(week / "day" / "A001", {"a.mov": b"aa"})
        day = Path(seal_classic(str(week / "day"), ["xxh64"]).manifest_path)
        top = Path(seal_classic(str(week), ["xxh64"]).manifest_path)

        rename(week / "day" / "A001" / "a.mov", week / "day" / "A001" / "b.mov")

        for manifest in (card, day, top):
            assert verify_classic(str(manifest)).code == 0, manifest

    def test_second_seal_of_the_same_card_is_refreshed(self, tmp_path):
        card_dir = tmp_path / "A001"
        first = sealed(card_dir, {"a.mov": b"aa"})
        second = Path(seal_classic(str(card_dir), ["xxh64"]).manifest_path)  # records `first`

        result = rename(card_dir / "a.mov", card_dir / "b.mov")

        assert {Path(e.path): (e.renamed, e.rehashed) for e in result.edits} == {first: (1, 0), second: (1, 1)}
        for manifest in (first, second):
            assert verify_classic(str(manifest)).code == 0, manifest

    def test_a_record_that_no_longer_matched_aborts_the_rename(self, tmp_path):
        """A mismatch that predates the rename is a finding, never overwritten."""
        day = tmp_path / "day"
        card = sealed(day / "A001", {"a.mov": b"aa"})
        top = Path(seal_classic(str(day), ["xxh64"]).manifest_path)
        card.write_bytes(card.read_bytes().replace(b"<hashlist", b"<!-- edited -->\n<hashlist", 1))
        before = {m: m.read_bytes() for m in (card, top)}

        result = rename(day / "A001" / "a.mov", day / "A001" / "b.mov")

        (report,) = result.reports
        assert (report.code, result.edits) == (11, [])
        assert statuses(report)[f"A001/{card.name}"] == Status.MISMATCH
        assert report.notices == ["[ERROR] rename aborted: MHL record check failed, nothing was renamed"]
        assert (day / "A001" / "a.mov").exists()
        assert {m: m.read_bytes() for m in (card, top)} == before


class TestRenameValidation:
    def test_rejects_unrecorded_existing_and_manifest_targets(self, tmp_path):
        card = tmp_path / "A001"
        manifest = sealed(card, {"a.mov": b"aa", "b.mov": b"bb", "Clips/c.mov": b"cc"})
        (card / "loose.mov").write_bytes(b"l")
        cases = [
            ((card / "loose.mov", card / "l2.mov"), "is not recorded in any ASC MHL history or classic MHL above it"),
            ((card / "a.mov", card / "b.mov"), "already exists"),
            ((card / "absent.mov", card / "x.mov"), "not found"),
            ((manifest, card / "x.mhl"), "rename moves media, not MHL manifests"),
            ((card / "a.mov", card / "a.mhl"), "rename moves media, not MHL manifests"),
            ((card / "Clips", card / "Clips" / "Sub"), "cannot move a directory into itself"),
            ((card / "a.mov", card / "nowhere" / "a.mov"), "is not a directory"),
        ]
        for (old, new), message in cases:
            with pytest.raises(MhlError, match=message):
                rename(old, new)
        assert (card / "a.mov").exists()

    def test_rejects_leaving_the_folder_of_a_recording_manifest(self, tmp_path):
        card = tmp_path / "A001"
        sealed(card, {"a.mov": b"aa"})
        with pytest.raises(MhlError, match="is outside the folder of"):
            rename(card / "a.mov", tmp_path / "a.mov")
        assert (card / "a.mov").exists()

    @pytest.mark.parametrize("odd", ["recording", "holding"])
    def test_manifest_it_cannot_edit_safely_blocks_the_rename(self, tmp_path, odd):
        """
        A comment holding <file> markup makes the regex and the parser disagree,
        so the manifest is refused with nothing renamed - whether it records the
        item, or only holds a record of an MHL the rename rewrites.
        """
        day = tmp_path / "day"
        card = sealed(day / "A001", {"a.mov": b"aa"})
        (day / "A001" / "a.mov").rename(tmp_path / "a.mov")
        top = Path(seal_classic(str(day), ["xxh64"]).manifest_path)  # records the card's MHL, not a.mov
        (tmp_path / "a.mov").rename(day / "A001" / "a.mov")
        if odd == "recording":
            card.write_bytes(card.read_bytes().replace(b"</hashlist>", b"<!-- <file>a.mov</file> -->\n</hashlist>"))
        else:
            top.write_bytes(top.read_bytes().replace(b"<file>A001/", b"<!-- <file>a<b</file> --><file>A001/", 1))
        before = {m: m.read_bytes() for m in (card, top)}

        with pytest.raises(MhlError, match="cannot be edited safely") as exc:
            rename(day / "A001" / "a.mov", day / "A001" / "b.mov")
        assert exc.value.code == 1
        assert (day / "A001" / "a.mov").exists()
        assert {m: m.read_bytes() for m in (card, top)} == before

    def test_failed_manifest_swap_rolls_everything_back(self, tmp_path, monkeypatch):
        day = tmp_path / "day"
        top = sealed(day / "A001", {"a.mov": b"aa"})
        top = top.rename(day / top.name)  # a second manifest one level up, recording A001/a.mov
        top.write_bytes(top.read_bytes().replace(b"<file>a.mov</file>", b"<file>A001/a.mov</file>"))
        card = Path(seal_classic(str(day / "A001"), ["xxh64"]).manifest_path)
        before = {m: m.read_bytes() for m in (card, top)}
        real_replace = os.replace
        calls = []

        def second_fails(src, dst):
            calls.append(dst)
            if len(calls) == 2:
                raise OSError(28, "No space left on device")
            real_replace(src, dst)

        monkeypatch.setattr(classic_rename.os, "replace", second_fails)
        with pytest.raises(MhlError, match="the rename was undone"):
            rename(day / "A001" / "a.mov", day / "A001" / "b.mov")
        monkeypatch.undo()

        assert (day / "A001" / "a.mov").exists()
        assert not (day / "A001" / "b.mov").exists()
        assert {m: m.read_bytes() for m in (card, top)} == before
        leftovers = [p.name for p in (*day.iterdir(), *(day / "A001").iterdir()) if p.name.endswith(".tmp")]
        assert leftovers == []
