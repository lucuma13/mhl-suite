"""
ASC MHL diff / rename / flatten.

Diff never hashes (spec 5.6.3); rename records previousPath in one new
generation of the closest enclosing history (spec 5.6.6 + 5.3.2); flatten
consolidates the earliest usable hash per (file, format) into a standalone
packing list with a collection entry (spec 5.6.7 + 5.5). Interop: the
reference `ascmhl` library must keep verifying packages after our renames.
"""

import errno
import os
import re
import sys

import pytest
from ascmhl import commands
from click.testing import CliRunner
from lxml import etree

from mhl_suite import ascmhl_history, hashing
from mhl_suite.algorithms import ASC_FORMATS
from mhl_suite.ascmhl_generate import AscmhlGenerateError, GenerateOptions, generate_ascmhl
from mhl_suite.ascmhl_ops import diff_ascmhl, flatten_ascmhl
from mhl_suite.errors import MhlError
from mhl_suite.rename import rename
from mhl_suite.subset import Subset, SubsetError
from mhl_suite.verify import ErrorKind, Status, SubsetScope
from mhl_suite.xsd_check import ascmhl_schema_report
from tests.helpers import asc_hash_record, make_asc_package, make_tree, statuses

XXH64_X = "5c80c09683041123"  # xxh64 of b"x"


def generate(root, algorithms=("xxh64",), directory_hashes=False):
    return generate_ascmhl(root, GenerateOptions(algorithms=algorithms, directory_hashes=directory_hashes))


def generated_tree(tmp_path, spec, directory_hashes=False):
    root = tmp_path / "pkg"
    make_tree(root, spec)
    generate(root, directory_hashes=directory_hashes)
    return root


class TestDiff:
    def test_clean_package_diffs_empty(self, tmp_path):
        root = generated_tree(tmp_path, {"Clips/a.mov": b"aa"})
        report = diff_ascmhl(root)
        assert (report.code, report.entries) == (0, [])

    def test_reports_unknown_and_missing_without_hashing(self, tmp_path, monkeypatch):
        root = generated_tree(tmp_path, {"Clips/a.mov": b"aa", "Clips/b.mov": b"bb"})
        (root / "new.txt").write_bytes(b"n")
        (root / "Clips" / "b.mov").unlink()
        (root / "Clips" / "a.mov").write_bytes(b"zz")  # same size: content is invisible to diff

        real_get_hashes = hashing.get_hashes

        def _manifests_only(filepath, *args, **kwargs):
            # The chain gate may re-hash the (small) manifest files themselves;
            # media files must never be read.
            assert "/ascmhl/" in str(filepath).replace("\\", "/"), f"diff hashed media: {filepath}"
            return real_get_hashes(filepath, *args, **kwargs)

        monkeypatch.setattr(hashing, "get_hashes", _manifests_only)
        report = diff_ascmhl(root)
        assert report.code == 10
        assert statuses(report) == {"new.txt": Status.NEW, "Clips/b.mov": Status.MISSING}

    def test_missing_only_is_exit_10(self, tmp_path):
        root = generated_tree(tmp_path, {"a.txt": b"x"})
        (root / "a.txt").unlink()
        assert diff_ascmhl(root).code == 10

    def test_unrecorded_size_is_not_a_finding(self, tmp_path):
        # <size> is optional in ASC MHL: a record without one is existence-checked only.
        root = tmp_path / "pkg"
        make_tree(root, {"a.txt": b"x"})
        make_asc_package(root, [[asc_hash_record("a.txt", XXH64_X, "original")]])
        (root / "a.txt").write_bytes(b"xx")
        report = diff_ascmhl(root)
        assert (report.code, report.entries) == (0, [])

    def test_flattened_manifest_diffs_against_its_root(self, tmp_path):
        root = generated_tree(tmp_path, {"Clips/a.mov": b"aa", "Clips/b.mov": b"bb"})
        packinglist = flatten_ascmhl(root, tmp_path / "flat").packinglist
        assert diff_ascmhl(root, manifest=packinglist).code == 0
        (root / "Clips" / "b.mov").unlink()
        (root / "extra.txt").write_bytes(b"e")
        report = diff_ascmhl(root, manifest=packinglist)
        assert report.code == 10
        assert statuses(report) == {"extra.txt": Status.NEW, "Clips/b.mov": Status.MISSING}

    @pytest.mark.skipif(sys.platform == "win32" or os.getuid() == 0, reason="POSIX file modes, not root")
    def test_unreadable_directory_is_an_error_not_silence(self, tmp_path):
        root = generated_tree(tmp_path, {"a.txt": b"x"})
        locked = root / "locked"
        locked.mkdir()
        locked.chmod(0o000)
        try:
            report = diff_ascmhl(root)
        finally:
            locked.chmod(0o755)
        assert (report.code, report.notices) == (13, [])
        (entry,) = report.entries
        assert (entry.path, entry.status, entry.error) == ("locked", Status.ERROR, ErrorKind.IO)
        assert entry.detail == "cannot scan directory: Permission denied"

    def test_history_integrity_failures_surface_like_verify(self, tmp_path):
        root = generated_tree(tmp_path, {"a.txt": b"x"})
        (root / "ascmhl" / "ascmhl_chain.xml").unlink()
        assert diff_ascmhl(root).code == 32
        assert diff_ascmhl(tmp_path).code == 30


class TestRenameFile:
    def test_rename_records_previous_path_and_stays_verifiable(self, tmp_path):
        root = generated_tree(tmp_path, {"Clips/a.mov": b"aa"})
        result = rename(root / "Clips" / "a.mov", root / "Clips" / "b.mov")
        manifest = result.generation

        assert result.code == 0
        assert manifest is not None
        assert not (root / "Clips" / "a.mov").exists()
        assert (root / "Clips" / "b.mov").exists()
        text = manifest.read_text()
        assert "<previousPath>Clips/a.mov</previousPath>" in text
        assert 'action="verified"' in text
        assert ascmhl_schema_report(str(manifest))[0] == 0
        assert ascmhl_history.verify_ascmhl(root).code == 0

    def test_rename_chain_across_generations_resolves(self, tmp_path):
        root = generated_tree(tmp_path, {"a.mov": b"aa"})
        rename(root / "a.mov", root / "b.mov")
        rename(root / "b.mov", root / "c.mov")
        report = ascmhl_history.verify_ascmhl(root)
        assert report.code == 0
        assert statuses(report) == {"c.mov": Status.OK}

    def test_reference_tool_verifies_after_our_rename(self, tmp_path):
        root = generated_tree(tmp_path, {"Clips/a.mov": b"aa"})
        rename(root / "Clips" / "a.mov", root / "Clips" / "b.mov")
        result = CliRunner().invoke(commands.verify, [str(root)])
        assert result.exit_code == 0, result.output

    def test_tampered_file_aborts_the_rename_and_reports_11(self, tmp_path):
        root = generated_tree(tmp_path, {"a.mov": b"aa"})
        (root / "a.mov").write_bytes(b"XX")
        generations = len(list((root / "ascmhl").glob("*.mhl")))
        result = rename(root / "a.mov", root / "b.mov")

        assert result.code == 11
        assert result.generation is None
        assert (root / "a.mov").exists()  # nothing moved
        assert not (root / "b.mov").exists()
        assert len(list((root / "ascmhl").glob("*.mhl"))) == generations  # nothing written

    def test_directory_rename_aborts_whole_move_on_one_tampered_file(self, tmp_path):
        root = generated_tree(tmp_path, {"Clips/a.mov": b"aa", "Clips/b.mov": b"bb"})
        (root / "Clips" / "b.mov").write_bytes(b"XX")
        result = rename(root / "Clips", root / "Footage")

        assert result.code == 11
        assert result.generation is None
        assert (root / "Clips" / "a.mov").exists()
        assert not (root / "Footage").exists()

    def test_case_only_rename(self, tmp_path):
        """
        On a case-insensitive volume the new name resolves to the old entry;
        that is not a clash.
        """
        root = generated_tree(tmp_path, {"clip.mov": b"aa"})
        if not (root / "CLIP.mov").exists():
            pytest.skip("volume is case-sensitive")
        result = rename(root / "clip.mov", root / "CLIP.mov")
        assert (result.code, result.generation is not None) == (0, True)
        assert "CLIP.mov" in os.listdir(root)
        assert ascmhl_history.verify_ascmhl(root).code == 0

    def test_rename_updates_only_the_closest_history(self, tmp_path):
        base = tmp_path / "day"
        make_tree(base, {"A001/c1.mov": b"c1", "loose.txt": b"l"})
        generate(base / "A001")
        generate(base)
        parent_generations = len(list((base / "ascmhl").glob("*.mhl")))
        child_generations = len(list((base / "A001" / "ascmhl").glob("*.mhl")))
        rename(base / "A001" / "c1.mov", base / "A001" / "c2.mov")

        assert len(list((base / "A001" / "ascmhl").glob("*.mhl"))) == child_generations + 1
        assert len(list((base / "ascmhl").glob("*.mhl"))) == parent_generations  # no upward propagation
        assert ascmhl_history.verify_ascmhl(base / "A001").code == 0


class TestRenameDirectory:
    def test_directory_rename_copies_dir_hashes_and_maps_children(self, tmp_path):
        root = tmp_path / "pkg"
        make_tree(root, {"Clips/a.mov": b"aa", "Clips/Sub/b.mov": b"bb"})
        (root / "Clips" / "Empty").mkdir()  # recorded too, so it doesn't block the copy
        generate(root, directory_hashes=True)
        result = rename(root / "Clips", root / "Footage")
        manifest = result.generation

        assert result.code == 0
        assert manifest is not None
        text = manifest.read_text()
        dirhash = re.search(r"<directoryhash>.*?<path>Footage</path>.*?</directoryhash>", text, re.DOTALL)
        assert dirhash is not None
        assert "<previousPath>Clips</previousPath>" in dirhash.group(0)
        assert "<xxh64" in dirhash.group(0)  # nothing changed beneath it: the recorded pair is copied
        assert "action=" not in dirhash.group(0)  # copied values, unlabeled like every directory hash
        assert "<previousPath>Clips/a.mov</previousPath>" in text
        assert "<previousPath>Clips/Sub/b.mov</previousPath>" in text
        assert ascmhl_history.verify_ascmhl(root).code == 0

    @pytest.mark.parametrize(
        "change", ["added file", "added empty folder", "removed empty folder", "unreadable folder"]
    )
    def test_stale_directory_hashes_are_not_carried_forward(self, tmp_path, change):
        """
        The copy is only as good as the recorded values. A change beneath the
        directory that the rename itself never reads - a file added since the
        last generation, an empty folder added or removed, a folder it cannot
        list - changes the directory's hashes, so the copied pair would be a
        lie.
        """
        if change == "unreadable folder" and (sys.platform == "win32" or os.getuid() == 0):
            pytest.skip("POSIX file modes, not root")
        root = tmp_path / "pkg"
        make_tree(root, {"Clips/a.mov": b"aa"})
        clips = root / "Clips"
        (clips / "Old").mkdir()
        (clips / "Locked").mkdir()
        generate(root, directory_hashes=True)
        if change == "added file":
            (clips / "new.mov").write_bytes(b"nn")  # never recorded
        elif change == "added empty folder":
            (clips / "Empty").mkdir()
        elif change == "removed empty folder":
            (clips / "Old").rmdir()
        else:
            (clips / "Locked" / "x.mov").write_bytes(b"xx")
            (clips / "Locked").chmod(0o000)

        try:
            renamed = rename(clips, root / "Footage")
        finally:
            for locked in (clips / "Locked", root / "Footage" / "Locked"):
                if locked.exists():
                    locked.chmod(0o755)
        manifest = renamed.generation
        assert renamed.code == 0
        assert manifest is not None
        dirhash = re.search(
            r"<directoryhash>.*?<path>Footage</path>.*?</directoryhash>", manifest.read_text(), re.DOTALL
        )
        assert dirhash is not None
        assert "<previousPath>Clips</previousPath>" in dirhash.group(0)  # the rename is still tracked
        assert "<xxh64" not in dirhash.group(0), "a pair that no longer describes the directory must not be asserted"
        assert ascmhl_schema_report(str(manifest))[0] == 0

        # The next generation records the directory as it really is.
        result = generate(root, directory_hashes=True)
        text = result.manifests_written[-1].read_text()
        # generate writes the path with its date attributes; rename writes it bare.
        fresh = re.search(r"<directoryhash>.*?<path[^>]*>Footage</path>.*?</directoryhash>", text, re.DOTALL)
        assert fresh is not None
        assert "<xxh64" in fresh.group(0)

    def test_a_generation_without_directory_hashes_also_blocks_the_copy(self, tmp_path):
        """
        The same hazard from the other direction: the newest records are newer
        than the newest directory hashes, so those hashes are already behind.
        """
        root = generated_tree(tmp_path, {"Clips/a.mov": b"aa"}, directory_hashes=True)
        (root / "Clips" / "b.mov").write_bytes(b"bb")
        generate_ascmhl(root, GenerateOptions(algorithms=("xxh64",)))

        manifest = rename(root / "Clips", root / "Footage").generation
        assert manifest is not None
        dirhash = re.search(
            r"<directoryhash>.*?<path>Footage</path>.*?</directoryhash>", manifest.read_text(), re.DOTALL
        )
        assert dirhash is not None
        assert "<previousPath>Clips</previousPath>" in dirhash.group(0)
        assert "<xxh64" not in dirhash.group(0)

    def test_a_directory_recorded_without_hashes_still_tracks_the_rename(self, tmp_path):
        """
        `ascmhl create -n` records directories with empty content/structure, and
        so does our own guard. The rename must still map the old path to the new
        one - without that record the old path stays recorded and every later
        verify reports it missing.
        """
        root = generated_tree(tmp_path, {"Clips/a.mov": b"aa"}, directory_hashes=True)
        # Restate the directory the way a -n history does: recorded, no hashes.
        manifest = max((root / "ascmhl").glob("[0-9]*.mhl"))
        text = manifest.read_text()
        manifest.write_text(re.sub(r"<content>.*?</content>", "<content/>", text, flags=re.DOTALL))
        text = manifest.read_text()
        manifest.write_text(re.sub(r"<structure>.*?</structure>", "<structure/>", text, flags=re.DOTALL))

        # the chain records the manifest's hash, so re-chain it before loading
        chain = root / "ascmhl" / "ascmhl_chain.xml"
        digest = hashing.get_hashes(str(manifest), [ASC_FORMATS["c4"].factory])[0]
        chain.write_text(re.sub(r"<c4>[^<]+</c4>", f"<c4>{digest}</c4>", chain.read_text()))

        result = rename(root / "Clips", root / "Footage")
        new_manifest = result.generation
        assert result.code == 0
        assert new_manifest is not None
        dirhash = re.search(
            r"<directoryhash>.*?<path>Footage</path>.*?</directoryhash>", new_manifest.read_text(), re.DOTALL
        )
        assert dirhash is not None, "the rename must be recorded even with no hashes to carry"
        assert "<previousPath>Clips</previousPath>" in dirhash.group(0)
        assert ascmhl_history.verify_ascmhl(root).code == 0, "the old path must not read as missing"

    def test_reference_tool_verifies_after_our_directory_rename(self, tmp_path):
        root = generated_tree(tmp_path, {"Clips/a.mov": b"aa"}, directory_hashes=True)
        rename(root / "Clips", root / "Footage")
        result = CliRunner().invoke(commands.verify, [str(root)])
        assert result.exit_code == 0, result.output


class TestRenameValidation:
    def test_rejects_crossing_history_boundaries(self, tmp_path):
        base = tmp_path / "day"
        make_tree(base, {"A001/c1.mov": b"c1", "loose.txt": b"l"})
        generate(base / "A001")
        generate(base)
        with pytest.raises(AscmhlGenerateError, match="across ASC MHL history boundaries"):
            rename(base / "A001" / "c1.mov", base / "c1.mov")

    def test_a_deleted_recorded_file_aborts_the_rename(self, tmp_path):
        """
        A file the history records but disk no longer has is a finding, not a
        traceback: the rename aborts with nothing moved and no generation
        written, exactly as a mismatch does.
        """
        root = generated_tree(tmp_path, {"Clips/a.mov": b"aa", "Clips/b.mov": b"bb"})
        (root / "Clips" / "b.mov").unlink()

        result = rename(root / "Clips", root / "Footage")

        (report,) = result.reports
        assert result.generation is None
        assert report.code == 10  # missing, not 11
        assert statuses(report) == {"Clips/a.mov": Status.OK, "Clips/b.mov": Status.MISSING}
        assert not (root / "Footage").exists(), "nothing may move when the rename aborts"
        assert len(list((root / "ascmhl").glob("[0-9]*.mhl"))) == 1, "no generation may be written on abort"

    def test_a_file_with_no_usable_hash_aborts_the_rename(self, tmp_path):
        """
        A recorded file whose entries are all `failed` cannot be verified, so it
        fails like a mismatch. Skipped, it would move without a previousPath
        record, leaving the history naming its old path.
        """
        root = tmp_path / "pkg"
        make_tree(root, {"Clips/a.mov": b"x", "Clips/b.mov": b"x"})
        good = asc_hash_record("Clips/a.mov", XXH64_X, "original")
        unusable = asc_hash_record("Clips/b.mov", XXH64_X, "failed")
        make_asc_package(root, [[good, unusable]])

        result = rename(root / "Clips", root / "Footage")

        (report,) = result.reports
        assert (report.code, result.generation) == (11, None)
        assert {e.path: (e.status, e.error) for e in report.entries} == {
            "Clips/a.mov": (Status.OK, None),
            "Clips/b.mov": (Status.ERROR, ErrorKind.UNUSABLE_HASH),
        }
        assert not (root / "Footage").exists(), "nothing may move when the rename aborts"
        assert len(list((root / "ascmhl").glob("[0-9]*.mhl"))) == 1, "no generation may be written on abort"

    def test_rejects_unrecorded_items_and_ascmhl_targets(self, tmp_path):
        root = generated_tree(tmp_path, {"a.txt": b"x"})
        (root / "unrecorded.txt").write_bytes(b"u")
        with pytest.raises(MhlError, match="is not recorded in any ASC MHL history or classic MHL above it"):
            rename(root / "unrecorded.txt", root / "u2.txt")
        with pytest.raises(AscmhlGenerateError, match="ascmhl folder"):
            rename(root / "a.txt", root / "ascmhl" / "a.txt")


class TestFlatten:
    def test_flatten_produces_valid_packinglist_and_collection(self, tmp_path):
        root = generated_tree(tmp_path, {"Clips/a.mov": b"aa", "top.txt": b"t"})
        generate(root)  # a second generation to consolidate
        flattened = flatten_ascmhl(root, tmp_path / "out")
        packinglist, collection = flattened.packinglist, flattened.collection

        assert re.fullmatch(r"packinglist__\d{4}-\d{2}-\d{2}_\d{6}Z\.mhl", packinglist.name)
        assert collection.name == "ascmhl_collection.xml"
        assert ascmhl_schema_report(str(packinglist))[0] == 0
        assert ascmhl_schema_report(str(collection), directory_file=True)[0] == 0
        text = packinglist.read_text()
        assert "<process>flatten</process>" in text
        assert "<roothash>" not in text
        assert "<directoryhash>" not in text  # dir hashes are not consolidated

    def test_earliest_entry_per_format_wins_with_action_preserved(self, tmp_path):
        # gen1 xxh64 original; gen2 adds md5 (verified) next to xxh64 verified.
        # The flattened record keeps gen1's xxh64 as original and gen2's md5.
        root = generated_tree(tmp_path, {"a.mov": b"aa"})
        generate(root, algorithms=("md5",))
        packinglist = flatten_ascmhl(root, tmp_path / "out").packinglist
        record = etree.parse(str(packinglist)).find("{*}hashes/{*}hash")
        assert record is not None
        actions = {c.tag.rpartition("}")[2]: c.get("action") for c in record if c.get("action")}
        assert actions == {"xxh64": "original", "md5": "verified"}

    def test_failed_entries_never_transfer(self, tmp_path):
        root = tmp_path / "pkg"
        make_tree(root, {"a.txt": b"x"})
        make_asc_package(
            root,
            [
                [asc_hash_record("a.txt", "0" * 16, "failed", size=1)],
                [asc_hash_record("a.txt", XXH64_X, "verified", size=1)],
            ],
        )
        packinglist = flatten_ascmhl(root, tmp_path / "out").packinglist
        text = packinglist.read_text()
        assert 'action="failed"' not in text
        assert XXH64_X in text

    def test_path_attributes_fold_per_attribute_over_vouching_records(self, tmp_path):
        # gen1 recorded a creationdate; gen2 (a verify run on a platform with
        # no birth time) did not, but carries a newer lastmodificationdate.
        # The flattened record keeps gen1's creationdate and takes gen2's
        # lastmodificationdate - the most recent vouching record *per attribute*.
        root = tmp_path / "pkg"
        make_tree(root, {"a.txt": b"x"})
        make_asc_package(
            root,
            [
                [
                    asc_hash_record(
                        "a.txt",
                        XXH64_X,
                        "original",
                        size=1,
                        creation_date="2026-03-01T10:00:00+00:00",
                        last_modification_date="2026-03-01T10:00:00+00:00",
                    )
                ],
                [
                    asc_hash_record(
                        "a.txt", XXH64_X, "verified", size=1, last_modification_date="2026-09-02T10:00:00+00:00"
                    )
                ],
            ],
        )
        packinglist = flatten_ascmhl(root, tmp_path / "out").packinglist
        path = etree.parse(str(packinglist)).find("{*}hashes/{*}hash/{*}path")
        assert path is not None
        assert path.get("creationdate") == "2026-03-01T10:00:00+00:00"
        assert path.get("lastmodificationdate") == "2026-09-02T10:00:00+00:00"

    def test_failed_rename_record_still_links_the_file_history(self, tmp_path):
        # A legacy record: the rename was performed although its verification
        # failed (rename now aborts on mismatch). previousPath is an edge in
        # the lineage walk whatever the record's action, so b.txt still resolves
        # to a.txt's original hash and verifies - but the record did not vouch,
        # so the flattened manifest carries neither its digest nor its
        # previousPath.
        root = tmp_path / "pkg"
        make_tree(root, {"b.txt": b"x"})
        make_asc_package(
            root,
            [
                [asc_hash_record("a.txt", XXH64_X, "original", size=1)],
                [asc_hash_record("b.txt", "0" * 16, "failed", size=1, previous_path="a.txt")],
            ],
        )
        report = ascmhl_history.verify_ascmhl(root)
        assert statuses(report) == {"b.txt": Status.OK}
        packinglist = flatten_ascmhl(root, tmp_path / "out").packinglist
        record = etree.parse(str(packinglist)).find("{*}hashes/{*}hash")
        assert record is not None
        assert record.findtext("{*}path") == "b.txt"
        assert record.findtext("{*}xxh64") == XXH64_X
        assert record.find("{*}previousPath") is None

    def test_flatten_covers_nested_histories_and_renames(self, tmp_path):
        base = tmp_path / "day"
        make_tree(base, {"A001/c1.mov": b"c1", "loose.txt": b"l"})
        generate(base / "A001")
        generate(base)
        rename(base / "A001" / "c1.mov", base / "A001" / "c2.mov")
        packinglist = flatten_ascmhl(base, tmp_path / "out").packinglist
        text = packinglist.read_text()
        assert "<path" in text
        assert "A001/c2.mov" in text  # nested file under its final name
        assert "<previousPath>A001/c1.mov</previousPath>" in text
        assert "loose.txt" in text

    def test_collection_sequencenr_continues_across_flattens(self, tmp_path):
        root = generated_tree(tmp_path, {"a.txt": b"x"})
        flatten_ascmhl(root, tmp_path / "out")
        collection = flatten_ascmhl(root, tmp_path / "out").collection
        numbers = [el.get("sequencenr") for el in etree.parse(str(collection)).iter("{*}hashlist")]
        assert numbers == ["1", "2"]

    def test_source_history_is_not_modified(self, tmp_path):
        root = generated_tree(tmp_path, {"a.txt": b"x"})
        before = sorted(p.name for p in (root / "ascmhl").iterdir())
        flatten_ascmhl(root, tmp_path / "out")
        assert sorted(p.name for p in (root / "ascmhl").iterdir()) == before

    def test_unwritable_collection_fails_cleanly_and_leaves_no_packinglist(self, tmp_path, monkeypatch):
        """
        The collection is replaced atomically, so a failed update keeps the
        previous one.
        """
        root = generated_tree(tmp_path, {"a.txt": b"x"})
        out = tmp_path / "out"
        collection = flatten_ascmhl(root, out).collection
        before = {p.name: p.read_bytes() for p in out.iterdir()}

        def no_space(*_args):
            raise OSError(errno.ENOSPC, "No space left on device")

        monkeypatch.setattr(os, "replace", no_space)
        with pytest.raises(AscmhlGenerateError, match="cannot be written: No space left on device") as exc:
            flatten_ascmhl(root, out)
        assert (exc.value.code, exc.value.subject) == (1, str(collection))
        assert {p.name: p.read_bytes() for p in out.iterdir()} == before

    def test_a_subset_flatten_copies_the_covered_records_only(self, tmp_path):
        """
        Spec 5.6.7: the flattened manifest "may cover ... just a (user-defined)
        subset" - a folder, a file, a file inside a nested History - matched
        against the records alone, since a flatten reads no media.
        """
        base = tmp_path / "day"
        make_tree(base, {"A001/c1.mov": b"c1", "A001/c2.mov": b"c2", "B002/c3.mov": b"c3", "loose.txt": b"l"})
        generate(base / "B002")
        generate(base)
        (base / "A001" / "late.mov").write_bytes(b"late")  # on disk, unrecorded: matches nothing
        subset = Subset.parse([base / "A001", base / "B002" / "c3.mov"], base)
        flattened = flatten_ascmhl(base, tmp_path / "out", subset=subset)
        recorded = [el.text for el in etree.parse(str(flattened.packinglist)).iterfind("{*}hashes/{*}hash/{*}path")]
        assert recorded == ["A001/c1.mov", "A001/c2.mov", "B002/c3.mov"]
        assert flattened.subset == SubsetScope(("A001", "B002/c3.mov"), selected=3, total=4)
        assert ascmhl_schema_report(str(flattened.packinglist))[0] == 0
        # The packing list verifies its subset; the rest of the data set reads as unknown files (spec 5.6.4).
        assert ascmhl_history.verify_ascmhl(base, manifest=flattened.packinglist).code == 21

    def test_a_subset_path_matching_no_record_is_refused_before_anything_is_written(self, tmp_path):
        base = tmp_path / "day"
        make_tree(base, {"A001/c1.mov": b"c1", "loose.txt": b"l"})
        generate(base)
        (base / "A001" / "late.mov").write_bytes(b"late")
        out = tmp_path / "out"
        flatten_ascmhl(base, out)
        before = {p.name: p.read_bytes() for p in out.iterdir()}
        subset = Subset.parse([base / "A001" / "c1.mov", base / "A001" / "late.mov", base / "ghost.mov"], base)
        with pytest.raises(SubsetError) as exc:
            flatten_ascmhl(base, out, subset=subset)
        assert exc.value.code == 2
        message = str(exc.value)
        assert f"'{base / 'A001' / 'late.mov'}' is not recorded in the history" in message
        assert f"'{base / 'ghost.mov'}' is neither recorded in the history nor on disk" in message
        assert "c1.mov" not in message
        assert {p.name: p.read_bytes() for p in out.iterdir()} == before
