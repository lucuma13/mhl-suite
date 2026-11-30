"""
mhl_suite.bucket over the in-process fake store: the listing as the tree the
engines walk, verify's and diff's findings from metadata alone, the schema
check and flatten over the mirrored manifests, and generate's appended
generations with their push rules. Histories are written by the real engine
on a local tree and "uploaded" into the fake bucket.
"""

import hashlib
import os
import re
from datetime import datetime

import pytest

from mhl_suite.algorithms import ALGORITHMS
from mhl_suite.ascmhl_generate import GenerateOptions, generate_ascmhl
from mhl_suite.ascmhl_history import HistoryError, load_history, verify_ascmhl
from mhl_suite.bucket import (
    BucketTree,
    diff_bucket,
    flatten_bucket,
    flatten_bucket_subset,
    generate_bucket,
    generate_bucket_subset,
    schema_check_bucket,
    seal_bucket,
    verify_bucket,
    verify_bucket_subset,
)
from mhl_suite.classic_seal import seal_classic
from mhl_suite.errors import MhlError
from mhl_suite.gcloud import BucketEntry, BucketUrl
from mhl_suite.record import iso_timestamp
from mhl_suite.subset import SubsetError
from mhl_suite.testing import make_mhl
from mhl_suite.verify import ErrorKind, Status, failure_label, render_verify_lines
from tests.fake_gcloud import FakeStore
from tests.helpers import make_tree, sealed_tree, upload_tree

CARD = {"Clips/a.mov": b"aaaa", "Clips/b.mov": b"bbbbbb", "notes.txt": b"n"}
URL = BucketUrl("bkt", "show/A001")
TIME_CREATED = "2026-10-12T13:00:09.418000+00:00"


def sealed(tmp_path, spec=CARD, *, name="A001", **options):
    """A local tree with a History the real engine wrote."""
    return sealed_tree(tmp_path / "local" / name, spec, **options)


def manifests(bucket, prefix):
    return [n for n in bucket.names(f"{prefix}/ascmhl") if n.endswith(".mhl")]


def one(store, url, **kwargs):
    """The single (label, report) of a non-recursive verify."""
    ((label, _kind, report),) = list(verify_bucket(store, url, **kwargs))
    return label, report


def by_path(report):
    return {e.path: e for e in report.entries}


def scope_label(report):
    """The `subset: N of M files` a subset report carries; None for a whole-data-set one."""
    return None if report.subset is None else report.subset.label


def history_of(bucket, prefix, tmp_path):
    """The bucket's History mirrored whole and loaded by the real loader."""
    mirror = tmp_path / "mirror" / prefix.rpartition("/")[2]
    bucket.rsync(prefix, mirror, None)
    return load_history(mirror)


@pytest.fixture
def store(tmp_path):
    return FakeStore(tmp_path / "buckets")


@pytest.fixture
def uploaded(store, tmp_path):
    """CARD sealed with md5 and uploaded under URL; returns the fake bucket."""
    bucket = store.bucket("bkt")
    upload_tree(bucket, sealed(tmp_path), URL.prefix)
    return bucket


class TestBucketTree:
    """
    The walk seam: the listing as osutils.walk_tree would see it on disk; the
    hash seam over md5 metadata.
    """

    def _tree(self, root, **kwargs):
        entries = [
            BucketEntry("p/"),
            BucketEntry("p/A/"),
            BucketEntry("p/A/a.mov", size=4, md5="0" * 32, mtime=1700000000.0),
            BucketEntry("p/B/Empty/"),
            BucketEntry("p/C/comp.mov", size=9, md5=None),
            BucketEntry("p/ascmhl/0001_p.mhl", size=1, md5="1" * 32),
            BucketEntry("p/ascmhl/ascmhl_chain.xml", size=1, md5="2" * 32, generation=42),
            BucketEntry("elsewhere/x.mov", size=1, md5="3" * 32),
        ]
        return BucketTree(root, BucketUrl("bkt", "p"), entries, **kwargs)

    def test_walk_builds_the_tree_the_engines_expect(self, tmp_path):
        tree = self._tree(tmp_path)
        top = tree.walk(str(tmp_path), skip=lambda _abs, rel, _is_dir: rel.startswith("ascmhl"))
        files = list(top.ordered_files())
        assert [(rel, st.st_size, st.st_mtime) for _abs, rel, st in files] == [
            ("A/a.mov", 4, 1700000000.0),
            ("C/comp.mov", 9, 0.0),
        ]
        assert files[0][0] == os.path.join(str(tmp_path), "A", "a.mov")
        assert {node.rel for node in top.walk()} == {"", "A", "B", "B/Empty", "C"}  # ascmhl skipped, empty kept
        assert (tree.history_folders, tree.chain_generation("ascmhl"), tree.chain_generation("B/ascmhl")) == (
            {"ascmhl"},
            42,
            0,
        )

    def test_walk_stops_at_nested_roots_and_serves_sub_roots(self, tmp_path):
        tree = self._tree(tmp_path)
        a_root = os.path.join(str(tmp_path), "A")
        top = tree.walk(str(tmp_path), skip=lambda *_: False, stop_at={a_root})
        a_node = next(node for node in top.walk() if node.rel == "A")
        assert (a_node.stopped, a_node.files) == (True, [])
        sub = tree.walk(a_root, skip=lambda *_: False)
        assert [(rel, st.st_size) for _abs, rel, st in sub.ordered_files()] == [("a.mov", 4)]

    def test_digests_answer_with_the_md5_metadata_only(self, tmp_path):
        tree = self._tree(tmp_path)
        md5 = ALGORITHMS["md5"].factory
        assert tree.digests(os.path.join(str(tmp_path), "A", "a.mov"), [md5]) == ["0" * 32]
        with pytest.raises(ValueError, match="only be verified by md5"):
            tree.digests(os.path.join(str(tmp_path), "A", "a.mov"), [ALGORITHMS["xxh64"].factory])
        with pytest.raises(OSError, match="carries no md5Hash"):
            tree.digests(os.path.join(str(tmp_path), "C", "comp.mov"), [md5])
        with pytest.raises(OSError, match="no such object"):
            tree.digests(os.path.join(str(tmp_path), "A", "gone.mov"), [md5])
        assert set(tree.precomputed()) == {"A/a.mov", "ascmhl/0001_p.mhl", "ascmhl/ascmhl_chain.xml"}

    def test_requiring_md5_aborts_the_walk_at_an_object_in_scope_without_one(self, tmp_path):
        tree = self._tree(tmp_path, require_md5=True)
        with pytest.raises(MhlError, match=re.escape("'gs://bkt/p/C/comp.mov' carries no md5Hash")):
            tree.walk(str(tmp_path), skip=lambda *_: False)
        tree.walk(str(tmp_path), skip=lambda _abs, rel, _is_dir: rel == "C")  # ignored: out of scope, no abort

    def test_names_no_tree_can_hold_are_skipped_and_reported(self, tmp_path):
        entries = [BucketEntry("p", size=1, md5="0" * 32), BucketEntry("p/a//b", size=1, md5="0" * 32)]
        tree = BucketTree(tmp_path, BucketUrl("bkt", "p"), entries)
        skipped = []
        top = tree.walk(
            str(tmp_path), skip=lambda *_: False, on_skip=lambda rel, why, warn: skipped.append((rel, why, warn))
        )
        assert list(top.ordered_files()) == []
        assert skipped == [("p", "irregular object name", False), ("a//b", "irregular object name", False)]


class TestVerifyBucket:
    def test_a_clean_bucket_verifies_from_metadata_alone(self, store, uploaded):
        label, report = one(store, URL)
        assert (label, report.code) == ("gs://bkt/show/A001", 0)
        entries = by_path(report)
        assert set(entries) == set(CARD)
        assert all(e.status == Status.OK and [c.tag for c in e.hashes] == ["md5"] for e in entries.values())
        assert entries["Clips/a.mov"].hashes[0].computed == hashlib.md5(b"aaaa").hexdigest()
        assert entries["Clips/b.mov"].actual_size == 6

    def test_recursive_verifies_every_history_under_the_prefix(self, store, tmp_path):
        bucket = store.bucket("bkt")
        upload_tree(bucket, sealed(tmp_path, name="A001"), "show/day/A001")
        upload_tree(bucket, sealed(tmp_path, {"x.txt": b"x"}, name="B002"), "show/day/B002")
        bucket.put("show/day/README.txt", b"stray")
        results = list(verify_bucket(store, BucketUrl("bkt", "show/day"), recursive=True))
        assert [(v.label, v.kind, v.report.code) for v in results] == [
            ("gs://bkt/show/day/A001", "asc", 0),
            ("gs://bkt/show/day/B002", "asc", 0),
        ]
        found = []
        assert list(verify_bucket(store, BucketUrl("bkt", "show/day"), on_nothing_found=found.append)) == []
        assert found == [2]  # the prefix itself holds no History: what -r reaches is told instead

    def test_an_xxh64_only_history_is_hash_not_stored_for_every_file(self, store, tmp_path):
        upload_tree(store.bucket("bkt"), sealed(tmp_path, algorithms=("xxh64",)), URL.prefix)
        _, report = one(store, URL)
        assert report.code == 11
        assert all(e.error == ErrorKind.HASH_NOT_STORED for e in report.entries)
        assert render_verify_lines(report, verbose=False) == [
            "[ERROR] requested hash md5 not stored for any of 3 files"
        ]

    def test_an_object_without_md5hash_cannot_be_verified(self, store, uploaded):
        uploaded.put("show/A001/Clips/a.mov", b"aaaa", composite=True)
        _, report = one(store, URL)
        entry = by_path(report)["Clips/a.mov"]
        assert (entry.status, entry.error, entry.detail) == (Status.ERROR, ErrorKind.IO, "object carries no md5Hash")
        assert report.code == 11
        assert "[ERROR] cannot verify Clips/a.mov: object carries no md5Hash" in render_verify_lines(
            report, verbose=False
        )

    def test_missing_objects_are_missing_and_all_missing_is_20(self, store, uploaded):
        uploaded.delete("show/A001/Clips/a.mov")
        _, report = one(store, URL)
        assert (report.code, by_path(report)["Clips/a.mov"].status) == (10, Status.MISSING)
        uploaded.delete("show/A001/Clips/b.mov")
        uploaded.delete("show/A001/notes.txt")
        _, report = one(store, URL)
        assert report.code == 20

    def test_an_object_no_record_covers_is_an_unknown_file_warning(self, store, uploaded):
        uploaded.put("show/A001/Clips/extra.mov", b"zz")
        _, report = one(store, URL)
        assert (report.code, by_path(report)["Clips/extra.mov"].status) == (21, Status.NEW)
        assert render_verify_lines(report, verbose=False) == ["[WARNING] 1 unknown file (list with -v)"]

    def test_a_changed_object_is_a_hash_or_size_mismatch(self, store, uploaded):
        uploaded.put("show/A001/Clips/a.mov", b"AAAA")  # same size, other bytes
        uploaded.put("show/A001/Clips/b.mov", b"bb")  # another size: settled before any digest
        _, report = one(store, URL)
        entries = by_path(report)
        assert report.code == 11
        assert (entries["Clips/a.mov"].status, failure_label(entries["Clips/a.mov"])) == (
            Status.MISMATCH,
            "hash mismatch",
        )
        assert (entries["Clips/b.mov"].status, failure_label(entries["Clips/b.mov"])) == (
            Status.MISMATCH,
            "size mismatch",
        )
        assert (entries["Clips/b.mov"].recorded_size, entries["Clips/b.mov"].actual_size) == (6, 2)

    def test_a_tampered_manifest_fails_the_chain_gate_naming_the_bucket(self, store, uploaded):
        (manifest,) = manifests(uploaded, URL.prefix)
        uploaded.put(manifest, uploaded.read(manifest) + b"\n")
        _, report = one(store, URL)
        assert (report.code, report.notices) == (
            31,
            [f"'gs://bkt/{manifest}' was modified after the chain recorded it"],
        )

    def test_a_nested_history_is_folded_into_its_parent(self, store, tmp_path):
        root = tmp_path / "local" / "P"
        make_tree(root, {"top.txt": b"t", "Card/Clips/a.mov": b"aaaa"})
        assert generate_ascmhl(root / "Card", GenerateOptions(algorithms=("md5",))).generate_code == 0
        assert generate_ascmhl(root, GenerateOptions(algorithms=("md5",))).generate_code == 0
        bucket = store.bucket("bkt")
        upload_tree(bucket, root, "show/P")
        bucket.put("show/P/Card/Clips/a.mov", b"AAAA")
        _, report = one(store, BucketUrl("bkt", "show/P"))
        entries = by_path(report)
        assert (report.code, entries["top.txt"].status, entries["Card/Clips/a.mov"].status) == (
            11,
            Status.OK,
            Status.MISMATCH,
        )

    def test_recorded_ignore_patterns_apply_to_object_names(self, store, tmp_path):
        upload_tree(store.bucket("bkt"), sealed(tmp_path, ignore_patterns=("*.tmp",)), URL.prefix)
        store.bucket("bkt").put("show/A001/junk.tmp", b"j")
        _, report = one(store, URL)
        assert (report.code, "junk.tmp" in by_path(report)) == (0, False)

    def test_a_recorded_directory_present_as_a_folder_is_not_missing(self, store, tmp_path):
        upload_tree(store.bucket("bkt"), sealed(tmp_path, directory_hashes=True), URL.prefix)
        _, report = one(store, URL)
        assert report.code == 0
        assert not any(e.is_directory for e in report.entries)


def classic_card(tmp_path, spec=CARD, *, name="A001", algorithms=("md5",)):
    """A local tree with a classic MHL the real seal wrote beside its files."""
    root = tmp_path / "local" / name
    make_tree(root, spec)
    assert seal_classic(os.fspath(root), list(algorithms)).code == 0
    return root


class TestVerifyBucketClassic:
    """
    A classic manifest among the objects: found by discovery over the mirror,
    verified through the seams.
    """

    def _one(self, store, url, **kwargs):
        ((label, kind, report),) = list(verify_bucket(store, url, **kwargs))
        return label, kind, report

    def test_a_clean_classic_manifest_verifies_from_metadata_alone(self, store, tmp_path):
        root = classic_card(tmp_path)
        upload_tree(store.bucket("bkt"), root, URL.prefix)
        (manifest,) = (p.name for p in root.glob("*.mhl"))
        label, kind, report = self._one(store, URL)
        assert (label, kind, report.code) == (f"gs://bkt/show/A001/{manifest}", "classic", 0)
        entries = by_path(report)
        assert set(entries) == set(CARD)
        assert entries["Clips/a.mov"].hashes[0].computed == hashlib.md5(b"aaaa").hexdigest()
        assert all(e.status == Status.OK for e in entries.values())

    def test_findings_are_the_drives(self, store, tmp_path):
        root = classic_card(tmp_path)
        bucket = store.bucket("bkt")
        upload_tree(bucket, root, URL.prefix)
        bucket.put("show/A001/Clips/a.mov", b"AAAA")
        bucket.put("show/A001/Clips/b.mov", b"bb")
        bucket.delete("show/A001/notes.txt")
        _, _, report = self._one(store, URL)
        entries = by_path(report)
        assert report.code == 11  # classic precedence: a failure beats a missing file
        assert (failure_label(entries["Clips/a.mov"]), failure_label(entries["Clips/b.mov"])) == (
            "hash mismatch",
            "size mismatch",
        )
        assert entries["notes.txt"].status == Status.MISSING

    def test_an_xxh64_only_manifest_cannot_be_checked(self, store, tmp_path):
        upload_tree(store.bucket("bkt"), classic_card(tmp_path, algorithms=("xxh64",)), URL.prefix)
        _, _, report = self._one(store, URL)
        assert report.code == 11
        assert render_verify_lines(report, verbose=False) == [
            "[ERROR] requested hash md5 not stored for any of 3 files"
        ]

    def test_a_composite_object_cannot_be_verified(self, store, tmp_path):
        upload_tree(store.bucket("bkt"), classic_card(tmp_path), URL.prefix)
        store.bucket("bkt").put("show/A001/Clips/a.mov", b"aaaa", composite=True)
        _, _, report = self._one(store, URL)
        entry = by_path(report)["Clips/a.mov"]
        assert (report.code, entry.error, entry.detail) == (11, ErrorKind.IO, "object carries no md5Hash")

    def test_records_resolve_across_unicode_normalization(self, store, tmp_path):
        """
        A manifest recording NFC while the object is named NFD still verifies,
        as on a drive.
        """
        nfd = "rose\u0301.txt"
        bucket = store.bucket("bkt")
        bucket.put(f"show/A001/{nfd}", b"r")
        make_mhl(tmp_path, [{"file": "ros\u00e9.txt", "size": "1", "md5": hashlib.md5(b"r").hexdigest()}])
        bucket.put("show/A001/manual.mhl", (tmp_path / "manual.mhl").read_bytes())
        _, _, report = self._one(store, URL)
        assert (report.code, [e.status for e in report.entries]) == (0, [Status.OK])

    def test_a_history_and_classic_manifests_are_each_their_own_item(self, store, tmp_path):
        bucket = store.bucket("bkt")
        upload_tree(bucket, classic_card(tmp_path, name="A001"), "show/day/A001")
        upload_tree(bucket, sealed(tmp_path, {"x.txt": b"x"}, name="B002"), "show/day/B002")
        bucket.put("show/day/stray.mhl", b"not xml at all")
        results = list(verify_bucket(store, BucketUrl("bkt", "show/day"), recursive=True))
        assert [(v.label.rpartition("/")[2][:4], v.kind, v.report.code) for v in results] == [
            ("A001", "classic", 0),  # discovery's path order: A001/<manifest>.mhl, B002, stray.mhl
            ("B002", "asc", 0),
            ("stra", "classic", 40),
        ]
        assert "line 1, column 1" in results[2].report.notices[0]  # the parser's reason; its wording is libxml2's
        # Without -r: only what sits directly at the prefix - the stray manifest.
        results = list(verify_bucket(store, BucketUrl("bkt", "show/day")))
        assert [(v.kind, v.report.code) for v in results] == [("classic", 40)]

    def test_a_loose_asc_manifest_is_told_apart(self, store, tmp_path):
        """A flattened packing list in the bucket is no classic manifest."""
        root = sealed(tmp_path)
        (generation,) = (root / "ascmhl").glob("*.mhl")
        bucket = store.bucket("bkt")
        bucket.put("show/A001/packinglist.mhl", generation.read_bytes())
        bucket.put("show/A001/Clips/a.mov", b"aaaa")
        _, kind, report = self._one(store, URL)
        assert (kind, report.code) == ("standalone", 1)


class TestGenerateBucket:
    def test_appends_a_generation_recording_the_comparison(self, store, uploaded, tmp_path):
        uploaded.put("show/A001/Clips/new.mov", b"nn", time_created=TIME_CREATED)
        chain_before = uploaded.generation("show/A001/ascmhl/ascmhl_chain.xml")
        outcome = generate_bucket(store, URL)
        assert outcome.result.generate_code == 0
        (generation,) = outcome.generations
        assert re.fullmatch(r"gs://bkt/show/A001/ascmhl/0002_A001_\d{4}-\d{2}-\d{2}_\d{6}Z\.mhl", generation)
        assert store.puts == [(generation, 0), ("gs://bkt/show/A001/ascmhl/ascmhl_chain.xml", chain_before)]

        history = history_of(uploaded, URL.prefix, tmp_path)
        records = {r.path: r for r in history.generations[1].records}
        assert {p: r.entries[0].action for p, r in records.items()} == {
            "Clips/a.mov": "verified",
            "Clips/b.mov": "verified",
            "notes.txt": "verified",
            "Clips/new.mov": "original",
        }
        assert records["Clips/new.mov"].entries[0].hashdate == iso_timestamp(datetime.fromisoformat(TIME_CREATED))
        assert records["Clips/new.mov"].size == 2
        text = uploaded.read(generation[len("gs://bkt/") :]).decode("utf-8")
        assert "<process>in-place</process>" in text
        assert "<comment>md5 from the object metadata of gs://bkt/show/A001</comment>" in text
        assert 'filesystem="gcs"' in text

        _, report = one(store, URL)  # the new object is recorded now
        assert (report.code, len(report.entries)) == (0, 4)

    def test_a_changed_object_is_recorded_failed(self, store, uploaded, tmp_path):
        uploaded.put("show/A001/Clips/a.mov", b"AAAA")
        outcome = generate_bucket(store, URL)
        assert outcome.result.generate_code == 11
        assert by_path(outcome.result.report)["Clips/a.mov"].status == Status.MISMATCH
        history = history_of(uploaded, URL.prefix, tmp_path)
        record = next(r for r in history.generations[1].records if r.path == "Clips/a.mov")
        assert (record.entries[0].action, record.entries[0].digest) == ("failed", hashlib.md5(b"AAAA").hexdigest())

    def test_children_are_appended_before_their_parent_and_referenced(self, store, tmp_path):
        root = tmp_path / "local" / "P"
        make_tree(root, {"top.txt": b"t", "Card/Clips/a.mov": b"aaaa"})
        assert generate_ascmhl(root / "Card", GenerateOptions(algorithms=("md5",))).generate_code == 0
        assert generate_ascmhl(root, GenerateOptions(algorithms=("md5",))).generate_code == 0
        bucket = store.bucket("bkt")
        upload_tree(bucket, root, "show/P")
        outcome = generate_bucket(store, BucketUrl("bkt", "show/P"))
        child, parent = outcome.generations  # the local parent generate had already appended Card's 0002
        assert child.startswith("gs://bkt/show/P/Card/ascmhl/0003_Card_")
        assert parent.startswith("gs://bkt/show/P/ascmhl/0002_P_")
        parent_text = bucket.read(parent[len("gs://bkt/") :]).decode("utf-8")
        assert f"<path>Card/ascmhl/{child.rpartition('/')[2]}</path>" in parent_text

    def test_a_chain_that_moved_takes_the_manifest_back(self, store, uploaded):
        chain = "show/A001/ascmhl/ascmhl_chain.xml"

        class RacingStore(FakeStore):
            """Another writer appends between this run's listing and its write."""

            def fetch(self, url, into):
                super().fetch(url, into)
                self.bucket("bkt").put(chain, self.bucket("bkt").read(chain))

        racing = RacingStore(store.buckets)
        with pytest.raises(MhlError, match="the History of gs://bkt/show/A001 changed while generating; run again"):
            generate_bucket(racing, URL)
        assert len(manifests(uploaded, URL.prefix)) == 1  # the 0002 pushed first is gone again
        assert racing.deleted == [racing.puts[0][0]]

    def test_nothing_to_record_appends_nothing(self, store, uploaded):
        for name in [*uploaded.names("show/A001/Clips"), "show/A001/notes.txt"]:
            uploaded.delete(name)
        outcome = generate_bucket(store, URL)
        assert (outcome.result.report.code, outcome.result.generate_code, outcome.generations) == (20, 10, [])
        assert outcome.result.report.notices == ["[NOTICE] .: nothing to record, no generation written"]
        assert store.puts == []

    def test_an_object_without_md5hash_in_scope_aborts_before_any_write(self, store, uploaded):
        uploaded.put("show/A001/Clips/a.mov", b"aaaa", composite=True)
        with pytest.raises(MhlError) as info:
            generate_bucket(store, URL)
        assert str(info.value).startswith("'gs://bkt/show/A001/Clips/a.mov' carries no md5Hash\n  GCS stores no md5")
        assert (info.value.code, store.puts) == (1, [])
        uploaded.put("show/A001/Clips/a.mov", b"aaaa")
        uploaded.put("show/A001/.DS_Store", b"", composite=True)  # ignored by the History's own patterns
        assert generate_bucket(store, URL).result.generate_code == 0

    def test_a_prefix_without_history_is_initiated_from_metadata(self, store):
        bucket = store.bucket("bkt")
        bucket.put("show/RAW/Clips/a.mov", b"aaaa")
        bucket.put("show/RAW/notes.txt", b"n")
        url = BucketUrl("bkt", "show/RAW")
        outcome = generate_bucket(store, url)
        (generation,) = outcome.generations
        assert generation.startswith("gs://bkt/show/RAW/ascmhl/0001_RAW_")
        assert store.puts == [(generation, 0), ("gs://bkt/show/RAW/ascmhl/ascmhl_chain.xml", 0)]
        assert 'action="original"' in bucket.read(generation[len("gs://bkt/") :]).decode("utf-8")
        _, report = one(store, url)
        assert (report.code, len(report.entries)) == (0, 2)

    def test_a_recorded_file_without_md5_gets_its_metadata_md5_as_original(self, store, tmp_path):
        """
        An xxh64-only History cannot be checked from metadata; generate records
        each object's md5 as `original` so later verifies can.
        """
        upload_tree(store.bucket("bkt"), sealed(tmp_path, algorithms=("xxh64",)), URL.prefix)
        outcome = generate_bucket(store, URL)
        assert outcome.result.generate_code == 0
        assert {e.status for e in outcome.result.report.entries} == {Status.NEW}
        history = history_of(store.bucket("bkt"), URL.prefix, tmp_path)
        assert {(e.fmt, e.action) for r in history.generations[1].records for e in r.entries} == {("md5", "original")}
        _, report = one(store, URL)
        assert report.code == 0

    def test_refuses_other_algorithms_and_directory_hashes(self, store):
        with pytest.raises(MhlError, match="only be verified by md5"):
            generate_bucket(store, URL, GenerateOptions(algorithms=("xxh64",)))
        with pytest.raises(MhlError, match="directory hashes"):
            generate_bucket(store, URL, GenerateOptions(directory_hashes=True))


class CountingStore(FakeStore):
    """
    The fake store with every bucket call it served, for pinning how many a run
    costs.
    """

    def __init__(self, buckets):
        super().__init__(buckets)
        self.calls: list[tuple[str, str]] = []

    def children(self, url):
        self.calls.append(("children", str(url)))
        return super().children(url)

    def list(self, url):
        self.calls.append(("list", str(url)))
        return super().list(url)

    def fetch(self, url, into):
        self.calls.append(("fetch", str(url)))
        super().fetch(url, into)


def nested_show(store, tmp_path):
    """
    `show/P` holding a History with a nested one at `Card`, and a classic card
    at `show/C`, in the fake bucket.
    """
    root = tmp_path / "local" / "P"
    make_tree(root, {"top.txt": b"t", "Card/Clips/a.mov": b"aaaa"})
    assert generate_ascmhl(root / "Card", GenerateOptions(algorithms=("md5",))).generate_code == 0
    assert generate_ascmhl(root, GenerateOptions(algorithms=("md5",))).generate_code == 0
    bucket = store.bucket("bkt")
    upload_tree(bucket, root, "show/P")
    upload_tree(bucket, classic_card(tmp_path, {"x.txt": b"x"}, name="C"), "show/C")
    return bucket


class TestVerifyBucketSubset:
    """
    `verify --subset gs://…`: each URL's MHL inferred over the prefixes, each
    MHL verified over its URLs from metadata alone (spec 5.6.4).
    """

    def test_verifies_the_selected_objects_alone(self, store, uploaded):
        uploaded.delete("show/A001/notes.txt")  # gone elsewhere: not this run's business
        uploaded.put("show/A001/Clips/new.mov", b"nn")
        (v,) = list(verify_bucket_subset(store, ["gs://bkt/show/A001/Clips/a.mov"]))
        assert (v.label, v.kind, v.report.code) == ("gs://bkt/show/A001", "asc", 0)
        assert ([e.path for e in v.report.entries], scope_label(v.report)) == (["Clips/a.mov"], "subset: 1 of 3 files")
        (v,) = list(verify_bucket_subset(store, ["gs://bkt/show/A001/Clips"]))  # a prefix: everything beneath it
        assert (v.report.code, {e.path: e.status for e in v.report.entries}) == (
            21,
            {"Clips/a.mov": Status.OK, "Clips/b.mov": Status.OK, "Clips/new.mov": Status.NEW},
        )
        (v,) = list(verify_bucket_subset(store, ["gs://bkt/show/A001"]))  # the data set itself: no subset at all
        assert (v.report.subset, v.report.code, len(v.report.entries)) == (None, 10, 4)

    def test_the_mhls_are_inferred_over_the_prefixes(self, store, tmp_path):
        """
        As on a drive: the closest level recording a URL - a nested History for
        its own object, folded into its parent when the parent is named too; a
        classic manifest at its level - one listing per level looked at, the
        manifests under a level fetched once.
        """
        counting = CountingStore(store.buckets)
        nested_show(counting, tmp_path)
        urls = ["gs://bkt/show/P/Card/Clips/a.mov", "gs://bkt/show/P/top.txt", "gs://bkt/show/C/x.txt"]
        results = list(verify_bucket_subset(counting, urls))
        assert [(v.label[: len("gs://bkt/show/X")], v.kind, v.report.code, scope_label(v.report)) for v in results] == [
            ("gs://bkt/show/C", "classic", 0, "subset: 1 of 1 file"),  # path order, as discovery yields items
            ("gs://bkt/show/P", "asc", 0, "subset: 2 of 2 files"),
        ]
        assert results[0].label.endswith(".mhl")
        assert counting.calls == [
            ("children", "gs://bkt/show/P/Card/Clips"),
            ("children", "gs://bkt/show/P/Card"),
            ("fetch", "gs://bkt/show/P/Card"),
            ("children", "gs://bkt/show/P"),
            ("fetch", "gs://bkt/show/P"),
            ("children", "gs://bkt/show/C"),
            ("fetch", "gs://bkt/show/C"),
            ("list", "gs://bkt/show/C"),
            ("list", "gs://bkt/show/P"),
        ]

    def test_a_url_matching_nothing_is_refused_before_any_comparison(self, store, uploaded):
        gone, nowhere, slipped = (
            f"gs://bkt/show/{p}" for p in ("A001/Clips/zzz.mov", "nowhere/x.mov", "A001/clips/a.mov")
        )
        with pytest.raises(SubsetError) as info:
            list(verify_bucket_subset(store, [gone]))
        assert str(info.value) == f"'{gone}' is neither recorded in the history nor in the bucket"
        with pytest.raises(SubsetError, match=re.escape(f"'{nowhere}' is recorded in no MHL above it")):
            list(verify_bucket_subset(store, [nowhere]))
        with pytest.raises(SubsetError) as info:  # GCS names are case-sensitive: a slip is pointed at, not resolved
            list(verify_bucket_subset(store, [slipped]))
        assert str(info.value).endswith("\n  The history records 'Clips/a.mov' - did you mean that?")
        with pytest.raises(SubsetError, match="is not a gs:// URL"):
            list(verify_bucket_subset(store, ["show/A001/Clips/a.mov"]))


class TestGenerateBucketSubset:
    """
    `generate --subset gs://…`: the comparison recorded for the selected objects
    alone (spec 5.6.5).
    """

    def test_records_the_selected_objects_alone(self, store, uploaded, tmp_path):
        uploaded.put("show/A001/Clips/new.mov", b"nn", time_created=TIME_CREATED)
        uploaded.put("show/A001/stray.tmp", b"s")  # someone else's: not vouched for
        uploaded.put("show/A001/Clips/comp.mov", b"cc", composite=True)  # no md5Hash, outside the subset: no abort
        (outcome,) = generate_bucket_subset(store, ["gs://bkt/show/A001/Clips/new.mov"])
        assert outcome.result.generate_code == 0
        notice = "[NOTICE] subset: 1 file recorded from supplied digests, nothing read"
        assert outcome.result.report.notices[0] == notice
        (generation,) = outcome.generations
        assert generation.startswith("gs://bkt/show/A001/ascmhl/0002_A001_")
        history = history_of(uploaded, URL.prefix, tmp_path)
        records = {r.path: r for r in history.generations[1].records}
        assert {p: r.entries[0].action for p, r in records.items()} == {"Clips/new.mov": "original"}
        assert records["Clips/new.mov"].entries[0].hashdate == iso_timestamp(datetime.fromisoformat(TIME_CREATED))
        _, report = one(store, URL)  # the named upload is recorded; the rest is still unknown
        assert (report.code, {e.path for e in report.entries if e.status == Status.NEW}) == (
            21,
            {"stray.tmp", "Clips/comp.mov"},
        )

    def test_an_object_without_md5hash_inside_the_subset_aborts_before_any_write(self, store, uploaded):
        uploaded.put("show/A001/Clips/a.mov", b"aaaa", composite=True)
        with pytest.raises(MhlError) as info:
            generate_bucket_subset(store, ["gs://bkt/show/A001/Clips"])
        assert str(info.value).startswith("'gs://bkt/show/A001/Clips/a.mov' carries no md5Hash")
        assert store.puts == []

    def test_a_nested_history_named_with_its_parent_is_appended_through_it(self, store, tmp_path):
        bucket = nested_show(store, tmp_path)
        bucket.put("show/P/Card/Clips/new.mov", b"nn")
        (outcome,) = generate_bucket_subset(store, ["gs://bkt/show/P/Card/Clips/new.mov", "gs://bkt/show/P/top.txt"])
        child, parent = outcome.generations  # the nested History first, the parent's reference-only generation after
        assert child.startswith("gs://bkt/show/P/Card/ascmhl/0003_Card_")
        assert parent.startswith("gs://bkt/show/P/ascmhl/0002_P_")
        parent_text = bucket.read(parent[len("gs://bkt/") :]).decode()
        assert f"<path>Card/ascmhl/{child.rpartition('/')[2]}</path>" in parent_text
        _, report = one(store, BucketUrl("bkt", "show/P"))
        assert (report.code, len(report.entries)) == (0, 3)

    def test_a_url_with_no_history_above_it_is_refused(self, store):
        store.bucket("bkt").put("show/RAW/x.mov", b"x")
        with pytest.raises(SubsetError, match=re.escape("'gs://bkt/show/RAW/x.mov' has no ASC MHL history above it")):
            generate_bucket_subset(store, ["gs://bkt/show/RAW/x.mov"])
        assert store.puts == []


class TestSealBucket:
    """
    generate classic on a bucket prefix: a classic MHL of the objects from
    metadata, put at the prefix.
    """

    RAW = BucketUrl("bkt", "show/RAW")

    def _raw(self, store, spec=CARD, **put):
        bucket = store.bucket("bkt")
        for name, data in spec.items():
            bucket.put(f"show/RAW/{name}", data, **put)
        return bucket

    def test_writes_the_objects_md5_as_a_classic_seal_of_a_directory_would(self, store):
        bucket = self._raw(store, time_created=TIME_CREATED)
        bucket.put("show/RAW/.DS_Store", b"junk")  # OS junk, skipped as on a drive
        outcome = seal_bucket(store, self.RAW)
        assert re.fullmatch(r"gs://bkt/show/RAW/RAW_\d{4}-\d{2}-\d{2}_\d{6}Z\.mhl", outcome.manifest)
        assert store.puts == [(outcome.manifest, 0)]
        assert [r.path for r in outcome.result.records] == ["Clips/a.mov", "Clips/b.mov", "notes.txt"]
        text = bucket.read(outcome.manifest[len("gs://bkt/") :]).decode("utf-8")
        assert "md5 from the object metadata of gs://bkt/show/RAW" in text
        assert "filesystem=gcs" in text
        hashdate = iso_timestamp(datetime.fromisoformat(TIME_CREATED))
        assert re.search(
            r"<file>Clips/a\.mov</file>\s*<size>4</size>\s*<lastmodificationdate>[^<]+</lastmodificationdate>"
            rf"\s*<md5>{hashlib.md5(b'aaaa').hexdigest()}</md5>\s*<hashdate>{re.escape(hashdate)}</hashdate>",
            text,
        )
        assert (text.count("<md5>"), "<xxh64>" in text) == (3, False)
        # verify reads it back as the classic manifest of the prefix, clean.
        label, report = one(store, self.RAW)
        assert (label, report.code, len(report.entries)) == (outcome.manifest, 0, 3)

    def test_exclude_patterns_and_the_log_note(self, store):
        bucket = self._raw(store)
        bucket.put("show/RAW/Clips/scratch.tmp", b"t")
        outcome = seal_bucket(store, self.RAW, exclude_patterns=("*.tmp",))
        assert [r.path for r in outcome.result.records] == ["Clips/a.mov", "Clips/b.mov", "notes.txt"]
        assert "excluded: *.tmp" in bucket.read(outcome.manifest[len("gs://bkt/") :]).decode("utf-8")

    def test_the_seals_refusals_are_the_drives_re_addressed_to_the_bucket(self, store):
        bucket = self._raw(store)
        bucket.put("show/RAW/empty.txt", b"")
        with pytest.raises(MhlError, match=r"'empty.txt' is empty and cannot be sealed") as info:
            seal_bucket(store, self.RAW)
        assert "Exclude them with: -e /empty.txt" in str(info.value)
        assert store.puts == []
        for name in bucket.names("show/RAW"):
            bucket.delete(name)
        bucket.put("show/RAW/.DS_Store", b"junk")
        with pytest.raises(MhlError, match=r"'gs://bkt/show/RAW' nothing to record"):
            seal_bucket(store, self.RAW)

    def test_an_object_without_md5hash_in_scope_aborts_before_any_write(self, store):
        bucket = self._raw(store)
        bucket.put("show/RAW/Clips/a.mov", b"aaaa", composite=True)
        with pytest.raises(MhlError, match=r"'gs://bkt/show/RAW/Clips/a.mov' carries no md5Hash"):
            seal_bucket(store, self.RAW)
        assert store.puts == []
        assert seal_bucket(store, self.RAW, exclude_patterns=("/Clips/a.mov",)).result.records[0].path == "Clips/b.mov"

    def test_a_manifest_that_appeared_meanwhile_is_not_overwritten(self, store, monkeypatch):
        self._raw(store)
        real_put = store.put

        def racing_put(path, target, *, if_generation_match):
            store.bucket("bkt").put(target[len("gs://bkt/") :], b"<hashlist/>")  # another writer got there first
            real_put(path, target, if_generation_match=if_generation_match)

        monkeypatch.setattr(store, "put", racing_put)
        with pytest.raises(MhlError, match=r"appeared while sealing; run again"):
            seal_bucket(store, self.RAW)

    def test_output_at_a_parent_prefix_records_paths_relative_to_it(self, store):
        """
        -o: the manifest at the parent prefix, named after the sealed one, paths
        from the parent, as on a drive.
        """
        bucket = self._raw(store)
        parent = BucketUrl("bkt", "show")
        outcome = seal_bucket(store, self.RAW, output=parent)
        assert re.fullmatch(r"gs://bkt/show/RAW_\d{4}-\d{2}-\d{2}_\d{6}Z\.mhl", outcome.manifest)
        assert [r.path for r in outcome.result.records] == ["RAW/Clips/a.mov", "RAW/Clips/b.mov", "RAW/notes.txt"]
        assert bucket.names("show/RAW") == [f"show/RAW/{name}" for name in sorted(CARD)]  # nothing written below
        label, report = one(store, parent)  # verify of the parent reads it as its classic manifest
        assert (label, report.code, sorted(e.path for e in report.entries)) == (
            outcome.manifest,
            0,
            ["RAW/Clips/a.mov", "RAW/Clips/b.mov", "RAW/notes.txt"],
        )
        # The bucket root is the outermost parent; the prefix itself is the default spelt out.
        assert seal_bucket(store, self.RAW, output=BucketUrl("bkt", "")).manifest.startswith("gs://bkt/RAW_")
        assert seal_bucket(store, self.RAW, output=self.RAW).manifest.startswith("gs://bkt/show/RAW/RAW_")

    def test_output_elsewhere_is_refused_before_any_write(self, store):
        self._raw(store)
        with pytest.raises(MhlError, match=r"'gs://other/show' is not in the sealed prefix's bucket"):
            seal_bucket(store, self.RAW, output=BucketUrl("other", "show"))
        with pytest.raises(MhlError, match=r"'gs://bkt/show/RAW/Clips' is not the sealed prefix or one of its parents"):
            seal_bucket(store, self.RAW, output=BucketUrl("bkt", "show/RAW/Clips"))
        with pytest.raises(MhlError, match=r"'gs://bkt/show/RAWER' is not the sealed prefix or one of its parents"):
            seal_bucket(store, self.RAW, output=BucketUrl("bkt", "show/RAWER"))
        assert store.puts == []

    def test_refuses_other_algorithms(self, store):
        with pytest.raises(MhlError, match="only be sealed by md5"):
            seal_bucket(store, self.RAW, ["xxh64"])
        with pytest.raises(MhlError, match="only be sealed by md5"):
            seal_bucket(store, self.RAW, ["md5", "xxh64"])


class TestDiffBucket:
    """
    `mhl diff gs://…`: the manifests diffed against the listing alone - names
    and sizes through the walk seam, no digest read.
    """

    def _one(self, store, url, **kwargs):
        ((label, kind, report),) = list(diff_bucket(store, url, **kwargs))
        return label, kind, report

    def test_a_clean_bucket_diffs_clean_whatever_its_digests(self, store, uploaded):
        label, kind, report = self._one(store, URL)
        assert (label, kind, report.code, report.entries) == ("gs://bkt/show/A001", "asc", 0, [])
        # A composite upload carries no md5Hash: verify cannot check it, diff does not need to.
        uploaded.put("show/A001/Clips/a.mov", b"aaaa", composite=True)
        assert (self._one(store, URL)[2].code, one(store, URL)[1].code) == (0, 11)

    def test_findings_are_the_drives_ranked_as_diff_ranks_them(self, store, uploaded):
        uploaded.put("show/A001/Clips/extra.mov", b"ee")
        _, _, report = self._one(store, URL)
        assert (report.code, [(e.path, e.status) for e in report.entries]) == (21, [("Clips/extra.mov", Status.NEW)])
        uploaded.put("show/A001/Clips/b.mov", b"bb")  # another size
        _, _, report = self._one(store, URL)
        entry = by_path(report)["Clips/b.mov"]
        assert (report.code, failure_label(entry), entry.recorded_size, entry.actual_size) == (
            13,
            "size mismatch",
            6,
            2,
        )
        uploaded.delete("show/A001/notes.txt")
        _, _, report = self._one(store, URL)
        assert (report.code, by_path(report)["notes.txt"].status) == (10, Status.MISSING)

    def test_a_recorded_directory_is_present_as_a_prefix_and_missing_without_one(self, store, tmp_path):
        bucket = store.bucket("bkt")
        upload_tree(bucket, sealed(tmp_path, directory_hashes=True), URL.prefix)
        _, _, report = self._one(store, URL)
        assert (report.code, report.entries) == (0, [])
        for name in bucket.names("show/A001/Clips"):
            bucket.delete(name)
        _, _, report = self._one(store, URL)
        missing = [(e.path, e.is_directory) for e in report.entries if e.status == Status.MISSING]
        assert (report.code, missing) == (10, [("Clips/a.mov", False), ("Clips/b.mov", False), ("Clips", True)])

    def test_a_classic_manifest_is_diffed_over_what_a_seal_of_the_prefix_records(self, store, tmp_path):
        bucket = store.bucket("bkt")
        upload_tree(bucket, classic_card(tmp_path), URL.prefix)
        (manifest,) = (n for n in bucket.names(URL.prefix) if n.endswith(".mhl"))
        label, kind, report = self._one(store, URL)
        assert (label, kind, report.code, report.entries) == (f"gs://bkt/{manifest}", "classic", 0, [])
        bucket.put("show/A001/Clips/scratch.tmp", b"t")
        bucket.put("show/A001/.DS_Store", b"junk")  # OS junk, no unknown file
        _, _, report = self._one(store, URL)
        assert (report.code, [e.path for e in report.entries]) == (21, ["Clips/scratch.tmp"])
        assert self._one(store, URL, exclude_patterns=("*.tmp",))[2].code == 0

    def test_a_bucket_seal_diffs_clean_with_its_own_exclusions(self, store):
        bucket = store.bucket("bkt")
        for name, data in CARD.items():
            bucket.put(f"show/RAW/{name}", data)
        bucket.put("show/RAW/.DS_Store", b"junk")
        raw = BucketUrl("bkt", "show/RAW")
        outcome = seal_bucket(store, raw, exclude_patterns=("/notes.txt",))
        label, kind, report = self._one(store, raw, exclude_patterns=("/notes.txt",))
        assert (label, kind, report.code, report.entries) == (outcome.manifest, "classic", 0, [])
        _, _, report = self._one(store, raw)  # without the seal's patterns the left-out object is unknown
        assert (report.code, [e.path for e in report.entries]) == (21, ["notes.txt"])

    def test_a_loose_asc_manifest_is_told_apart(self, store, tmp_path):
        root = sealed(tmp_path)
        (generation,) = (root / "ascmhl").glob("*.mhl")
        store.bucket("bkt").put("show/A001/packinglist.mhl", generation.read_bytes())
        _, kind, report = self._one(store, URL)
        assert (kind, report.code) == ("standalone", 1)

    def test_recursion_and_an_empty_prefix_follow_verify(self, store, tmp_path):
        bucket = nested_show(store, tmp_path)
        bucket.put("show/C/x.txt", b"xx")  # another size, in the classic card
        results = list(diff_bucket(store, BucketUrl("bkt", "show"), recursive=True))
        assert [(v.label[: len("gs://bkt/show/X")], v.kind, v.report.code) for v in results] == [
            ("gs://bkt/show/C", "classic", 13),
            ("gs://bkt/show/P", "asc", 0),
        ]
        found = []
        assert list(diff_bucket(store, BucketUrl("bkt", "show"), on_nothing_found=found.append)) == []
        assert found == [2]


class TestSchemaCheckBucket:
    """
    `mhl xsd gs://…`: the mirrored manifests validated each on its own, named as
    the objects they stand for.
    """

    def _check(self, store, url, **kwargs):
        lines = []
        codes = schema_check_bucket(store, url, emit=lines.append, **kwargs)
        return codes, [(sl.label, sl.code) for sl in lines]

    def test_validates_every_mirrored_file_naming_the_object(self, store, uploaded):
        (manifest,) = manifests(uploaded, URL.prefix)
        codes, lines = self._check(store, URL)
        assert (codes, lines) == (
            [0, 0],
            [(f"gs://bkt/{manifest}", 0), (f"gs://bkt/{URL.prefix}/ascmhl/ascmhl_chain.xml", 0)],
        )
        uploaded.put(manifest, b"not xml at all")
        codes, lines = self._check(store, URL)
        assert (codes, lines[0]) == ([40, 0], (f"gs://bkt/{manifest}", 40))

    def test_recursion_and_an_empty_prefix_follow_the_schema_walk(self, store, tmp_path):
        nested_show(store, tmp_path)
        codes, lines = self._check(store, BucketUrl("bkt", "show"), recursive=True)
        assert codes == [0] * 6  # C's classic manifest; Card's two generations and chain; P's generation and chain
        assert [label[len("gs://bkt/show/") :].split("/")[0] for label, _ in lines] == ["C", *["P"] * 5]
        assert all(label.endswith((".mhl", ".xml")) for label, _ in lines)
        found = []
        assert self._check(store, BucketUrl("bkt", "show"), on_nothing_found=found.append) == ([], [])
        assert found == [6]


class TestFlattenBucket:
    """
    `mhl flatten gs://… DIR`: the mirrored History consolidated into a packing
    list in a local directory; the bucket is only read.
    """

    def test_writes_a_packing_list_of_the_bucket_history_locally(self, store, uploaded, tmp_path):
        out = tmp_path / "out"
        result = flatten_bucket(store, URL, out)
        assert (result.packinglist.parent, result.collection, result.subset) == (
            out,
            out / "ascmhl_collection.xml",
            None,
        )
        assert re.fullmatch(r"packinglist__\d{4}-\d{2}-\d{2}_\d{6}Z\.mhl", result.packinglist.name)
        text = result.packinglist.read_text("utf-8")
        assert ("<process>flatten</process>" in text, 'filesystem="gcs"' in text) == (True, True)
        assert result.collection.exists()
        # The packing list stands for the data set wherever its bytes are: the
        # local tree the bucket was filled from verifies against it.
        report = verify_ascmhl(tmp_path / "local" / "A001", manifest=result.packinglist)
        assert (report.code, sorted(e.path for e in report.entries)) == (0, sorted(CARD))
        assert store.puts == []

    def test_a_prefix_with_no_history_is_refused_naming_the_bucket(self, store, tmp_path):
        store.bucket("bkt").put("show/RAW/x.mov", b"x")
        with pytest.raises(HistoryError) as info:
            flatten_bucket(store, BucketUrl("bkt", "show/RAW"), tmp_path / "out")
        assert (str(info.value), info.value.code) == ("'gs://bkt/show/RAW' has no ASC MHL history", 30)
        assert not (tmp_path / "out").exists()

    def test_a_subset_consolidates_the_selected_records_of_the_closest_history(self, store, uploaded, tmp_path):
        result = flatten_bucket_subset(store, ["gs://bkt/show/A001/Clips"], tmp_path / "out")
        assert scope_label(result) == "subset: 2 of 3 files"
        text = result.packinglist.read_text("utf-8")
        assert ("Clips/a.mov" in text, "Clips/b.mov" in text, "notes.txt" in text) == (True, True, False)
        uploaded.put("show/A001/stray.tmp", b"s")
        with pytest.raises(
            SubsetError, match=re.escape("'gs://bkt/show/A001/stray.tmp' is not recorded in the history")
        ):
            flatten_bucket_subset(store, ["gs://bkt/show/A001/stray.tmp"], tmp_path / "out")
        with pytest.raises(SubsetError, match="is neither recorded in the history nor in the bucket"):
            flatten_bucket_subset(store, ["gs://bkt/show/A001/Clips/zzz.mov"], tmp_path / "out")

    def test_a_subset_spanning_two_histories_is_refused(self, store, uploaded, tmp_path):
        nested_show(store, tmp_path)
        urls = ["gs://bkt/show/A001/notes.txt", "gs://bkt/show/P/top.txt"]
        with pytest.raises(SubsetError, match="the subset spans several: 'gs://bkt/show/A001', 'gs://bkt/show/P'"):
            flatten_bucket_subset(store, urls, tmp_path / "out")
        assert not (tmp_path / "out").exists()
