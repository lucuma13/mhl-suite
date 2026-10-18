"""
mhl_suite.gcloud: the bucket URL model, the listing parser pinned to a `gcloud
storage ls -r --json` capture, the manifests-only rsync exclude, and the
gcloud-CLI store over the fake gcloud on PATH (argv, output parsing, error
mapping).
"""

import json
import re
from pathlib import Path

import pytest

from mhl_suite.errors import MhlError
from mhl_suite.gcloud import (
    MANIFESTS_ONLY_EXCLUDE,
    BucketUrl,
    GcloudStore,
    PreconditionFailed,
    is_bucket_url,
    md5_hex,
    parse_listing,
)
from tests.fake_gcloud import PRECONDITION

FIXTURE = Path(__file__).parent / "fixtures" / "gcloud_ls_example.json"
# The prefix the capture was taken from, and what cloudshuttle's generation
# manifest records for one of its files - the same digest, hex.
CAPTURED_PREFIX = "SHOW-00001_EXAMPLE/20260918_EXAMPLE_DAY01/AUDIO"
ISO_WAV = f"{CAPTURED_PREFIX}/X016/26Y09M18/18SEP26T01/18SEP26T01_ISO.wav"
ISO_WAV_MD5_HEX = "ae8d99af97a4dde6cdf3eb9b359c9aec"


class TestBucketUrl:
    def test_parse_takes_the_url_apart_and_normalises_the_prefix(self):
        url = BucketUrl.parse("gs://bkt/show/day/")
        assert (url.bucket, url.prefix, str(url), url.name) == ("bkt", "show/day", "gs://bkt/show/day", "day")
        root = BucketUrl.parse("gs://bkt/")
        assert (root.prefix, str(root), root.name) == ("", "gs://bkt", "bkt")
        assert is_bucket_url("gs://bkt") is True
        assert is_bucket_url("/Volumes/CARD") is False

    @pytest.mark.parametrize("text", ["gs://", "gs:///x", "gs://bkt/a//b", "gs://bkt/../x", "s3://bkt/x"])
    def test_parse_refuses_what_is_not_a_plain_prefix(self, text):
        with pytest.raises(ValueError, match=re.escape(text)):
            BucketUrl.parse(text)

    def test_object_names_relative_to_the_prefix(self):
        url = BucketUrl("bkt", "show/A")
        assert url.relative("show/A/Clips/a.mov") == "Clips/a.mov"
        assert url.relative("show/A") == ""
        assert url.relative("show/AB/x") is None
        assert url.object_name("ascmhl/0001.mhl") == "show/A/ascmhl/0001.mhl"
        assert url.object_url("ascmhl/0001.mhl") == "gs://bkt/show/A/ascmhl/0001.mhl"
        assert str(url.join("B/C")) == "gs://bkt/show/A/B/C"
        assert url.join(".") is url
        assert BucketUrl("bkt").relative("x/y") == "x/y"
        assert BucketUrl("bkt").object_name("x") == "x"


class TestListingShape:
    """
    The JSON of `gcloud storage ls -r --json`, as captured from a bucket.
    """

    def test_the_real_capture_parses_to_objects_and_folders(self):
        entries = parse_listing(FIXTURE.read_text(encoding="utf-8"))
        objects = [e for e in entries if not e.is_folder]
        folders = [e for e in entries if e.is_folder]
        assert (len(objects), len(folders)) == (16, 9)
        assert all(f.name.startswith(CAPTURED_PREFIX) for f in folders)
        assert f"{CAPTURED_PREFIX}/" in {f.name for f in folders}
        wav = next(e for e in objects if e.name == ISO_WAV)
        assert (wav.size, wav.md5, wav.generation) == (78708768, ISO_WAV_MD5_HEX, 1791810009330906)
        assert wav.time_created == "2026-10-12T13:00:09.418000+00:00"
        # The mtime is the source file's, preserved by the upload as
        # goog-reserved-file-mtime - not the object's own upload time.
        marker = next(e for e in objects if e.name.endswith("/.daily_folder"))
        assert (marker.size, marker.mtime) == (0, 1789689838.0)

    def test_an_object_without_md5hash_has_none(self):
        items = json.loads(FIXTURE.read_text(encoding="utf-8"))
        composite = next(i for i in items if i["type"] == "cloud_object")
        del composite["metadata"]["md5Hash"]
        del composite["metadata"]["metadata"]  # no preserved mtime either: `updated` stands in
        (entry,) = parse_listing(json.dumps([composite]))
        assert entry.md5 is None
        assert entry.mtime == pytest.approx(1791810069.291, abs=0.001)  # 2026-10-12T13:01:09.291+00:00

    @pytest.mark.parametrize("text", ["not json", "{}", '[{"type": "cloud_object", "metadata": {"size": "1"}}]'])
    def test_an_unknown_shape_is_refused(self, text):
        with pytest.raises(ValueError, match=r"JSON|array|item"):
            parse_listing(text)

    def test_md5hash_decodes_to_hex_and_rejects_other_lengths(self):
        assert md5_hex("ro2Zr5ek3ebN8+ubNZya7A==") == ISO_WAV_MD5_HEX
        with pytest.raises(ValueError, match="not an md5"):
            md5_hex("AAAAAA==")  # a crc32c
        with pytest.raises(ValueError, match="not base64"):
            md5_hex("***")


class TestManifestsOnlyExclude:
    """
    The one place gcloud's regex dialect matters: re.match on the path relative
    to the source container keeps ascmhl/ content at every depth and every
    .mhl object, and nothing else.
    """

    def test_keeps_exactly_the_manifest_objects_of_the_real_listing(self):
        entries = parse_listing(FIXTURE.read_text(encoding="utf-8"))
        kept = [
            e.name[len(CAPTURED_PREFIX) + 1 :]
            for e in entries
            if not e.is_folder and not re.match(MANIFESTS_ONLY_EXCLUDE, e.name[len(CAPTURED_PREFIX) + 1 :])
        ]
        assert kept == [
            "ascmhl/0001_AUDIO_2026-10-12_111852Z.mhl",
            "ascmhl/0002_AUDIO_2026-10-12_130004Z.mhl",
            "ascmhl/ascmhl_chain.xml",
        ]

    @pytest.mark.parametrize(
        ("rel", "kept"),
        [
            ("ascmhl/ascmhl_chain.xml", True),
            ("A001/ascmhl/0001_A001.mhl", True),
            ("show/day/A001/ascmhl/0002_A001.mhl", True),
            ("A001.mhl", True),  # a classic manifest at the prefix
            ("A001/Card.MHL", True),  # or below it, whatever the case
            ("A001/packinglist.mhl", True),  # a loose ASC MHL manifest counts as one too
            ("A001/Clips/a.mov", False),
            ("A001/ascmhl", False),  # a file named like the folder
            ("A001/notes.mhl.txt", False),
            ("notascmhl/a.wav", False),
        ],
    )
    def test_matches_folder_boundaries_and_the_extension(self, rel, kept):
        assert (re.match(MANIFESTS_ONLY_EXCLUDE, rel) is None) is kept

    def test_has_no_caret_for_gcloud_cmd(self):
        """gcloud is a .cmd on Windows and cmd.exe eats `^`; re.match anchors anyway."""
        assert "^" not in MANIFESTS_ONLY_EXCLUDE


class TestGcloudStore:
    """The store's argv and how it reads gcloud's answers, against the fake gcloud on PATH."""

    URL = BucketUrl("bkt", "show/A001")

    def _bucket(self, fake):
        bucket = fake.bucket("bkt")
        bucket.put("show/A001/Clips/a.mov", b"aaaa", mtime=1700000000)
        bucket.put("show/A001/ascmhl/0001_A001_2026-01-01_000000Z.mhl", b"<hashlist/>")
        bucket.put("show/A001/ascmhl/ascmhl_chain.xml", b"<ascmhldirectory/>")
        return bucket

    def test_list_runs_ls_json_and_parses_it(self, fake_gcloud):
        self._bucket(fake_gcloud)
        entries = GcloudStore.resolve(self.URL).list(self.URL)
        assert fake_gcloud.calls == [
            ["storage", "ls", "-r", "--json", "gs://bkt/show/A001", "--quiet", "--verbosity=error"]
        ]
        assert {e.name for e in entries if not e.is_folder} == {
            "show/A001/Clips/a.mov",
            "show/A001/ascmhl/0001_A001_2026-01-01_000000Z.mhl",
            "show/A001/ascmhl/ascmhl_chain.xml",
        }
        assert next(e for e in entries if e.name.endswith("a.mov")).mtime == 1700000000

    def test_children_runs_ls_json_without_r_and_is_empty_for_a_name_nothing_is_at(self, fake_gcloud):
        self._bucket(fake_gcloud)
        store = GcloudStore.resolve(self.URL)
        entries = store.children(self.URL)
        assert fake_gcloud.calls == [["storage", "ls", "--json", "gs://bkt/show/A001", "--quiet", "--verbosity=error"]]
        assert [(e.name, e.is_folder) for e in entries] == [
            ("show/A001/Clips/", True),
            ("show/A001/ascmhl/", True),
        ]
        (obj,) = store.children(BucketUrl("bkt", "show/A001/Clips/a.mov"))  # an object lists as itself
        assert (obj.name, obj.is_folder, obj.size) == ("show/A001/Clips/a.mov", False, 4)
        assert store.children(BucketUrl("bkt", "show/B002")) == []  # a step of the walk up, not a failure
        with pytest.raises(MhlError, match="'gs://nobkt/x' not found"):
            store.children(BucketUrl("nobkt", "x"))

    def test_fetch_is_one_rsync_that_brings_the_manifests_only(self, fake_gcloud, tmp_path):
        self._bucket(fake_gcloud)
        into = tmp_path / "mirror"
        into.mkdir()
        GcloudStore.resolve(self.URL).fetch(self.URL, into)
        assert fake_gcloud.calls == [
            [
                "storage",
                "rsync",
                "-r",
                "gs://bkt/show/A001",
                str(into),
                f"--exclude={MANIFESTS_ONLY_EXCLUDE}",
                "--quiet",
                "--verbosity=error",
            ]
        ]
        assert sorted(p.relative_to(into).as_posix() for p in into.rglob("*") if p.is_file()) == [
            "ascmhl/0001_A001_2026-01-01_000000Z.mhl",
            "ascmhl/ascmhl_chain.xml",
        ]

    def test_put_is_a_conditional_cp_and_a_refusal_is_a_precondition_failure(self, fake_gcloud, tmp_path):
        bucket = self._bucket(fake_gcloud)
        store = GcloudStore.resolve(self.URL)
        manifest = tmp_path / "0002.mhl"
        manifest.write_bytes(b"<hashlist/>")
        target = "gs://bkt/show/A001/ascmhl/0002_A001.mhl"
        store.put(manifest, target, if_generation_match=0)
        assert fake_gcloud.calls[-1] == [
            "storage",
            "cp",
            "--if-generation-match=0",
            "--content-type=application/xml",
            str(manifest),
            target,
            "--quiet",
            "--verbosity=error",
        ]
        assert bucket.read("show/A001/ascmhl/0002_A001.mhl") == b"<hashlist/>"
        with pytest.raises(PreconditionFailed, match="412"):
            store.put(manifest, target, if_generation_match=0)  # it exists now
        chain = "gs://bkt/show/A001/ascmhl/ascmhl_chain.xml"
        with pytest.raises(PreconditionFailed, match=re.escape(PRECONDITION)):
            store.put(manifest, chain, if_generation_match=bucket.generation("show/A001/ascmhl/ascmhl_chain.xml") + 1)

    def test_delete_is_rm(self, fake_gcloud):
        bucket = self._bucket(fake_gcloud)
        GcloudStore.resolve(self.URL).delete("gs://bkt/show/A001/Clips/a.mov")
        assert fake_gcloud.calls[-1] == [
            "storage",
            "rm",
            "gs://bkt/show/A001/Clips/a.mov",
            "--quiet",
            "--verbosity=error",
        ]
        assert "show/A001/Clips/a.mov" not in bucket.names()

    def test_absent_gcloud_is_named_with_the_install_hint(self, tmp_path, monkeypatch):
        monkeypatch.setenv("PATH", str(tmp_path / "empty"))
        with pytest.raises(MhlError) as info:
            GcloudStore.resolve(self.URL)
        assert str(info.value) == (
            "'gs://bkt/show/A001' needs the gcloud CLI on PATH\n  Install it: https://cloud.google.com/sdk/docs/install"
        )
        assert info.value.code == 2

    def test_a_missing_bucket_or_prefix_is_not_found(self, fake_gcloud):
        store = GcloudStore.resolve(self.URL)
        with pytest.raises(MhlError, match="'gs://bkt/show/A001' not found") as info:
            store.list(self.URL)  # no such bucket: gcloud's partial JSON and `not found: 404`
        assert info.value.code == 2
        self._bucket(fake_gcloud)
        with pytest.raises(MhlError, match="'gs://bkt/show/B002' not found"):
            store.list(BucketUrl("bkt", "show/B002"))  # the bucket exists, nothing matched

    def test_not_logged_in_is_said_in_one_line_with_the_login_hint(self, fake_gcloud, monkeypatch):
        self._bucket(fake_gcloud)
        monkeypatch.setenv("MHL_FAKE_GCS_NO_ACCOUNT", "1")
        with pytest.raises(MhlError) as info:
            GcloudStore.resolve(self.URL).list(self.URL)
        assert str(info.value) == "gcloud is not logged in\n  Run: gcloud auth login"
        assert info.value.code == 1

    def test_any_other_failure_carries_gclouds_reason(self, fake_gcloud, monkeypatch):
        self._bucket(fake_gcloud)
        forbidden = "HTTPError 403: someone@example.com does not have storage.objects.list access to the bucket."
        monkeypatch.setenv("MHL_FAKE_GCS_ERROR", forbidden)
        with pytest.raises(MhlError) as info:
            GcloudStore.resolve(self.URL).list(self.URL)
        assert str(info.value) == f"'gs://bkt/show/A001' could not be listed: {forbidden}"
        assert info.value.code == 1
