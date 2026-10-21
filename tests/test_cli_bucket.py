"""
`mhl verify|diff|xsd|flatten|generate gs://…` through the CLI, over the fake
gcloud on PATH: the rendering, the exit codes, the refusals of the arguments
that take no bucket URL and of the options a bucket has no use for, and the
prerequisite errors.
"""

import os
import re

import pytest

from mhl_suite.classic_seal import seal_classic
from tests.helpers import make_tree, sealed_tree, upload_tree

CARD = {"Clips/a.mov": b"aaaa", "Clips/b.mov": b"bbbbbb", "notes.txt": b"n"}
URL = "gs://bkt/show/A001"


@pytest.fixture
def bucket(fake_gcloud, tmp_path):
    """CARD sealed with md5 and uploaded under URL in the fake bucket `bkt`."""
    bucket = fake_gcloud.bucket("bkt")
    upload_tree(bucket, sealed_tree(tmp_path / "local" / "A001", CARD), "show/A001")
    return bucket


class TestVerifyBucket:
    def test_a_clean_prefix_reads_as_a_local_history(self, mhl, bucket):
        rc, out, err = mhl(["verify", URL])
        assert (rc, err) == (0, "")
        assert out == f"✅ ASC MHL verified: {URL}\n✨️ All MHL manifests have been successfully verified.\n"
        rc, out, _ = mhl(["verify", URL, "-v"])
        assert rc == 0
        assert "[OK] Clips/a.mov  md5: 74b87337454200d4d33f80c4663dc5e5" in out

    def test_a_failure_renders_its_findings_and_exit_code(self, mhl, bucket):
        bucket.put("show/A001/Clips/extra.mov", b"ee")
        rc, _, err = mhl(["verify", URL])
        assert rc == 21
        assert (
            "⚠️  All MHL manifests have been verified, but unknown files were found. "
            f"Re-run with -v, or run 'mhl diff {URL}' to list them."
        ) in err
        bucket.put("show/A001/Clips/a.mov", b"AAAA")
        rc, _, err = mhl(["verify", URL])
        assert rc == 11
        assert f"❌ ASC MHL verification failed: {URL}" in err
        assert "[ERROR] hash mismatch: Clips/a.mov" in err
        assert "❌ Verification failed for some of the MHL files." in err

    def test_recursive_takes_every_history_under_the_prefix(self, mhl, fake_gcloud, tmp_path):
        bucket = fake_gcloud.bucket("bkt")
        upload_tree(bucket, sealed_tree(tmp_path / "local" / "A001", CARD), "show/day/A001")
        upload_tree(bucket, sealed_tree(tmp_path / "local" / "B002", {"x.txt": b"x"}), "show/day/B002")
        rc, out, _ = mhl(["verify", "-r", "gs://bkt/show/day"])
        assert rc == 0
        assert out.splitlines()[:2] == [
            "✅ ASC MHL verified: gs://bkt/show/day/A001",
            "✅ ASC MHL verified: gs://bkt/show/day/B002",
        ]
        rc, out, err = mhl(["verify", "gs://bkt/show/day"])  # without -r: the prefix itself holds no MHL
        assert (rc, out) == (0, "")
        assert err == "No MHL files directly under 'gs://bkt/show/day' (2 found below; use -r for recursive search)\n"

    def test_an_unknown_prefix_is_not_found(self, mhl, bucket):
        rc, _, err = mhl(["verify", "gs://bkt/show/Z999"])
        assert (rc, err) == (2, "Error: 'gs://bkt/show/Z999' not found\n")


class TestVerifyBucketClassic:
    def test_a_classic_manifest_in_the_bucket_renders_as_a_local_one(self, mhl, fake_gcloud, tmp_path):
        root = tmp_path / "local" / "A001"
        make_tree(root, CARD)
        assert seal_classic(os.fspath(root), ["md5"]).code == 0
        (manifest,) = (p.name for p in root.glob("*.mhl"))
        bucket = fake_gcloud.bucket("bkt")
        upload_tree(bucket, root, "show/A001")
        rc, out, err = mhl(["verify", URL])
        assert (rc, err) == (0, "")
        assert out == f"✅ MHL verified: {URL}/{manifest}\n✨️ All MHL manifests have been successfully verified.\n"
        bucket.put("show/A001/Clips/a.mov", b"AAAA")
        rc, _, err = mhl(["verify", URL])
        assert rc == 11
        assert f"❌ Verification failed: {URL}/{manifest}" in err
        assert "[ERROR] hash mismatch: Clips/a.mov" in err


class TestGenerateClassicBucket:
    def test_writes_a_classic_mhl_at_the_prefix_that_verify_then_reads(self, mhl, fake_gcloud):
        bucket = fake_gcloud.bucket("bkt")
        for name, data in CARD.items():
            bucket.put(f"show/RAW/{name}", data)
        url = "gs://bkt/show/RAW"
        rc, out, err = mhl(["generate", "classic", url, "-v"])
        assert (rc, err) == (0, "")
        assert "[OK] Clips/a.mov  md5: 74b87337454200d4d33f80c4663dc5e5" in out
        assert re.search(rf"^Created MHL: {url}/RAW_\d{{4}}-\d{{2}}-\d{{2}}_\d{{6}}Z\.mhl$", out, re.MULTILINE)
        (manifest,) = (n for n in bucket.names("show/RAW") if n.endswith(".mhl"))
        rc, out, _ = mhl(["verify", url])
        assert (rc, out.splitlines()[0]) == (0, f"✅ MHL verified: gs://bkt/{manifest}")
        assert mhl(["generate", "classic", url])[1:] == ("", "")  # quiet on success, as on a drive

    def test_output_goes_to_a_parent_prefix(self, mhl, fake_gcloud):
        bucket = fake_gcloud.bucket("bkt")
        for name, data in CARD.items():
            bucket.put(f"show/RAW/{name}", data)
        rc, out, err = mhl(["generate", "classic", "gs://bkt/show/RAW", "-o", "gs://bkt/show", "-v"])
        assert (rc, err) == (0, "")
        assert "[OK] RAW/Clips/a.mov  md5: 74b87337454200d4d33f80c4663dc5e5" in out
        assert re.search(r"^Created MHL: gs://bkt/show/RAW_\S+\.mhl$", out, re.MULTILINE)
        (manifest,) = (n for n in bucket.names("show") if n.endswith(".mhl"))
        assert manifest.startswith("show/RAW_")
        assert mhl(["verify", "gs://bkt/show"])[0] == 0

    def test_the_seals_own_refusals_name_the_bucket(self, mhl, fake_gcloud):
        bucket = fake_gcloud.bucket("bkt")
        bucket.put("show/RAW/Clips/a.mov", b"aaaa")
        bucket.put("show/RAW/empty.txt", b"")
        rc, _, err = mhl(["generate", "classic", "gs://bkt/show/RAW"])
        assert rc == 2
        assert err == "Error: 'empty.txt' is empty and cannot be sealed\n  Exclude them with: -e /empty.txt\n"
        assert mhl(["generate", "classic", "gs://bkt/show/RAW", "-e", "/empty.txt"])[0] == 0
        rc, _, err = mhl(["generate", "classic", "gs://bkt/show/NOTHING"])
        assert (rc, err) == (2, "Error: 'gs://bkt/show/NOTHING' not found\n")

    def test_an_object_without_md5hash_aborts(self, mhl, fake_gcloud):
        bucket = fake_gcloud.bucket("bkt")
        bucket.put("show/RAW/Clips/a.mov", b"aaaa", composite=True)
        rc, _, err = mhl(["generate", "classic", "gs://bkt/show/RAW"])
        assert rc == 1
        assert err.startswith("Error: 'gs://bkt/show/RAW/Clips/a.mov' carries no md5Hash\n")
        assert bucket.names("show/RAW") == ["show/RAW/Clips/a.mov"]


class TestGenerateBucket:
    def test_appends_a_generation_and_names_it_under_verbose(self, mhl, bucket):
        bucket.put("show/A001/Clips/new.mov", b"nn")
        rc, out, err = mhl(["generate", URL, "-v"])
        assert (rc, err) == (0, "")
        assert "[NEW] Clips/new.mov" in out
        assert "[OK] Clips/a.mov  md5: 74b87337454200d4d33f80c4663dc5e5" in out
        assert re.search(rf"^Created new generation: {URL}/ascmhl/0002_A001_\S+\.mhl$", out, re.MULTILINE)
        assert mhl(["verify", URL])[0] == 0
        assert mhl(["generate", URL])[1:] == ("", "")  # quiet on success, as on a drive

    def test_a_failure_is_reported_and_recorded(self, mhl, bucket):
        bucket.put("show/A001/Clips/a.mov", b"AAAA")
        rc, out, _ = mhl(["generate", URL])
        assert rc == 11
        assert "[ERROR] hash mismatch: Clips/a.mov" in out
        assert len([n for n in bucket.names("show/A001/ascmhl") if n.endswith(".mhl")]) == 2

    def test_an_object_without_md5hash_aborts(self, mhl, bucket):
        bucket.put("show/A001/Clips/a.mov", b"aaaa", composite=True)
        rc, _, err = mhl(["generate", URL])
        assert rc == 1
        assert err.startswith(
            f"Error: '{URL}/Clips/a.mov' carries no md5Hash\n  GCS stores no md5 for a composite upload."
        )
        rc, _, err = mhl(["verify", URL])  # verify reports it per file instead
        assert rc == 11
        assert "[ERROR] cannot verify Clips/a.mov: object carries no md5Hash" in err


class TestBucketSubset:
    """
    `--subset gs://…` for verify and generate asc: rendered as a prefix run is,
    closed as a subset's.
    """

    def test_verify_covers_the_selected_objects_alone(self, mhl, bucket):
        bucket.delete("show/A001/notes.txt")  # gone elsewhere: not this run's business
        rc, out, err = mhl(["verify", "--subset", f"{URL}/Clips/a.mov"])
        assert (rc, err) == (0, "")
        assert out == (
            f"✅ ASC MHL verified: {URL} (subset: 1 of 3 files)\n"
            "✨️ The selected files have been successfully verified.\n"
        )
        bucket.put("show/A001/Clips/a.mov", b"AAAA")
        rc, _, err = mhl(["verify", "--subset", f"{URL}/Clips/a.mov", "--subset", f"{URL}/Clips/b.mov"])
        assert rc == 11
        assert f"❌ ASC MHL verification failed: {URL} (subset: 2 of 3 files)" in err
        assert "❌ Verification failed for some of the selected files." in err
        rc, _, err = mhl(["verify", "--subset", f"{URL}/Clips/zzz.mov"])
        assert (rc, err) == (2, f"Error: '{URL}/Clips/zzz.mov' is neither recorded in the history nor in the bucket\n")
        rc, _, err = mhl(["verify", "--subset", "gs://bkt/show/nowhere/x.mov"])
        assert (rc, err) == (2, "Error: 'gs://bkt/show/nowhere/x.mov' is recorded in no MHL above it\n")

    def test_generate_records_the_named_upload_alone(self, mhl, bucket):
        bucket.put("show/A001/Clips/new.mov", b"nn")
        bucket.put("show/A001/stray.tmp", b"s")
        rc, out, err = mhl(["generate", "-v", "--subset", f"{URL}/Clips/new.mov"])
        assert (rc, err) == (0, "")
        assert "[NOTICE] subset: 1 file recorded from supplied digests, nothing read" in out
        assert ("[NEW] Clips/new.mov" in out, "stray.tmp" in out) == (True, False)
        assert re.search(rf"^Created new generation: {URL}/ascmhl/0002_A001_\S+\.mhl$", out, re.MULTILINE)
        rc, _, err = mhl(["verify", URL])  # the upload is recorded, the stray object is still unknown
        assert (rc, "[WARNING] 1 unknown file" in err) == (21, True)
        rc, _, err = mhl(["generate", "--subset", "gs://bkt/show/RAW/x.mov"])
        assert rc == 2
        assert err.startswith("Error: 'gs://bkt/show/RAW/x.mov' has no ASC MHL history above it\n")

    SUBSET = ("--subset", f"{URL}/Clips")
    MIXED = "--subset takes local paths or gs:// URLs, not both"

    @pytest.mark.parametrize(
        ("argv", "reason"),
        [
            (["verify", *SUBSET, "-r"], "there is no directory for -r to search"),
            (["verify", *SUBSET, "--report"], "--report writes the report into the verified directory"),
            (["verify", *SUBSET, "--directory-hashes"], "--directory-hashes is not available for a bucket"),
            (["verify", *SUBSET, "-a", "xxh64"], "a bucket can only be verified by md5"),
            (["verify", *SUBSET, "--root", "."], "--root pairs a standalone manifest with a local"),
            (["verify", *SUBSET, "--subset", "."], MIXED),
            (["generate", *SUBSET, "--directory-hashes"], "--directory-hashes is not available for a bucket"),
            (["generate", *SUBSET, "-a", "xxh64"], "a bucket can only be verified by md5"),
            (["generate", "--subset", ".", *SUBSET], MIXED),
            (["verify", "--subset", "gs://"], "--subset: 'gs://' names no bucket"),
        ],
    )
    def test_what_a_bucket_subset_cannot_honour_is_a_usage_error(self, mhl, argv, reason):
        rc, _, err = mhl(argv)
        assert (rc, reason in err) == (2, True)

    def test_a_prefix_names_the_history_the_subset_is_judged_from(self, mhl, bucket, tmp_path):
        """
        `verify|generate|flatten gs://PREFIX --subset gs://…`: that prefix's
        MHLs instead of the walk up; a URL outside it is refused (2), as is a
        local PATH with bucket URLs.
        """
        rc, out, err = mhl(["verify", URL, "--subset", f"{URL}/Clips/a.mov"])
        assert (rc, err) == (0, "")
        assert out.startswith(f"✅ ASC MHL verified: {URL} (subset: 1 of 3 files)\n")
        bucket.put("show/A001/Clips/new.mov", b"nn")
        rc, out, err = mhl(["generate", "-v", URL, "--subset", f"{URL}/Clips/new.mov"])
        assert (rc, err) == (0, "")
        assert ("[NEW] Clips/new.mov" in out, "[NOTICE] subset: 1 file recorded from supplied digests" in out) == (
            True,
            True,
        )
        rc, out, err = mhl(["flatten", URL, tmp_path / "out", "--subset", f"{URL}/Clips/a.mov"])
        assert (rc, err) == (0, "")
        assert "(subset: 1 of 4 files)" in out

        rc, _, err = mhl(["verify", URL, "--subset", "gs://bkt/show/B002/x.mov"])
        assert (rc, err) == (2, f"Error: 'gs://bkt/show/B002/x.mov' is outside '{URL}'\n")
        rc, _, err = mhl(["generate", URL, "--subset", "gs://bkt/show/B002/x.mov"])
        assert (rc, err) == (2, f"Error: 'gs://bkt/show/B002/x.mov' is outside '{URL}'\n")
        rc, _, err = mhl(["verify", f"{URL}/Clips", "--subset", f"{URL}/Clips/a.mov"])
        assert (rc, err) == (2, f"Error: no MHL files found under '{URL}/Clips' to verify the subset against\n")
        rc, _, err = mhl(["generate", URL, "--subset", "Clips"])
        assert (rc, "PATH and --subset are both local paths or both gs:// URLs" in err) == (2, True)


class TestDiffBucket:
    def test_a_clean_prefix_reads_as_a_local_diff(self, mhl, bucket):
        rc, out, err = mhl(["diff", URL])
        assert (rc, err) == (0, "")
        assert out == f"✅ No differences: {URL}\n✨️ No differences found.\n"

    def test_findings_render_as_a_drives(self, mhl, bucket):
        bucket.put("show/A001/Clips/extra.mov", b"ee")
        bucket.put("show/A001/Clips/b.mov", b"bb")
        bucket.delete("show/A001/notes.txt")
        rc, _, err = mhl(["diff", URL, "-v"])
        assert rc == 10
        assert f"❌ Differences found: {URL}" in err
        assert "[ERROR] missing file: notes.txt" in err
        assert "[ERROR] size mismatch: Clips/b.mov" in err
        assert "[WARNING] unknown file: Clips/extra.mov" in err
        assert "❌ Differences found for some of the MHL files. See details above." in err

    def test_an_object_without_md5hash_is_diffed_like_any_other(self, mhl, bucket):
        bucket.put("show/A001/Clips/a.mov", b"aaaa", composite=True)
        assert mhl(["verify", URL])[0] == 11
        assert mhl(["diff", URL])[0] == 0

    def test_a_classic_manifest_takes_the_seals_exclusions(self, mhl, fake_gcloud):
        bucket = fake_gcloud.bucket("bkt")
        for name, data in CARD.items():
            bucket.put(f"show/RAW/{name}", data)
        url = "gs://bkt/show/RAW"
        assert mhl(["generate", "classic", url, "-e", "*.txt"])[0] == 0
        rc, _, err = mhl(["diff", url])
        assert (rc, "[WARNING] unknown file: notes.txt" in err) == (21, True)
        assert "⚠️  No differences found, but unknown files were found." in err
        rc, out, _ = mhl(["diff", url, "-e", "*.txt"])
        assert (rc, out.startswith(f"✅ No differences: {url}/RAW_")) == (0, True)

    def test_recursion_and_an_empty_prefix_follow_verify(self, mhl, fake_gcloud, tmp_path):
        bucket = fake_gcloud.bucket("bkt")
        upload_tree(bucket, sealed_tree(tmp_path / "local" / "A001", CARD), "show/day/A001")
        upload_tree(bucket, sealed_tree(tmp_path / "local" / "B002", {"x.txt": b"x"}), "show/day/B002")
        rc, out, _ = mhl(["diff", "-r", "gs://bkt/show/day"])
        assert (rc, out.splitlines()[:2]) == (
            0,
            ["✅ No differences: gs://bkt/show/day/A001", "✅ No differences: gs://bkt/show/day/B002"],
        )
        rc, out, err = mhl(["diff", "gs://bkt/show/day"])
        assert (rc, out) == (0, "")
        assert err == "No MHL files directly under 'gs://bkt/show/day' (2 found below; use -r for recursive search)\n"
        rc, _, err = mhl(["diff", "gs://bkt/show/Z999"])
        assert (rc, err) == (2, "Error: 'gs://bkt/show/Z999' not found\n")


class TestXsdBucket:
    def test_every_mirrored_file_is_validated_naming_the_object(self, mhl, bucket):
        (manifest,) = (n for n in bucket.names("show/A001/ascmhl") if n.endswith(".mhl"))
        rc, out, err = mhl(["xsd", URL])
        assert (rc, err) == (0, "")
        assert out == (
            f"📝 ASC MHL schema valid: gs://bkt/{manifest}\n"
            f"📝 ASC MHL schema valid: {URL}/ascmhl/ascmhl_chain.xml\n"
            "✨️ All MHL files are schema valid.\n"
        )
        bucket.put(manifest, b"not xml at all")
        rc, _, err = mhl(["xsd", URL])
        assert rc == 40
        assert f"🚨 Malformed XML: gs://bkt/{manifest} cannot be parsed." in err
        assert "❌ Schema check failed for some of the MHL files. See details above." in err

    def test_an_empty_prefix_warns_as_a_directory_does(self, mhl, fake_gcloud, tmp_path):
        bucket = fake_gcloud.bucket("bkt")
        upload_tree(bucket, sealed_tree(tmp_path / "local" / "A001", CARD), "show/day/A001")
        rc, out, err = mhl(["xsd", "gs://bkt/show/day"])
        assert (rc, out) == (0, "")
        assert err == "No MHL files directly under 'gs://bkt/show/day' (2 found below; use -r for recursive search)\n"
        assert mhl(["xsd", "-r", "gs://bkt/show/day"])[0] == 0


class TestFlattenBucket:
    def test_writes_the_packing_list_into_the_local_directory(self, mhl, bucket, tmp_path):
        out_dir = tmp_path / "out"
        rc, out, err = mhl(["flatten", URL, str(out_dir), "-v"])
        assert (rc, err) == (0, "")
        assert re.fullmatch(
            rf"Created packing list: {re.escape(str(out_dir))}/packinglist__\S+\.mhl\n"
            rf"Updated collection: {re.escape(str(out_dir))}/ascmhl_collection.xml\n",
            out,
        )
        (packinglist,) = out_dir.glob("*.mhl")
        assert 'filesystem="gcs"' in packinglist.read_text("utf-8")
        assert mhl(["verify", str(packinglist), "--root", str(tmp_path / "local" / "A001")])[0] == 0
        assert [n for n in bucket.names("show/A001") if "packinglist" in n] == []  # the bucket is only read

    def test_a_subset_names_the_records_it_covers(self, mhl, bucket, tmp_path):
        rc, out, _ = mhl(["flatten", "--subset", f"{URL}/Clips", str(tmp_path / "out")])
        assert (rc, out.endswith(" (subset: 2 of 3 files)\n")) == (0, True)
        rc, _, err = mhl(["flatten", "--subset", "gs://bkt/show/RAW/x.mov", str(tmp_path / "out")])
        assert (rc, err.startswith("Error: 'gs://bkt/show/RAW/x.mov' has no ASC MHL history above it")) == (2, True)

    def test_a_prefix_with_no_history_is_refused_naming_the_bucket(self, mhl, fake_gcloud, tmp_path):
        fake_gcloud.bucket("bkt").put("show/RAW/x.mov", b"x")
        rc, _, err = mhl(["flatten", "gs://bkt/show/RAW", str(tmp_path / "out")])
        assert (rc, err) == (30, "Error: 'gs://bkt/show/RAW' has no ASC MHL history\n")


class TestBucketArguments:
    @pytest.mark.parametrize(
        ("argv", "clause"),
        [
            (["flatten", URL, "gs://bkt/out"], "flatten writes the packing list into a directory"),
            (["flatten", ".", "gs://bkt/out"], "flatten writes the packing list into a directory"),
            (["refactor", "gs://bkt/x"], "mhl refactor does not take one"),
            (["refactor", "classic", "report.txt", "--root", "gs://bkt/x"], "mhl refactor does not take one"),
            (["rename", "gs://bkt/a", "gs://bkt/b"], "mhl rename does not take one"),
            (["verify", ".", "--root", "gs://bkt/x"], "--root takes a directory"),
            (["diff", ".", "--root", "gs://bkt/x"], "--root takes a directory"),
        ],
    )
    def test_what_takes_no_bucket_url_says_so_by_name(self, mhl, argv, clause):
        rc, _, err = mhl(argv)
        assert rc == 2
        assert f"is a bucket URL; {clause}" in err

    @pytest.mark.parametrize(
        ("argv", "reason"),
        [
            (["verify", URL, "--report"], "--report writes the report into the verified directory"),
            (["verify", URL, "--directory-hashes"], "--directory-hashes is not available for a bucket"),
            (["verify", URL, "-a", "xxh64"], "a bucket can only be verified by md5"),
            (["verify", URL, "-a", "all"], "a bucket can only be verified by md5"),
            (["generate", URL, "-a", "xxh64"], "a bucket can only be verified by md5"),
            (["generate", URL, "--directory-hashes"], "--directory-hashes is not available for a bucket"),
            (["generate", "classic", URL, "-a", "xxh64"], "a bucket can only be sealed by md5"),
            (["generate", "classic", URL, "-a", "md5,xxh64"], "a bucket can only be sealed by md5"),
            (["generate", "classic", URL, "-a", "null"], "a bucket can only be sealed by md5"),
            (
                ["generate", "classic", URL, "-o", "."],
                "-o '.' is a directory; a classic MHL of a bucket prefix goes to",
            ),
            (
                ["generate", "classic", ".", "-o", "gs://bkt/x"],
                "-o 'gs://bkt/x' names a bucket; a classic MHL of a dir",
            ),
            (
                ["generate", "classic", URL, "-o", "gs://bkt/show/A001/Clips"],
                "is not the sealed prefix or one of its parents",
            ),
            (["generate", "classic", URL, "-o", "gs://other/show"], "is not in the sealed prefix's bucket"),
            (["verify", "gs://"], "names no bucket"),
            (["generate", "gs://bkt/a/../b"], "is not a plain prefix"),
            (["diff", URL, "--root", "."], "--root pairs a standalone manifest with a local"),
            (["flatten", "--subset", f"{URL}/Clips", "--subset", ".", "out"], "not both in one run"),
        ],
    )
    def test_options_a_bucket_has_no_use_for_are_usage_errors(self, mhl, argv, reason):
        rc, _, err = mhl(argv)
        assert (rc, reason in err) == (2, True)

    def test_md5_is_the_one_algorithm_accepted(self, mhl, bucket):
        assert mhl(["verify", URL, "-a", "md5"])[0] == 0
        assert mhl(["generate", URL, "-a", "md5"])[0] == 0
        assert mhl(["generate", "classic", URL, "-a", "md5"])[0] == 0

    def test_without_gcloud_the_prerequisite_is_named(self, mhl, tmp_path, monkeypatch):
        monkeypatch.setenv("PATH", str(tmp_path / "empty"))
        rc, _, err = mhl(["verify", URL])
        assert (rc, err) == (
            2,
            f"Error: '{URL}' needs the gcloud CLI on PATH\n  Install it: https://cloud.google.com/sdk/docs/install\n",
        )

    def test_not_logged_in_is_said_with_the_login_hint(self, mhl, bucket, monkeypatch):
        monkeypatch.setenv("MHL_FAKE_GCS_NO_ACCOUNT", "1")
        rc, _, err = mhl(["generate", URL])
        assert (rc, err) == (1, "Error: gcloud is not logged in\n  Run: gcloud auth login\n")


class TestBucketProgress:
    def test_a_terminal_shows_phase_labels_and_no_paced_bar(self, mhl_tty, live_bars, bucket, tmp_path):
        """User, 2026-10-15: phase labels on the status line only - nothing to pace a bar with."""
        assert mhl_tty(["verify", URL])[0] == 0
        assert mhl_tty(["generate", URL])[0] == 0
        assert mhl_tty(["diff", URL])[0] == 0
        assert mhl_tty(["xsd", URL])[0] == 0
        assert mhl_tty(["flatten", URL, str(tmp_path / "out")])[0] == 0
        verify_bar, generate_bar, diff_bar, xsd_bar, flatten_bar = live_bars
        assert (verify_bar.paced, verify_bar._shown) == (False, ("comparing…", "dim"))
        assert (generate_bar.paced, generate_bar._shown) == (False, ("appending generation 1/1…", "dim"))
        assert (diff_bar.paced, diff_bar._shown) == (False, ("comparing…", "dim"))
        assert (xsd_bar.paced, xsd_bar._shown) == (False, ("validating…", "dim"))
        assert (flatten_bar.paced, flatten_bar._shown) == (False, ("consolidating…", "dim"))
