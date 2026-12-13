"""`mhl generate`: verify data and write a new ASC MHL history generation."""

import argparse
import errno
import io
import os
import signal
import sys
import unicodedata

import pytest

from mhl_suite import hashing as core_hashing
from mhl_suite.ascmhl_history import load_history
from mhl_suite.cli import mhl as mhl_tool
from mhl_suite.cli import toolkit
from tests.helpers import make_tree, odd_name, terminal


def generation_count(root):
    return len(list((root / "ascmhl").glob("*.mhl")))


def generated_tree(mhl, tmp_path, spec):
    root = tmp_path / "pkg"
    make_tree(root, spec)
    assert mhl(["generate", root])[0] == 0
    return root


class TestGenerate:
    def test_generate_initiates_a_history(self, mhl, tmp_path):
        root = tmp_path / "card"
        make_tree(root, {"Clips/a.mov": b"aa"})
        rc, out, err = mhl(["generate", root])
        assert (rc, out, err) == (0, "", "")  # quiet on success
        assert generation_count(root) == 1

    def test_generate_on_managed_appends_a_generation(self, mhl, tmp_path):
        """
        Spec 5.6.4: a managed data set is verified against its records and a
        generation appended. The mhls:sealcontext metadata the first generation
        carries does not disturb our own reader: still quiet.
        """
        root = generated_tree(mhl, tmp_path, {"a.txt": b"x"})
        rc, out, err = mhl(["generate", root])
        assert (rc, out, err) == (0, "", "")
        assert generation_count(root) == 2

    def test_generate_records_new_files_without_failing(self, mhl, tmp_path):
        root = generated_tree(mhl, tmp_path, {"a.txt": b"x"})
        (root / "b.txt").write_bytes(b"y")
        rc, _, _ = mhl(["generate", root])
        assert rc == 0  # recording additions is the point (generate semantics)
        assert generation_count(root) == 2

    def test_tamper_reports_failure(self, mhl, tmp_path):
        root = generated_tree(mhl, tmp_path, {"a.txt": b"good"})
        (root / "a.txt").write_bytes(b"evil")
        rc, out, _ = mhl(["generate", root])
        assert rc == 11
        assert "[ERROR] hash mismatch: a.txt" in out

    def test_unchained_generation_is_exit_34(self, mhl, tmp_path):
        """
        generate does not proceed over a generation file the chain does not
        list, and writes nothing.
        """
        root = generated_tree(mhl, tmp_path, {"a.txt": b"x"})
        manifest = next((root / "ascmhl").glob("*.mhl"))
        manifest.with_name(manifest.name.replace("0001", "0002", 1)).write_bytes(manifest.read_bytes())
        rc, out, err = mhl(["generate", root])
        assert rc == 34
        assert "not recorded in the chain" in out + err
        assert generation_count(root) == 2  # the orphan and 0001; no 0003 was written

    @pytest.mark.parametrize("managed", [False, True], ids=["new", "managed"])
    def test_unreadable_media_aborts_without_a_generation(self, mhl, tmp_path, monkeypatch, managed):
        """A read that fails midway names no file; the error does."""
        root = tmp_path / "card"
        make_tree(root, {"Clips/a.mov": b"aa", "Clips/b.mov": b"bb"})
        if managed:
            assert mhl(["generate", root])[0] == 0
        before = sorted(root.rglob("*"))
        real_get_hashes = core_hashing.get_hashes

        def b_unreadable(path, *args, **kwargs):
            if path.endswith("b.mov"):
                raise OSError(errno.EIO, "Input/output error")
            return real_get_hashes(path, *args, **kwargs)

        monkeypatch.setattr(core_hashing, "get_hashes", b_unreadable)
        rc, out, err = mhl(["generate", root])

        assert (rc, out) == (1, "")
        assert err == f"Error: '{root / 'Clips' / 'b.mov'}' cannot be read: Input/output error\n"
        assert sorted(root.rglob("*")) == before

    def test_directory_hashes_are_opt_in(self, mhl, tmp_path):
        """
        Off by default; --directory-hashes records them and names a new empty
        directory even without -v.
        """
        root = tmp_path / "card"
        make_tree(root, {"Clips/a.mov": b"aa"})
        (root / "Empty").mkdir()
        rc, out, _ = mhl(["generate", root])
        assert rc == 0
        text = next((root / "ascmhl").glob("*.mhl")).read_text()
        assert "<roothash>" not in text
        assert "<directoryhash>" not in text
        assert "Empty/" not in out

        rc, out, _ = mhl(["generate", root, "--directory-hashes"])
        assert rc == 0
        assert "<roothash>" in max((root / "ascmhl").glob("*.mhl")).read_text()
        assert terminal("[NEW] Empty/") in out

    def test_exclude_option_is_recorded_and_applied(self, mhl, tmp_path):
        root = tmp_path / "card"
        make_tree(root, {"a.txt": b"x", "junk.tmp": b"j", "notes.bak": b"b"})
        rc, _, _ = mhl(["generate", root, "-e", "*.tmp", "-e", "*.bak"])
        assert rc == 0
        history = load_history(root)
        assert "*.tmp" in history.latest_ignore_patterns()
        assert "*.bak" in history.latest_ignore_patterns()
        assert {r.path for r in history.generations[0].records} == {"a.txt"}

    def test_generation_records_namespaced_sealcontext(self, mhl, tmp_path):
        """
        Every generation records where its byte-verbatim paths came from - OS,
        kernel, source volume filesystem - as a namespaced mhls:sealcontext
        element inside the hashlist-level <metadata> slot (the schema's anyType
        wildcard, so the manifest stays valid against the official XSD and other
        readers skip it as unknown vendor metadata).
        """
        root = generated_tree(mhl, tmp_path, {"a.txt": b"x"})
        manifest = next((root / "ascmhl").glob("*.mhl"))
        text = manifest.read_text(encoding="utf-8")
        assert 'xmlns:mhls="urn:mhl-suite:sealcontext:1"' in text
        assert "mhls:sealcontext" in text
        assert 'os="' in text
        assert 'kernel="' in text
        assert mhl(["xsd", manifest])[0] == 0


class TestGenerateVerbose:
    def test_verbose_generate_reports_each_file_as_it_is_hashed(self, mhl, tmp_path):
        """
        -v gives one line per file in the suite's one order (mhl_suite.sorting:
        a subtree ahead of its parent's own files), streamed as each file is
        hashed rather than grouped by outcome at the end. The CLI renders
        recorded paths with the platform separator for the terminal.
        """
        root = generated_tree(mhl, tmp_path, {"zebra.mov": b"z"})
        make_tree(root, {"alpha.mov": b"a", "Clips/mid.mov": b"m"})
        rc, out, _ = mhl(["generate", "-v", root])
        assert rc == 0
        reported = [line.split()[1] for line in out.splitlines() if line.startswith(("[OK]", "[NEW]"))]
        assert reported == [os.path.join("Clips", "mid.mov"), "alpha.mov", "zebra.mov"]
        assert "Created new generation:" in out

    def test_verbose_generate_keeps_failures_below_the_streamed_lines(self, mhl, tmp_path):
        """
        A file that fails is reported in the final block with the other
        failures.
        """
        root = generated_tree(mhl, tmp_path, {"a.txt": b"x", "b.txt": b"y"})
        (root / "a.txt").write_bytes(b"changed")
        rc, out, _ = mhl(["generate", "-v", root])
        assert rc == 11
        lines = out.splitlines()
        failed = [i for i, line in enumerate(lines) if "hash mismatch: a.txt" in line]
        passed = [i for i, line in enumerate(lines) if line.startswith("[OK]")]
        assert min(failed) > max(passed)


class TestGenerateProgress:
    def test_generate_on_a_terminal_paces_a_bar_to_the_hashed_volume(self, mhl, mhl_tty, live_bars, tmp_path):
        """
        On a terminal generate runs under one live bar whose total is the byte
        volume it hashes and which ends full and stays on screen; -v lines still
        reach stdout through the bar's console.
        """
        root = generated_tree(mhl, tmp_path, {"a.bin": b"x" * 1000})
        (root / "new.bin").write_bytes(b"z" * 5000)
        rc, out, _ = mhl_tty(["generate", "-v", root])
        assert rc == 0
        (bar,) = live_bars
        (task,) = bar.progress.tasks
        assert task.total == task.completed == 6000
        assert bar.label.plain == f"{mhl_tool._GENERATE_ASC_HEADING}done"
        assert bar._bar.finished_style == "green"
        assert bar.live.transient is False
        assert "new.bin" in out

        (root / "a.bin").write_bytes(b"y" * 1000)
        rc, _, _ = mhl_tty(["generate", root])
        assert rc == 11
        bar = live_bars[-1]
        assert bar.label.plain == f"{mhl_tool._GENERATE_ASC_HEADING}done"
        assert bar._bar.finished_style == "red"

    def test_a_refusal_before_hashing_leaves_no_bar_behind(self, mhl, mhl_tty, live_bars, tmp_path):
        """
        A run refused before any byte was hashed never paced its bar, so the
        empty bar is cleared.
        """
        root = generated_tree(mhl, tmp_path, {"a.txt": b"x"})
        manifest = next((root / "ascmhl").glob("*.mhl"))
        manifest.with_name(manifest.name.replace("0001", "0002", 1)).write_bytes(manifest.read_bytes())
        rc, _, _ = mhl_tty(["generate", root])
        assert rc == 34
        (bar,) = live_bars
        assert not bar.paced
        assert bar.live.transient is True

    @pytest.mark.skipif(not hasattr(signal, "SIGTSTP"), reason="no job control on this platform")
    def test_sigtstp_leaves_a_paused_frame_and_sigcont_brings_the_bar_back(self, monkeypatch):
        """
        While a bar is live, SIGTSTP leaves a frame saying how to come back,
        then stops the process for real; on SIGCONT a fresh display starts
        below the shell's lines with the running label as it was, and a late
        SIGCONT changes nothing. The handlers in place before are given back
        when the bar ends.
        """
        out = io.StringIO()
        monkeypatch.setattr(sys, "stdout", out)
        before = (signal.getsignal(signal.SIGTSTP), signal.getsignal(signal.SIGCONT))
        bar = toolkit.Bar(mhl_tool._GENERATE_ASC_HEADING)
        while_stopped = []

        def stopped(pid, signum):  # what the terminal shows while the process is stopped
            while_stopped.append((pid, signum, bar.label.plain, bar.live.transient, bar.live._started))
            while_stopped.append((signal.getsignal(signal.SIGTSTP), "type 'fg' to resume" in out.getvalue()))

        monkeypatch.setattr(mhl_tool.os, "kill", stopped)
        bar.start()
        try:
            bar.total(100)
            bar.show("card")
            first = bar.live

            signal.raise_signal(signal.SIGTSTP)

            paused = f"{mhl_tool._GENERATE_ASC_HEADING}paused"
            assert while_stopped == [(os.getpid(), signal.SIGTSTP, paused, False, False), (signal.SIG_DFL, True)]
            assert bar.live is not first
            assert bar.live._started
            assert bar.label.plain == f"{mhl_tool._GENERATE_ASC_HEADING}card"
            assert signal.getsignal(signal.SIGTSTP) == bar._on_stop

            resumed = bar.live
            signal.raise_signal(signal.SIGCONT)
            assert bar.live is resumed
        finally:
            bar.stop()
        assert (signal.getsignal(signal.SIGTSTP), signal.getsignal(signal.SIGCONT)) == before
        assert bar.label.plain == f"{mhl_tool._GENERATE_ASC_HEADING}done"


class TestGenerateAlgorithms:
    def test_algorithm_selection_and_rejection(self, mhl, tmp_path):
        root = tmp_path / "card"
        make_tree(root, {"a.txt": b"x"})
        rc, _, _ = mhl(["generate", root, "-a", "md5,c4"])
        assert rc == 0
        manifest = next((root / "ascmhl").glob("*.mhl")).read_text()
        assert "<md5" in manifest
        assert "<c4" in manifest

        rc, _, err = mhl(["generate", root, "-a", "sha256"])
        assert rc == 2
        assert "is not a supported algorithm" in err

    def test_all_is_refused_listing_the_real_names(self, mhl, tmp_path):
        """`all` is a verify selection; it names nothing to write."""
        root = tmp_path / "pkg"
        make_tree(root, {"a.txt": b"x"})
        rc, _, err = mhl(["generate", root, "-a", "all"])
        assert rc == 2
        assert "'all' is not a supported algorithm (choose from xxh128, xxh3, xxh64, md5, sha1, c4)" in err
        assert not (root / "ascmhl").exists()

    def test_default_algorithm_is_xxh128_for_a_new_history(self, mhl, tmp_path):
        root = generated_tree(mhl, tmp_path, {"a.txt": b"x"})
        assert "<xxh128" in next((root / "ascmhl").glob("*.mhl")).read_text()

    def test_default_algorithm_follows_an_existing_history(self, mhl, tmp_path):
        root = tmp_path / "card"
        make_tree(root, {"a.txt": b"x"})
        assert mhl(["generate", root, "-a", "xxh64"])[0] == 0
        (root / "b.txt").write_bytes(b"y")
        assert mhl(["generate", root])[0] == 0
        text = max((root / "ascmhl").glob("*.mhl")).read_text()
        assert text.count("<xxh64 ") == 2
        assert "<xxh128" not in text

    def test_parsed_names_are_canonical_and_deduped(self):
        assert mhl_tool.parse_asc_algorithms(" XXH64 , md5,xxh64") == ["xxh64", "md5"]
        with pytest.raises(argparse.ArgumentTypeError):
            mhl_tool.parse_asc_algorithms(" , ")

    def test_repeated_flags_merge_and_no_flag_leaves_the_choice_to_the_engine(self):
        assert mhl_tool.combine_asc_algorithms([["md5"], ["c4", "md5"]]) == ("md5", "c4")
        assert mhl_tool.combine_asc_algorithms(None) == ()


class TestGenerateTargets:
    """
    What `generate` takes: a directory, or a generation file standing for its
    history.
    """

    def test_a_generation_file_stands_for_its_history(self, mhl, tmp_path):
        root = generated_tree(mhl, tmp_path, {"a.txt": b"x"})
        rc, _, _ = mhl(["generate", next((root / "ascmhl").glob("*.mhl"))])
        assert rc == 0
        assert generation_count(root) == 2

    def test_a_standalone_manifest_points_at_verify_manifest(self, mhl, tmp_path):
        """A packing list is ASC MHL but no generation: the way in is `verify --root`."""
        root = generated_tree(mhl, tmp_path, {"a.txt": b"x"})
        assert mhl(["flatten", root, tmp_path / "out"])[0] == 0
        packing_list = next((tmp_path / "out").glob("packinglist__*.mhl"))
        rc, _, err = mhl(["generate", packing_list])
        assert rc == 2
        assert (
            f"'{packing_list}' is not a generation of an ASC MHL history"
            "\n  Use: mhl verify <file> --root <root_directory>"
        ) in err

    def test_a_file_that_is_no_manifest_is_refused(self, mhl, tmp_path):
        stray = tmp_path / "notes.txt"
        stray.write_text("hello")
        rc, _, err = mhl(["generate", stray])
        assert rc == 2
        assert f"'{stray}' is not a directory" in err

    def test_a_missing_path_is_a_usage_error(self, mhl, tmp_path):
        rc, _, err = mhl(["generate", tmp_path / "ghost"])
        assert rc == 2
        assert "not found" in err


class TestGenerateMixedDialects:
    def test_a_directory_with_classic_mhls_is_flagged_and_generated(self, mhl, tmp_path):
        root = tmp_path / "roll"
        make_tree(root, {"a.mov": b"a"})
        assert mhl(["generate", "classic", root])[0] == 0
        classic = next(root.glob("*.mhl")).name
        rc, _, err = mhl(["generate", root])
        assert rc == 0
        assert f"[NOTICE] '{root}' also holds classic MHL files: {classic}" in err
        assert generation_count(root) == 1

    def test_a_classic_manifest_is_refused_by_name(self, mhl, tmp_path):
        root = tmp_path / "roll"
        make_tree(root, {"a.mov": b"a"})
        assert mhl(["generate", "classic", root])[0] == 0
        rc, _, err = mhl(["generate", next(root.glob("*.mhl"))])
        assert rc == 2
        assert "generate asc works on ASC MHL histories only" in err
        assert not (root / "ascmhl").exists()


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks require elevated privileges on Windows")
class TestGenerateSkippedEntries:
    """
    What a walk passes over without a finding - a symlink, say - is neither
    recorded nor an unknown file, but it must not vanish without a trace either:
    generate lists it as "[SKIP] path (reason)" under -v, the line seal prints
    for the same entry.
    """

    def _card(self, tmp_path):
        root = tmp_path / "card"
        make_tree(root, {"Clips/a.mov": b"aa", "Nested/b.mov": b"bb"})
        (root / "Clips" / "alias.mov").symlink_to(root / "Clips" / "a.mov")
        return root

    def test_generate_lists_skips_under_verbose_only(self, mhl, tmp_path):
        root = self._card(tmp_path)
        rc, out, _ = mhl(["generate", root])
        assert (rc, "[SKIP]" in out) == (0, False)
        rc, out, _ = mhl(["generate", "-v", root])
        assert rc == 0
        assert f"[SKIP] {os.path.join('Clips', 'alias.mov')} (not a regular file)" in out
        assert "alias.mov" not in "".join(p.read_text() for p in (root / "ascmhl").glob("*.mhl"))

    def test_skips_inside_a_nested_history_are_scoped_to_the_root(self, mhl, tmp_path):
        root = self._card(tmp_path)
        assert mhl(["generate", root / "Nested"])[0] == 0
        (root / "Nested" / "link.mov").symlink_to(root / "Nested" / "b.mov")

        rc, out, _ = mhl(["generate", "-v", root])
        assert rc == 0
        assert f"[SKIP] {os.path.join('Nested', 'link.mov')} (not a regular file)" in out


class TestGenerateUnicodeForms:
    """
    Generate records the walk's bytes untouched (byte-exact verifiers match
    <path> against readdir literally), and a name whose normalization form
    drifted in a later round-trip (simulated with an in-place rename to the
    equivalent byte form) is matched to its record by the gated NFC-equivalence
    fallback. Names are explicit escapes - a source literal's byte form is
    host-dependent.
    """

    _NFC = "ros\u00e9.txt"
    _NFD = "rose\u0301.txt"

    def _card(self, mhl, tmp_path, name):
        root = tmp_path / "card"
        root.mkdir()
        (root / name).write_bytes(b"payload")
        (root / "plain.txt").write_bytes(b"control")
        assert mhl(["generate", root])[0] == 0
        return root

    def test_generate_records_walked_bytes_verbatim(self, mhl, tmp_path):
        root = self._card(mhl, tmp_path, self._NFD)
        walked = next(n for n in os.listdir(root) if unicodedata.normalize("NFC", n) == self._NFC)
        manifest = next((root / "ascmhl").glob("0001*.mhl")).read_bytes()
        other = self._NFC if walked == self._NFD else self._NFD
        assert walked.encode("utf-8") in manifest
        assert other.encode("utf-8") not in manifest

    def test_generate_appends_verified_after_form_drift(self, mhl, tmp_path):
        """
        A drifted name matches its record by identity: the new generation
        verifies it rather than restarting its lineage as an original.
        """
        root = self._card(mhl, tmp_path, self._NFC)
        os.rename(root / self._NFC, root / self._NFD)
        if self._NFD not in os.listdir(root):
            pytest.skip("host filesystem does not preserve the renamed normalization form")

        assert mhl(["generate", root])[0] == 0
        gen2 = next((root / "ascmhl").glob("0002*.mhl")).read_bytes()
        assert b'action="verified"' in gen2
        assert b'action="original"' not in gen2


class TestGenerateUnicodeCollisionGuard:
    """
    Two walked names sharing one NFC identity abort generate before hashing
    (mirrors the seal guard). The pair coexists only on a
    normalization-sensitive filesystem, so scandir is wrapped to surface one
    real file under both spellings.
    """

    _NFC = "ros\u00e9.txt"
    _NFD = "rose\u0301.txt"

    class _TwinEntry:
        """A DirEntry double presenting a real entry under another name."""

        def __init__(self, real, name, path):
            self._real = real
            self.name = name
            self.path = path

        def is_dir(self, follow_symlinks=True):
            return self._real.is_dir(follow_symlinks=follow_symlinks)

        def is_file(self, follow_symlinks=True):
            return self._real.is_file(follow_symlinks=follow_symlinks)

        def stat(self, follow_symlinks=True):
            return self._real.stat(follow_symlinks=follow_symlinks)

    def test_generate_aborts_on_equivalent_names(self, mhl, tmp_path, monkeypatch):
        root = tmp_path / "card"
        root.mkdir()
        (root / self._NFD).write_bytes(b"payload")
        (root / "plain.txt").write_bytes(b"control")

        real_scandir = os.scandir

        class _Listing(list):
            """
            os.scandir result double: iterable, iterator, and a context manager,
            so it serves `list(os.scandir(d))`, os.walk's `with` form, and the
            bare next() calls os.walk makes on Python <= 3.11 (3.12+ iterates
            with a for loop instead).
            """

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def __next__(self):
                if not hasattr(self, "_it"):
                    self._it = iter(list(self))
                return next(self._it)

        def twin_scandir(d):
            entries = _Listing(real_scandir(d))
            if os.path.abspath(os.fspath(d)) == str(root):
                for e in list(entries):
                    if unicodedata.normalize("NFC", e.name) == self._NFC:
                        twin = self._NFC if e.name != self._NFC else self._NFD
                        entries.append(self._TwinEntry(e, twin, os.path.join(os.fspath(d), twin)))
            return entries

        monkeypatch.setattr(os, "scandir", twin_scandir)

        rc, _, err = mhl(["generate", root])
        assert rc == 2
        assert "Unicode-equivalent" in err
        assert not (root / "ascmhl").exists(), "aborted generate must write no history"


class TestGenerateUnrecordableNames:
    """
    A name XML cannot carry - bytes that are not UTF-8, a control character -
    has no place in a manifest (spec 6.1, 6.2): generate refuses it by name
    before hashing, and writes nothing.
    """

    @pytest.mark.parametrize("name", ["clip\x01.mov", "clip\udce9.mov"], ids=["control character", "not UTF-8"])
    def test_generate_refuses_names_no_manifest_can_record(self, mhl, tmp_path, name):
        root = tmp_path / "card"
        make_tree(root, {"Clips/ok.mov": b"aa"})
        odd_name(root / "Clips", name)
        rc, out, err = mhl(["generate", "-v", root])
        assert (rc, out) == (2, "")
        assert err.startswith("Error: 1 name cannot be recorded in an MHL:\n")
        assert repr(os.fsencode(f"Clips/{name}")) in err
        assert not (root / "ascmhl").exists(), "a refused generate must write no history"
        assert mhl(["generate", root, "-e", "clip?.mov"])[0] == 0  # the remedy the error names
        assert generation_count(root) == 1

    def test_generate_refuses_an_ignore_pattern_no_manifest_can_record(self, mhl, tmp_path):
        """
        A generation records its patterns, and every later run applies them as
        recorded.
        """
        root = tmp_path / "card"
        make_tree(root, {"a.mov": b"aa"})
        rc, _, err = mhl(["generate", root, "-e", "clip\x01*"])
        assert rc == 2
        assert err.startswith("Error: ignore pattern b'clip\\x01*' cannot be recorded in an MHL (control character)\n")
        assert not (root / "ascmhl").exists()

    def test_generate_refuses_a_root_no_generation_can_be_named_after(self, mhl, tmp_path):
        """
        Spec 6.3 names a generation after its directory, and the chain file
        records that name.
        """
        root = odd_name(tmp_path, "ca\x01rd", None)
        (root / "a.mov").write_bytes(b"aa")
        rc, _, err = mhl(["generate", root])
        assert rc == 2
        assert "cannot take a generation: its name cannot be recorded in an MHL (control character)" in err
        assert not (root / "ascmhl").exists()


class TestGenerateSubset:
    """
    `mhl generate --subset`: verify and record a select subset of an existing
    history (spec 5.6.5), the history inferred from the paths: the closest one
    holding each.
    """

    def test_subset_generation_is_appended_with_its_notice(self, mhl, tmp_path, monkeypatch):
        root = generated_tree(mhl, tmp_path, {"A001/C1.mov": b"a1", "B002/C3.mov": b"b3"})
        (root / "B002" / "C3.mov").write_bytes(b"XX")  # outside the subset
        monkeypatch.chdir(tmp_path)
        rc, out, err = mhl(["generate", "--subset", "pkg/A001"])  # relative to the current directory
        assert (rc, out, err) == (0, "[NOTICE] subset: 1 file hashed, nothing else read\n", "")
        assert generation_count(root) == 2

    def test_nested_histories_resolve_to_the_closest_and_unrelated_ones_run_apart(self, mhl, tmp_path):
        root = tmp_path / "Day01"
        make_tree(root, {"A001/C1.mov": b"a1", "B002/C3.mov": b"b3", "notes.txt": b"n"})
        for history_root in (root / "A001", root / "B002", root):
            assert mhl(["generate", history_root])[0] == 0  # the Day01 run propagates into A001 and B002
        rc, out, _ = mhl(["generate", "-v", "--subset", root / "A001" / "C1.mov"])
        assert rc == 0
        assert (generation_count(root / "A001"), generation_count(root)) == (3, 1)  # Day01's reference goes stale
        # One path in A001's own History and one in Day01's scope: one run from Day01, which refreshes the reference.
        rc, out, _ = mhl(["generate", "-v", "--subset", root / "A001" / "C1.mov", "--subset", root / "notes.txt"])
        assert rc == 0
        assert (generation_count(root / "A001"), generation_count(root)) == (4, 2)
        assert out.count("Created new generation:") == 2
        # Unrelated Histories get one run each; a History's own root names its whole data set.
        rc, out, _ = mhl(["generate", "-v", "--subset", root / "A001" / "C1.mov", "--subset", root / "B002"])
        assert rc == 0
        assert out.count("[NOTICE] subset: 1 file hashed, nothing else read") == 1
        assert out.count("Created new generation:") == 2
        assert (generation_count(root / "A001"), generation_count(root / "B002"), generation_count(root)) == (5, 3, 2)
        assert mhl(["verify", root])[0] == 0

    def test_a_path_names_the_history_to_update_and_every_one_between_gets_a_reference(
        self, mhl, tmp_path, monkeypatch
    ):
        """
        `generate PATH --subset`: the file is recorded in its closest History,
        PATH's History (and any between) gets a generation carrying a fresh
        reference; the subset paths stay relative to the current directory, and
        one outside PATH is refused (2) before anything is written.
        """
        root = tmp_path / "Day01"
        make_tree(root, {"A001/C1.mov": b"a1", "B002/C3.mov": b"b3", "notes.txt": b"n"})
        for history_root in (root / "A001", root / "B002", root):
            assert mhl(["generate", history_root])[0] == 0
        (root / "A001" / "C2.mov").write_bytes(b"a2")
        monkeypatch.chdir(tmp_path)
        rc, out, err = mhl(["generate", "-v", "Day01", "--subset", "Day01/A001/C2.mov"])
        assert (rc, err) == (0, "")
        assert terminal("[NEW] A001/C2.mov") in out
        assert out.count("Created new generation:") == 2
        assert (generation_count(root / "A001"), generation_count(root / "B002"), generation_count(root)) == (3, 2, 2)
        assert "<hashlistreference>" in max((root / "ascmhl").glob("*.mhl")).read_text()
        assert mhl(["verify", root])[0] == 0  # the reference is current
        rc, out, err = mhl(["generate", "Day01/A001", "--subset", "Day01/A001/C2.mov"])  # PATH is the closest: as today
        assert (rc, out) == (0, "[NOTICE] subset: 1 file hashed, nothing else read\n")
        assert (generation_count(root / "A001"), generation_count(root)) == (4, 2)

        rc, _, err = mhl(["generate", "Day01/A001", "--subset", "Day01/B002/C3.mov"])
        assert (rc, err) == (2, "Error: 'Day01/B002/C3.mov' is outside 'Day01/A001'\n")
        rc, _, err = mhl(["generate", "Day01", "--subset", "A001/C2.mov"])  # relative to the cwd, never to PATH
        assert (rc, err) == (2, "Error: 'A001/C2.mov' is outside 'Day01'\n")
        rc, _, err = mhl(["generate", "Day01", "--subset", "gs://bkt/Day01/A001/C2.mov"])
        assert (rc, "PATH and --subset are both local paths or both gs:// URLs" in err) == (2, True)
        assert (generation_count(root / "A001"), generation_count(root)) == (4, 2)

    def test_directory_hashes_are_recorded_for_directories_wholly_inside_the_subset(self, mhl, tmp_path):
        root = generated_tree(mhl, tmp_path, {"A001/C1.mov": b"a1", "B002/C3.mov": b"b3"})
        rc, out, err = mhl(["generate", "--subset", root / "A001", "--directory-hashes"])
        assert (rc, err) == (0, "")
        text = max((root / "ascmhl").glob("*.mhl")).read_text()
        assert "<directoryhash>" in text
        assert "<roothash>" not in text
        rc, out, _ = mhl(["generate", "--subset", root / "A001" / "C1.mov", "--directory-hashes"])
        assert (rc, "[NOTICE] directory hashes: no directory lies wholly inside the subset" in out) == (0, True)

    def test_exclude_patterns_heal_a_deletion_inside_the_subset_and_stop_at_unreached_histories(self, mhl, tmp_path):
        root = generated_tree(mhl, tmp_path, {"A001/C1.mov": b"a1", "A001/C2.mov": b"a2", "B002/x.mov": b"b"})
        assert mhl(["generate", root / "B002"])[0] == 0
        (root / "A001" / "C2.mov").unlink()
        rc, out, err = mhl(["generate", "--subset", root / "A001", "-e", "/A001/C2.mov"])
        assert (rc, out, err) == (0, "[NOTICE] subset: 1 file hashed, nothing else read\n", "")
        assert mhl(["verify", root])[0] == 0
        rc, _, err = mhl(["generate", "--subset", root / "A001", "-e", "*.tmp"])
        assert rc == 2
        assert "-e '*.tmp' also applies to the nested history at 'B002', which the subset does not reach" in err

    def test_what_a_subset_cannot_honour_is_refused(self, mhl, tmp_path):
        root = generated_tree(mhl, tmp_path, {"A001/C1.mov": b"a1"})
        rc, _, err = mhl(["generate", "--subset", root / "A001", "--subset", "gs://bucket/Day01/A001"])
        assert (rc, "--subset takes local paths or gs:// URLs, not both" in err) == (2, True)
        rc, _, err = mhl(["generate", "--subset", root / "ghost.mov"])
        assert (rc, f"'{root / 'ghost.mov'}' is neither recorded in the history nor on disk" in err) == (2, True)

        fresh = tmp_path / "fresh"
        make_tree(fresh, {"a.mov": b"a"})
        rc, _, err = mhl(["generate", "--subset", fresh / "a.mov"])
        assert (rc, "has no ASC MHL history above it" in err) == (2, True)
        assert "mhl generate <directory>" in err
        assert (generation_count(root), (fresh / "ascmhl").exists()) == (1, False)
        rc, _, err = mhl(["generate"])
        assert (rc, "the following arguments are required: path" in err) == (2, True)
