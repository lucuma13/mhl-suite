"""`mhl generate classic`: write a classic MHL of a directory."""

import argparse
import os
import unicodedata

import pytest

from mhl_suite import classic_seal
from mhl_suite.algorithms import classic_seal_tag
from mhl_suite.cli import mhl as mhl_tool
from tests.helpers import _sensitive_fs, make_tree


class TestGenerateClassicMixedDialects:
    def test_a_directory_with_an_asc_history_is_flagged_and_written(self, mhl, tmp_path):
        root = tmp_path / "roll"
        make_tree(root, {"a.mov": b"a"})
        assert mhl(["generate", root])[0] == 0
        rc, _, err = mhl(["generate", "classic", root])
        assert rc == 0
        assert f"[NOTICE] '{root}' also holds an ASC MHL history" in err
        assert len(list(root.glob("*.mhl"))) == 1


class TestGenerateClassicProgress:
    def test_generate_classic_on_a_terminal_paces_a_bar_to_the_hashed_volume(self, mhl_tty, live_bars, tmp_path):
        """
        On a terminal generate classic runs under one live bar whose total is
        the byte volume it hashes and which ends full, reading "done" and
        staying on screen; -v lines still reach stdout through the bar's
        console.
        """
        root = tmp_path / "roll"
        make_tree(root, {"a.mov": b"a" * 1000, "B/b.mov": b"b" * 2000})
        rc, out, _ = mhl_tty(["generate", "classic", "-v", root])
        assert rc == 0
        (bar,) = live_bars
        (task,) = bar.progress.tasks
        assert task.total == task.completed == 3000
        assert bar.label.plain == f"{mhl_tool._GENERATE_CLASSIC_HEADING}done"
        assert bar._bar.finished_style == "green"
        assert bar.live.transient is False
        assert f"Created MHL: {next(root.glob('*.mhl'))}" in out


class TestGenerateClassicAlgorithmHelpHint:
    """
    The generate classic edges of the `-h <algo>` slip hint (the hint itself:
    test_cli_invocation).
    """

    def test_generate_classic_does_not_treat_all_as_an_algorithm(self, mhl):
        # 'all' is verify-only; for generate classic, '-h all' is argparse's plain usage error.
        rc, _, err = mhl(["generate", "classic", "-h", "all"])
        assert rc == 2
        assert "did you mean" not in err


class TestGenerateClassicUnicodeForms:
    """
    seal records the walk's bytes verbatim in <file>. Byte-exact verifiers match
    manifest paths against readdir output literally, so any rewriting at seal
    time breaks them; normalizing verifiers accept either form. The walk is
    patched to yield one explicit form, so the contract is exercised whatever
    the host filesystem normalizes at write time.
    """

    _NFC_NAME = "R\u00e9.txt"  # R + precomposed é
    _NFD_NAME = "Re\u0301.txt"  # R + e + combining acute

    def _seal_walking(self, mhl, tmp_path, monkeypatch, on_disk, form):
        (tmp_path / on_disk).write_bytes(b"data")
        real_walk = classic_seal.sealable_files

        def forced_walk(*args, **kwargs):
            for p, rel, stat_result in real_walk(*args, **kwargs):
                yield unicodedata.normalize(form, p), unicodedata.normalize(form, rel), stat_result

        monkeypatch.setattr(classic_seal, "sealable_files", forced_walk)
        assert mhl(["generate", "classic", tmp_path, "-a", "md5"])[0] == 0
        return next(tmp_path.glob("*.mhl")).read_bytes()

    def test_generate_classic_writes_walked_nfd_path_verbatim(self, mhl, tmp_path, monkeypatch):
        manifest = self._seal_walking(mhl, tmp_path, monkeypatch, self._NFD_NAME, "NFD")
        assert self._NFD_NAME.encode("utf-8") in manifest
        assert self._NFC_NAME.encode("utf-8") not in manifest, "seal rewrote the walked form"

    def test_generate_classic_writes_walked_nfc_path_verbatim(self, mhl, tmp_path, monkeypatch):
        manifest = self._seal_walking(mhl, tmp_path, monkeypatch, self._NFC_NAME, "NFC")
        assert self._NFC_NAME.encode("utf-8") in manifest
        assert self._NFD_NAME.encode("utf-8") not in manifest


class TestGenerateClassicNotFoundVariantHint:
    """
    seal's root is left to the OS, but a not-found error suggests a real on-disk
    path that differs only in Unicode normalization. Simulated on a
    normalization-sensitive filesystem, the only place the mismatch is
    observable.
    """

    _VOL = os.path.join(os.sep, "vol")
    _NFC = "ros\u00e9"  # rosé: precomposed é (U+00E9)
    _NFD = "rose\u0301"  # rosé: e + combining acute (U+0301); same NFC key

    def test_generate_classic_not_a_directory_suggests_variant(self, mhl, monkeypatch):
        nfd_dir = os.path.join(self._VOL, self._NFD)
        dirs = {os.sep, self._VOL, nfd_dir}
        lexists, scandir = _sensitive_fs(dirs)
        monkeypatch.setattr(os.path, "lexists", lexists)
        monkeypatch.setattr(os, "scandir", scandir)
        monkeypatch.setattr(os.path, "exists", lambda p: p in dirs)
        monkeypatch.setattr(os.path, "isdir", lambda p: p in dirs)
        # The fabricated paths are absolute and drive-less; keep abspath an identity so Windows doesn't prepend a drive.
        monkeypatch.setattr(os.path, "abspath", lambda p: p)
        rc, _, err = mhl(["generate", "classic", os.path.join(self._VOL, self._NFC)])  # NFC dir, not on disk
        assert rc == 2
        assert "did you mean" in err
        assert nfd_dir in err


class TestGenerateClassicAlgorithms:
    """generate classic -a: comma lists, repeats, and the default."""

    def test_legacy_spelling_resolves_to_the_canonical_name(self):
        assert mhl_tool.parse_classic_algorithms("xxhash") == ["xxh64"]

    def test_order_preserved(self):
        assert mhl_tool.parse_classic_algorithms("md5,sha1,xxhash") == ["md5", "sha1", "xxh64"]

    def test_aliases_of_one_tag_collapse(self):
        # xxhash and xxh64 both map to xxhash64be; one name survives.
        assert mhl_tool.parse_classic_algorithms("xxhash,xxh64") == ["xxh64"]

    def test_whitespace_and_case_tolerated(self):
        assert mhl_tool.parse_classic_algorithms(" MD5 , XXHash ") == ["md5", "xxh64"]

    @pytest.mark.parametrize("value", ["md5,blake2", " , "])
    def test_unknown_or_empty_list_is_refused(self, value):
        with pytest.raises(argparse.ArgumentTypeError):
            mhl_tool.parse_classic_algorithms(value)

    def test_no_flag_defaults_to_xxh64(self):
        assert mhl_tool.combine_classic_algorithms(None) == ["xxh64"]
        assert classic_seal_tag("xxh64") == "xxhash64be"

    def test_repeated_flags_flatten_and_dedup(self):
        assert mhl_tool.combine_classic_algorithms([["md5"], ["sha1"], ["md5"]]) == ["md5", "sha1"]
