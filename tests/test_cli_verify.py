"""
`mhl verify`: read-only verification of either dialect, one manifest, one
history or a whole tree. An ASC MHL history verifies as a flatten operation
(spec 5.6.7) followed by a manifest verify (5.6.4) - nothing is appended;
recording a verification is `mhl generate`'s job.

Covered here: the CLI surface (arguments, bare dispatch, output routing, the
summary line, exit codes, -a/--root/-r), the orchestration it drives
(discovery, per-item dispatch, first-non-zero aggregation, the progress bar and
its byte weights), and end-to-end runs on real manifests of both dialects. The
report model/renderer is unit-tested in test_report.py, the discovery seams in
test_discovery.py.
"""

import argparse
import hashlib
import io
import os
import re
import shlex
import sys
import tempfile
from pathlib import Path

import pytest
import xxhash
from hypothesis import HealthCheck, given, settings, strategies
from lxml import etree

from mhl_suite import ascmhl_history, discovery, osutils
from mhl_suite.ascmhl_ops import flatten_ascmhl
from mhl_suite.cli import mhl as mhl_tool
from mhl_suite.cli import toolkit
from mhl_suite.testing import seal_helper
from mhl_suite.verify import VERIFY_ALL, HashComparison, RenderedLine, Status, VerifyEntry, VerifyReport
from tests.helpers import _sensitive_fs, get_hash, make_multi_hash_mhl, make_package, make_tree, terminal

# -----------------------------------------------------------------------------
# Module-level helpers
# -----------------------------------------------------------------------------

_ASCMHL_NAMESPACE = "urn:ASC:MHL:v2.0"

# Windows reserves these device names at every extension; attempting to create
# e.g. CON.mhl on Windows raises PermissionError / FileNotFoundError.
_WINDOWS_RESERVED_NAMES = ["CON", "PRN", "AUX", "NUL", "COM1", "COM2", "LPT1", "LPT2"]

# All vendor example fixtures (classic + ASC MHL) are deliberately aligned to
# this total so each parser can be checked against the same known value.
_ALIGNED_FIXTURE_TOTAL_BYTES = 18_004_919_466

#: Directory containing real-tool MHL fixture files used by the suite. Each file
# : is a verbatim (anonymised) MHL output from a specific transfer tool, named :
# <tool>_<format>.mhl (e.g. shotputpro_ascmhl.mhl).
FIXTURES_DIR = Path(__file__).parent / "fixtures"

# Templates for the write_mhl fixture's minimal ASC MHL 2.0 generation files.
_MHL_TMPL = """\
<?xml version="1.0" encoding="UTF-8"?>
<hashlist version="2.0" xmlns="urn:ASC:MHL:v2.0">
  <hashes>
{entries}  </hashes>
</hashlist>"""

_HASH_ENTRY = """\
    <hash>
      <path size="{size}">{path}</path>
      <xxh64 action="{action}" hashdate="2026-05-30T12:00:00+00:00">{digest}</xxh64>
    </hash>
"""


def _write_ascmhl(path: Path, entries: list[dict]) -> None:
    """Write a minimal ASC MHL 2.0 generation file to *path*.

    Each entry dict must have "path", "size", "action", and "digest" keys. Used
    by the Unicode-guard tests that need to craft specific size attributes
    without going through the write_mhl fixture (which only writes well-formed
    decimal sizes).
    """
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        f'<hashlist version="2.0" xmlns="{_ASCMHL_NAMESPACE}">',
        "  <hashes>",
    ]
    for e in entries:
        lines += [
            "    <hash>",
            f'      <path size="{e["size"]}" lastmodificationdate="2026-01-01T00:00:00+00:00">{e["path"]}</path>',
            f'      <xxh64 action="{e["action"]}" hashdate="2026-01-01T00:00:00+00:00">{e["digest"]}</xxh64>',
            "    </hash>",
        ]
    lines += ["  </hashes>", "</hashlist>"]
    path.write_text("\n".join(lines), encoding="utf-8")


def stub_verify_ascmhl(monkeypatch, code, entries=None):
    """Replace discovery's verify_ascmhl with a stub returning a fixed report,
    so dispatch/wiring tests pin the structured result without real hashing."""
    report = discovery.VerifyReport(entries=entries or [], code=code)
    monkeypatch.setattr(discovery, "verify_ascmhl", lambda *a, **k: report)


def _pkg_item(manifest):
    """An AscmhlHistory item wrapping one (possibly dummy) generation manifest."""
    return discovery.AscmhlHistory(root=manifest.parent.parent, manifests=[manifest])


def call_verify(manifest):
    """Verify one ASC MHL history item (the verify_ascmhl path the wiring tests
    stub); return its exit code."""
    rc, _mr = discovery.verify_item(_pkg_item(manifest), verbose=False)
    return rc


def _history_total(latest_mhl):
    """
    The package byte weight, computed the way discovery does: parse every
    generation in the ascmhl/ folder (corrupt ones skipped) into a History and
    sum its verifiable originals. Bypasses the chain gate so weight-specific
    inputs don't need a sealed chain.
    """
    gens = []
    for i, path in enumerate(sorted(latest_mhl.parent.glob("*.mhl")), start=1):
        try:
            gens.append(ascmhl_history.parse_generation_manifest(path, i))
        except etree.XMLSyntaxError:
            continue
    history = ascmhl_history.History(root=latest_mhl.parent.parent, generations=gens)
    return ascmhl_history.history_byte_total(history)


def _classic_total(mhl):
    """The classic manifest byte weight, via the discovery item (0 when malformed/missing)."""
    return discovery.ClassicManifest(path=mhl).weight()


class FakeConsole:
    """
    Minimal stand-in for rich.Console: records what would be printed instead
    of emitting it, so tests can assert on routed output without touching the
    real stdout/stderr.
    """

    def __init__(self):
        self._out = io.StringIO()

    def print(self, msg, **kwargs):
        self._out.write(msg + "\n")

    def getvalue(self) -> str:
        return self._out.getvalue()


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def write_mhl():
    """
    Factory fixture that writes a minimal ASC MHL 2.0 generation file.

    Usage::

        def test_something(tmp_path, write_mhl):
            ascdir = tmp_path / "ascmhl" ascdir.mkdir() write_mhl(ascdir, "0001.mhl", [
                {"path": "clip.mov", "size": "1000000",
                 "action": "original", "digest": "aabbccdd"},
            ])

    Each entry dict must contain ``path``, ``size``, ``action``, and ``digest``.
    Returns the :class:`~pathlib.Path` of the written file.
    """

    def _write(ascdir: Path, name: str, entries: list[dict]) -> Path:
        body = "".join(_HASH_ENTRY.format(**e) for e in entries)
        mhl = ascdir / name
        mhl.write_text(_MHL_TMPL.format(entries=body))
        return mhl

    return _write


@pytest.fixture
def load_fixture_mhl():
    """
    Factory fixture that copies a fixture MHL file into a test directory.

    Usage::

        def test_something(tmp_path, load_fixture_mhl):
            ascdir = tmp_path / "ascmhl" ascdir.mkdir() mhl = load_fixture_mhl(ascdir, "shotputpro_ascmhl.mhl")

    The fixture file is read from the ``fixtures/`` directory next to this test
    module and written verbatim into *dest_dir* under its original filename.
    Returns the :class:`~pathlib.Path` of the written file.
    """

    def _load(dest_dir: Path, fixture_name: str) -> Path:
        src = FIXTURES_DIR / fixture_name
        dest = dest_dir / fixture_name
        dest.write_bytes(src.read_bytes())
        return dest

    return _load


@pytest.fixture
def ascmhl_setup(tmp_path):
    """A dummy generation file in a history layout (the engine is stubbed by its users)."""
    pkg = tmp_path / "pkg"
    ascdir = pkg / "ascmhl"
    ascdir.mkdir(parents=True)
    manifest = ascdir / "0001.mhl"
    manifest.write_text("<dummy/>")
    return manifest


# ---------------------------------------------------------------------------
# End to end: `mhl verify` on real manifests
# ---------------------------------------------------------------------------


def snapshot(root):
    """{relative path: bytes} of every file under root."""
    return {p.relative_to(root): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


def mixed_tree(mhl, tmp_path):
    """
    A shoot day: roll A001 sealed classic, roll B001 carrying an ASC MHL
    history.
    """
    day = tmp_path / "day"
    make_tree(day, {"A001/Clips/a.mov": b"aa", "B001/Clips/b.mov": b"bb"})
    assert mhl(["generate", "classic", day / "A001"])[0] == 0
    assert mhl(["generate", day / "B001"])[0] == 0
    return day


def generated_tree(mhl, tmp_path, spec):
    """A card of `spec` files carrying a one-generation ASC MHL history."""
    root = tmp_path / "pkg"
    make_tree(root, spec)
    assert mhl(["generate", root])[0] == 0
    return root


def generation_count(root):
    return len(list((root / "ascmhl").glob("*.mhl")))


class TestVerifyTree:
    def test_mixed_tree_verifies_read_only(self, mhl, tmp_path):
        """
        Both dialects in one run, one status line each and the summary; the
        suite's own vendor metadata in the generation (mhls:sealcontext) is read
        past silently. Nothing is written (spec 5.6.4 Manifest Verify).
        """
        day = mixed_tree(mhl, tmp_path)
        before = snapshot(day)
        rc, out, err = mhl(["verify", "-r", day])
        assert (rc, err) == (0, "")
        assert "MHL verified" in out
        assert f"ASC MHL verified: {day / 'B001'}" in out
        assert "All MHL manifests have been successfully verified." in out
        assert "[OK]" not in out  # per-file lines are -v only
        assert snapshot(day) == before

    def test_verbose_success_output(self, mhl, tmp_path):
        """-v adds one [OK] line per file, on stdout, for either dialect."""
        day = mixed_tree(mhl, tmp_path)
        rc, out, err = mhl(["verify", "-v", "-r", day])
        assert (rc, err) == (0, "")
        assert f"[OK] {os.path.join('Clips', 'a.mov')}" in out
        assert f"[OK] {os.path.join('Clips', 'b.mov')}" in out

    def test_failure_goes_to_stderr_with_the_failure_summary(self, mhl, tmp_path):
        day = mixed_tree(mhl, tmp_path)
        (day / "B001/Clips/b.mov").write_bytes(b"cc")  # same size, other digest
        rc, out, err = mhl(["verify", "-r", day])
        assert rc == 11
        assert f"[ERROR] hash mismatch: {os.path.join('Clips', 'b.mov')}" in err
        assert "ASC MHL verification failed" in err
        assert "Verification failed for some of the MHL files" in err
        assert "[ERROR]" not in out

    def test_presence_findings_keep_their_codes_and_write_nothing(self, mhl, tmp_path):
        """
        An unknown file (spec 5.6.3) is 21, a warning counted by default and
        listed under -v; a missing one is 10 and outranks it. Findings, never
        recorded: the history keeps its one generation.
        """
        root = generated_tree(mhl, tmp_path, {"a.txt": b"x", "b.txt": b"y"})
        (root / "c.txt").write_bytes(b"z")
        rc, _, err = mhl(["verify", root])
        assert rc == 21
        assert f"⚠️  ASC MHL verified, with unknown files: {root}" in err
        assert "[WARNING] 1 unknown file (list with -v)" in err
        assert "c.txt" not in err
        assert (
            f"⚠️  All MHL manifests have been verified, but unknown files were found."
            f" Re-run with -v, or run 'mhl diff {shlex.quote(str(root))}' to list them."
        ) in err
        assert "Verification failed" not in err
        rc, _, err = mhl(["verify", "-v", root])
        assert (rc, "[WARNING] unknown file: c.txt" in err) == (21, True)
        assert "⚠️  All MHL manifests have been verified, but unknown files were found. See details above." in err
        (root / "b.txt").unlink()
        rc, _, err = mhl(["verify", root])
        assert rc == 10
        assert "missing file: b.txt" in err
        assert generation_count(root) == 1

    def test_directory_hash_findings_are_warnings(self, mhl, tmp_path):
        """
        verify --directory-hashes: a directory whose pair moved warns and the
        pass still verifies; an unknown directory is listed under -v only.
        """
        root = tmp_path / "pkg"
        make_tree(root, {"Clips/a.mov": b"aa"})
        assert mhl(["generate", root, "--directory-hashes"])[0] == 0
        (root / "Loose").mkdir()
        (root / "Clips" / "b.mov").write_bytes(b"bb")
        rc, _, err = mhl(["verify", root, "--directory-hashes"])
        assert rc == 12
        assert f"⚠️  ASC MHL verified, with directory hash mismatches: {root}" in err
        assert terminal("[WARNING] directory hash mismatch: Clips/") in err
        assert terminal("[WARNING] directory hash mismatch: ./") in err
        assert "Loose" not in err
        assert "with warnings" in err
        assert "Verification failed" not in err
        rc, _, err = mhl(["verify", "-v", root, "--directory-hashes"])
        assert (rc, terminal("[WARNING] unknown directory: Loose/") in err) == (12, True)

    def test_unknown_files_never_mask_a_later_failure(self, mhl, tmp_path):
        """
        A walk exits on its first non-zero code, but unknown files (21) are a
        warning: a failure in a later history replaces it.
        """
        day = tmp_path / "day"
        make_tree(day, {"A001/a.mov": b"aa", "B001/b.mov": b"bb"})
        for roll in ("A001", "B001"):
            assert mhl(["generate", day / roll])[0] == 0
        (day / "A001/extra.mov").write_bytes(b"e")
        (day / "B001/b.mov").write_bytes(b"cc")
        rc, _, err = mhl(["verify", "-r", day])
        assert rc == 11
        assert err.index("ASC MHL verified, with unknown files") < err.index("[ERROR] hash mismatch: b.mov")
        assert "Verification failed for some of the MHL files" in err

    def test_unchained_generation_is_exit_34(self, mhl, tmp_path):
        """
        A generation file the chain does not list fails the history (spec 5.4:
        the chain is the contents).
        """
        root = generated_tree(mhl, tmp_path, {"a.txt": b"x"})
        manifest = next((root / "ascmhl").glob("*.mhl"))
        manifest.with_name(manifest.name.replace("0001", "0002", 1)).write_bytes(manifest.read_bytes())
        rc, out, err = mhl(["verify", root])
        assert rc == 34
        assert "not recorded in the chain" in out + err
        assert generation_count(root) == 2  # the orphan and 0001; nothing appended

    def test_missing_generation_is_exit_33(self, mhl, tmp_path):
        """
        A generation the chain lists but the folder lacks fails the history -
        even the only one.
        """
        root = generated_tree(mhl, tmp_path, {"a.txt": b"x"})
        next((root / "ascmhl").glob("*.mhl")).unlink()
        for target in (root, root / "ascmhl"):
            rc, _, err = mhl(["verify", target])
            assert rc == 33, target
            assert "is recorded in the chain but missing" in err

    def test_directory_without_manifests_warns_and_passes(self, mhl, tmp_path):
        """
        Nothing found is neither a pass nor a failure: a warning, exit 0, no
        summary line.
        """
        make_tree(tmp_path, {"a.mov": b"a"})
        rc, out, err = mhl(["verify", tmp_path])
        assert rc == 0
        assert f"No MHL files found under '{tmp_path}'" in err
        assert "successfully verified" not in out + err
        assert "Verification failed" not in out + err


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks require elevated privileges on Windows")
class TestSkippedEntries:
    """
    What the walk passes over without a finding (e.g. a symlink) is listed as
    "[SKIP] path (reason)" under -v.
    """

    def test_verbose_lists_skipped_entries(self, mhl, tmp_path):
        root = tmp_path / "card"
        make_tree(root, {"Clips/a.mov": b"aa"})
        (root / "Clips" / "alias.mov").symlink_to(root / "Clips" / "a.mov")
        assert mhl(["generate", root])[0] == 0
        skip_line = f"[SKIP] {os.path.join('Clips', 'alias.mov')} (not a regular file)"
        rc, out, _ = mhl(["verify", "-v", root])
        assert (rc, skip_line in out) == (0, True), out
        rc, out, _ = mhl(["verify", root])
        assert (rc, "[SKIP]" in out) == (0, False), out


class TestVerifyTarget:
    def test_a_generation_file_or_history_folder_resolves_to_its_history(self, mhl, tmp_path):
        day = mixed_tree(mhl, tmp_path)
        assert mhl(["generate", day / "B001"])[0] == 0
        first = next((day / "B001/ascmhl").glob("0001_*.mhl"))
        for target in (first, day / "B001/ascmhl"):
            rc, out, _ = mhl(["verify", target])
            assert rc == 0, target
            assert f"ASC MHL verified: {day / 'B001'}" in out
        assert generation_count(day / "B001") == 2  # read-only

    def test_empty_history_folder_is_exit_32_only_when_named(self, mhl, tmp_path):
        """
        An ascmhl/ folder with neither chain nor generations records nothing, so
        the walk passes it by; named directly, it is a History without its
        chain.
        """
        root = tmp_path / "pkg"
        make_tree(root, {"a.txt": b"x"})
        (root / "ascmhl").mkdir()
        rc, _, err = mhl(["verify", root / "ascmhl"])
        assert rc == 32
        assert "has no chain file" in err
        rc, _, err = mhl(["verify", root])
        assert rc == 0
        assert f"No MHL files found under '{root}'" in err


# ---------------------------------------------------------------------------
# -a / --algorithm
# ---------------------------------------------------------------------------


def _hashes(content, **wrong):
    """
    {tag: digest} of `content` for md5, sha1 and xxhash64be, with `wrong` tags
    overridden.
    """
    good = {
        "md5": hashlib.md5(content).hexdigest(),
        "sha1": hashlib.sha1(content).hexdigest(),
        "xxhash64be": xxhash.xxh64(content).hexdigest(),
    }
    return {tag: wrong.get(tag, digest) for tag, digest in good.items()}


class TestVerifyAlgorithmSelection:
    """
    Without -a, each file verifies in the fastest format its manifest records;
    -a picks formats by name, per manifest; a requested format a file lacks
    fails it (never skipped).
    """

    def test_selection_applies_per_manifest(self, mhl, tmp_path):
        """
        `-a` takes either dialect's names and each manifest is checked in the
        format(s) it records: xxh64 is in both, so a mixed tree passes.
        """
        day = mixed_tree(mhl, tmp_path)
        assert mhl(["generate", "-a", "xxh64", day / "B001"])[0] == 0  # adds xxh64 to the history
        rc, out, _ = mhl(["verify", "-v", "-r", "-a", "xxh64", day])
        assert rc == 0
        assert terminal("[OK] Clips/a.mov  xxhash64be:") in out
        assert terminal("[OK] Clips/b.mov  xxh64:") in out

    def test_default_uses_xxhash_when_md5_is_wrong(self, mhl, tmp_path):
        """md5 deliberately wrong but xxhash correct: the default (xxhash) passes."""
        content = b"hello"
        manifest = make_multi_hash_mhl(
            tmp_path, "a.bin", content, {"md5": "0" * 32, "xxhash64be": xxhash.xxh64(content).hexdigest()}
        )
        assert mhl(["verify", manifest])[0] == 0

    def test_default_picks_xxhash_even_when_listed_last(self, mhl, tmp_path):
        """
        md5 correct but xxhash (last element) wrong: the default chooses xxhash
        and fails, proving selection is by speed, not document order.
        """
        content = b"hello"
        manifest = make_multi_hash_mhl(
            tmp_path, "a.bin", content, {"md5": hashlib.md5(content).hexdigest(), "xxhash64be": "00" * 8}
        )
        rc, _, err = mhl(["verify", manifest])
        assert rc == 11
        assert "hash mismatch" in err

    def test_default_prefers_md5_over_sha1(self, mhl, tmp_path):
        """No xxhash present: md5 (correct) wins over sha1 (wrong)."""
        content = b"hello"
        manifest = make_multi_hash_mhl(
            tmp_path, "a.bin", content, {"sha1": "0" * 40, "md5": hashlib.md5(content).hexdigest()}
        )
        assert mhl(["verify", manifest])[0] == 0

    def test_override_passes_when_the_named_format_is_correct(self, mhl, tmp_path):
        """xxhash wrong, md5 right: -a md5 passes where the default would fail."""
        content = b"hello"
        manifest = make_multi_hash_mhl(
            tmp_path, "a.bin", content, {"md5": hashlib.md5(content).hexdigest(), "xxhash64be": "00" * 8}
        )
        assert mhl(["verify", manifest, "-a", "md5"])[0] == 0

    def test_override_detects_a_corrupt_named_format(self, mhl, tmp_path):
        """
        -a md5 forces md5 even though the correct xxhash would pass by default.
        """
        content = b"hello"
        manifest = make_multi_hash_mhl(
            tmp_path, "a.bin", content, {"md5": "0" * 32, "xxhash64be": xxhash.xxh64(content).hexdigest()}
        )
        assert mhl(["verify", manifest, "-a", "md5"])[0] == 11

    def test_sealed_multi_format_default_is_clean(self, mhl, tmp_path):
        """
        End to end: a real md5,xxhash seal verifies clean by default and per -a.
        """
        make_tree(tmp_path, {"a.bin": b"hello", "b/c.bin": b"world"})
        assert mhl(["generate", "classic", tmp_path, "-a", "md5,xxhash"])[0] == 0
        manifest = next(tmp_path.glob("*.mhl"))
        assert mhl(["verify", manifest])[0] == 0
        assert mhl(["verify", manifest, "-a", "md5"])[0] == 0
        assert mhl(["verify", manifest, "-a", "xxhash"])[0] == 0

    def test_all_clean_checks_every_recorded_format(self, mhl, tmp_path):
        """
        -a all verifies every recorded hash in one pass; verbose names each one.
        """
        manifest = make_multi_hash_mhl(tmp_path, "clip.bin", b"hello world", _hashes(b"hello world"))
        rc, out, _ = mhl(["verify", "-a", "all", "-v", manifest])
        assert rc == 0
        assert "[OK] clip.bin" in out
        for tag in ("md5:", "sha1:", "xxhash64be:"):
            assert tag in out

    def test_all_clean_checks_every_recorded_format_of_a_history(self, mhl, tmp_path):
        """The ASC counterpart: every format the history records is checked."""
        root = tmp_path / "pkg"
        make_tree(root, {"a.txt": b"x"})
        assert mhl(["generate", root, "-a", "md5,xxh64"])[0] == 0
        rc, out, _ = mhl(["verify", "-v", "-a", "all", root])
        assert rc == 0
        assert "md5:" in out
        assert "xxh64:" in out

    def test_all_fails_on_any_bad_recorded_hash(self, mhl, tmp_path):
        """
        -a all checks ALL recorded hashes, so one wrong stored digest fails the
        entry even when the fastest (default) hash matches. Verbose marks per
        format which matched and which didn't; `all` supersedes any name given
        alongside it.
        """
        content = b"hello world"
        manifest = make_multi_hash_mhl(tmp_path, "clip.bin", content, _hashes(content, sha1="0" * 40))
        assert mhl(["verify", manifest])[0] == 0  # the default checks xxhash only
        for selection in (["-a", "all"], ["-a", "all", "-a", "md5"], ["-a", "md5,all"]):
            rc, _, err = mhl(["verify", *selection, "-v", manifest])
            assert rc == 11, selection
            assert "hash mismatch: clip.bin" in err
            assert "sha1 MISMATCH" in err
            assert "md5 OK" in err
            assert "xxhash64be OK" in err

    def test_a_list_checks_exactly_the_named_formats(self, mhl, tmp_path):
        """
        A comma list and repeated flags select the same formats, whatever the
        order; the unrequested xxhash is not checked.
        """
        manifest = make_multi_hash_mhl(tmp_path, "clip.bin", b"hello world", _hashes(b"hello world"))
        for selection in (
            ["-a", "md5,sha1"],
            ["-a", "sha1,md5"],
            ["-a", "md5", "-a", "sha1"],
            ["-a", "sha1", "-a", "md5"],
        ):
            rc, out, _ = mhl(["verify", *selection, "-v", manifest])
            assert rc == 0, selection
            assert "md5:" in out
            assert "sha1:" in out
            assert "xxhash64be:" not in out

    def test_a_requested_format_a_file_lacks_fails_it(self, mhl, tmp_path):
        """
        HASH_NOT_STORED, never a skip; several missing names are listed sorted
        so the message is stable whatever the requested order.
        """
        content = b"hello"
        manifest = make_multi_hash_mhl(tmp_path, "a.bin", content, {"md5": hashlib.md5(content).hexdigest()})
        rc, _, err = mhl(["verify", manifest, "-a", "sha1"])
        assert rc == 11
        assert "requested hash sha1 not stored: a.bin" in err
        manifest = make_multi_hash_mhl(tmp_path, "a.bin", content, {"xxhash64be": xxhash.xxh64(content).hexdigest()})
        rc, _, err = mhl(["verify", "-a", "sha1,md5", manifest])
        assert rc == 11
        assert "requested hashes md5, sha1 not stored" in err

    def test_a_format_no_file_records_is_one_line_per_manifest(self, mhl, tmp_path):
        """
        xxh128 cannot be in a classic MHL: every file fails as hash-not-stored
        (never skipped), reported once for the manifest rather than per file.
        """
        root = tmp_path / "roll"
        make_tree(root, {"a.mov": b"a", "b.mov": b"b", "c.mov": b"c"})
        assert mhl(["generate", "classic", root])[0] == 0
        rc, _, err = mhl(["verify", "-a", "xxh128", root])
        assert rc == 11
        assert "[ERROR] requested hash xxh128 not stored for any of 3 files" in err
        assert "a.mov" not in err

    def test_a_name_neither_dialect_knows_is_a_usage_error(self, mhl, tmp_path):
        rc, _, err = mhl(["verify", "-a", "crc32", tmp_path])
        assert rc == 2
        assert "'crc32' is not a supported algorithm" in err


class TestParseVerifySelection:
    """
    verify's -a parser (either dialect's names, the `all` keyword) and the merge
    of repeated flags.
    """

    def test_all_keyword_supersedes(self):
        assert mhl_tool.parse_verify_selection("md5,all") is VERIFY_ALL
        assert mhl_tool.combine_selection([["md5"], VERIFY_ALL]) == VERIFY_ALL

    def test_names_resolve_across_dialects_first_spelling_wins(self):
        # classic's legacy `xxhash` and `xxh64` are one format; ASC-only names are accepted too.
        assert mhl_tool.parse_verify_selection("xxhash,xxh64,xxh128") == ["xxh64", "xxh128"]

    def test_repeated_flags_flatten_and_dedup_in_order(self):
        assert mhl_tool.combine_selection(None) is None  # no -a: the fastest recorded format
        assert mhl_tool.combine_selection([["md5"], ["sha1"], ["md5"]]) == ["md5", "sha1"]

    @pytest.mark.parametrize("value", [" , ", "blake2", "md5,blake2"])
    def test_empty_or_unknown_raises(self, value):
        with pytest.raises(argparse.ArgumentTypeError):
            mhl_tool.parse_verify_selection(value)


# ---------------------------------------------------------------------------
# Unicode normalization forms
# ---------------------------------------------------------------------------

_NFC = "ros\u00e9.txt"  # precomposed é (U+00E9)
_NFD = "rose\u0301.txt"  # e + combining acute (U+0301); same NFC identity


def _classic_manifest(dest_dir, recorded_name, size, md5):
    """A one-entry classic MHL recording `recorded_name` verbatim."""
    root = etree.Element("hashlist", version="1.1")
    h = etree.SubElement(root, "hash")
    etree.SubElement(h, "file").text = recorded_name
    etree.SubElement(h, "size").text = str(size)
    etree.SubElement(h, "lastmodificationdate").text = "2026-01-01T00:00:00Z"
    etree.SubElement(h, "md5").text = md5
    etree.SubElement(h, "hashdate").text = "2026-01-01T00:00:00Z"
    manifest = dest_dir / "test.mhl"
    etree.ElementTree(root).write(str(manifest), xml_declaration=True, encoding="UTF-8")
    return manifest


class TestUnicodeNormalization:
    """
    A recorded path is matched against the real directory entries across
    normalization forms (literal bytes first, the NFC-keyed index as a gated
    fallback), so verify finds the file whichever form the manifest and the
    filesystem use - a manifest sealed on macOS (NFD) verifies on Linux (NFC)
    and vice versa. Names are explicit escapes: a source literal's byte form is
    host-dependent.
    """

    @pytest.mark.parametrize(
        ("recorded", "on_disk"),
        [(_NFC, _NFC), (_NFD, _NFC), (_NFC, _NFD)],
        ids=["same-form", "nfd-manifest-nfc-disk", "nfc-manifest-nfd-disk"],
    )
    def test_manifest_path_resolves_across_normalization_forms(self, mhl, tmp_path, recorded, on_disk):
        content = b"accented content"
        (tmp_path / on_disk).write_bytes(content)
        manifest = _classic_manifest(tmp_path, recorded, len(content), get_hash(str(tmp_path / on_disk), "md5"))
        rc, out, err = mhl(["verify", manifest])
        assert (rc, err) == (0, ""), out

    def test_form_resolution_does_not_mask_a_hash_mismatch(self, mhl, tmp_path):
        (tmp_path / _NFC).write_bytes(b"original")
        manifest = _classic_manifest(tmp_path, _NFD, len(b"original"), "0" * 32)
        rc, _, err = mhl(["verify", manifest])
        assert rc == 11
        assert "hash mismatch" in err

    @pytest.mark.parametrize("write_verb", [["generate", "classic"], ["generate"]])
    def test_verify_stays_clean_after_form_drift(self, mhl, tmp_path, write_verb):
        """
        A recorded name whose form drifts on disk later (HFS+ round-trip,
        normalizing copy tool - simulated with an in-place rename to the
        equivalent byte form) neither reads as an unknown file nor leaves its
        record missing, in either dialect.
        """
        root = tmp_path / "card"
        root.mkdir()
        (root / _NFC).write_bytes(b"payload")
        (root / "plain.txt").write_bytes(b"control")
        assert mhl([*write_verb, root])[0] == 0
        os.rename(root / _NFC, root / _NFD)
        if _NFD not in os.listdir(root):
            pytest.skip("host filesystem does not preserve the renamed normalization form")
        rc, out, err = mhl(["verify", root])
        assert (rc, err) == (0, ""), out


def _patch_sensitive(monkeypatch, files, dirs):
    """
    Patch exists/isdir/lexists/scandir to model a normalization-sensitive,
    byte-exact filesystem from explicit file and directory path sets.
    """
    files = set(files)
    dirs = set(dirs)
    all_paths = files | dirs
    lexists, scandir = _sensitive_fs(all_paths)
    monkeypatch.setattr(os.path, "lexists", lexists)
    monkeypatch.setattr(os, "scandir", scandir)
    monkeypatch.setattr(os.path, "exists", lambda p: p in all_paths)
    monkeypatch.setattr(os.path, "isdir", lambda p: p in dirs)
    # The fabricated paths are already absolute and drive-less; keep abspath an identity so it doesn't prepend the
    # current drive on Windows (D:\vol\...) and stop matching the fake filesystem's \vol\... entries.
    monkeypatch.setattr(os.path, "abspath", lambda p: p)


class TestNormalizationVariantHint:
    """
    The typed CLI path is left to the OS, but a not-found error suggests a real
    on-disk path that differs only in Unicode normalization. The resolver is
    simulated on a sensitive filesystem (the only place the mismatch is
    observable); its wiring into verify's argument errors is pinned in
    TestVerifyArguments.
    """

    _VOL = os.path.join(os.sep, "vol")
    _NFC = "ros\u00e9"
    _NFD = "rose\u0301"

    def test_variant_helper_finds_differently_normalized_path(self, monkeypatch):
        nfd_mhl = os.path.join(self._VOL, self._NFD, "m.mhl")
        _patch_sensitive(
            monkeypatch,
            files={nfd_mhl},
            dirs={os.sep, self._VOL, os.path.join(self._VOL, self._NFD)},
        )
        typed = os.path.join(self._VOL, self._NFC, "m.mhl")  # NFC, not on disk
        assert osutils.normalization_variant_on_disk(typed) == nfd_mhl

    def test_variant_helper_returns_none_for_genuine_typo(self, monkeypatch):
        _patch_sensitive(
            monkeypatch,
            files={os.path.join(self._VOL, "real.mhl")},
            dirs={os.sep, self._VOL},
        )
        assert osutils.normalization_variant_on_disk(os.path.join(self._VOL, "ghost.mhl")) is None

    def test_variant_helper_returns_none_when_path_exists_as_typed(self, monkeypatch):
        typed = os.path.join(self._VOL, "m.mhl")
        _patch_sensitive(monkeypatch, files={typed}, dirs={os.sep, self._VOL})
        assert osutils.normalization_variant_on_disk(typed) is None

    def test_root_only_path_returns_none(self):
        """
        A bare root (no path tail) leaves nothing to resolve, so the helper
        returns None before touching the filesystem.
        """
        assert osutils.normalization_variant_on_disk(os.sep) is None


# ---------------------------------------------------------------------------
# Arguments and dispatch
# ---------------------------------------------------------------------------


class TestVerifyArguments:
    """
    `mhl verify [path]`: what the path may be, and how the options reach _run.
    """

    @staticmethod
    def _spy_run(monkeypatch, code=0):
        """
        Replace _run with a spy recording its arguments; returns the record.
        """
        called_with = {}

        def _stub_run(src, verbose, manifest=None, selection=None, recursive=False, directory_hashes=False):
            called_with.update(
                src=src,
                verbose=verbose,
                manifest=manifest,
                selection=selection,
                recursive=recursive,
                directory_hashes=directory_hashes,
            )
            return code, [], True

        monkeypatch.setattr(mhl_tool, "_run", _stub_run)
        return called_with

    def test_nonexistent_path_is_a_usage_error(self, mhl, monkeypatch):
        """
        A genuine typo (no normalization variant) gives the plain error, exit 2,
        no hint.
        """
        monkeypatch.setattr(osutils, "normalization_variant_on_disk", lambda p: None)
        rc, out, err = mhl(["verify", "/vol/ghost.mhl"])
        assert (rc, out) == (2, "")
        assert "not found" in err
        assert "did you mean" not in err.lower()

    def test_nonexistent_path_suggests_normalization_variant(self, mhl, monkeypatch):
        """
        When the typed path is missing but a Unicode-normalization variant
        exists, the error appends a 'did you mean' hint (the shared osutils
        wording). The resolver is stubbed here; its own logic is covered in
        TestNormalizationVariantHint.
        """
        monkeypatch.setattr(osutils, "normalization_variant_on_disk", lambda p: "/vol/rosé_nfd.mhl")
        rc, _, err = mhl(["verify", "/vol/rosé_nfc.mhl"])
        assert rc == 2
        assert "did you mean" in err.lower()
        assert "rosé_nfd.mhl" in err

    def test_options_are_forwarded_to_run(self, mhl, monkeypatch, tmp_path):
        """The path resolved, -v, -r, --directory-hashes and the merged -a selection reach _run."""
        called_with = self._spy_run(monkeypatch)
        manifest = tmp_path / "manifest.mhl"
        manifest.write_text("")
        assert mhl(["verify", "-v", "-r", "--directory-hashes", "-a", "md5", "-a", "sha1", manifest])[0] == 0
        assert called_with == {
            "src": manifest.resolve(),
            "verbose": True,
            "manifest": None,
            "selection": ["md5", "sha1"],
            "recursive": True,
            "directory_hashes": True,
        }

    def test_exit_code_propagated_from_run(self, mhl, monkeypatch, tmp_path):
        self._spy_run(monkeypatch, code=40)
        manifest = tmp_path / "manifest.mhl"
        manifest.write_text("")
        assert mhl(["verify", manifest])[0] == 40

    def test_file_argument_must_be_a_manifest(self, mhl, tmp_path):
        """
        A file is verified only when it is a .mhl or a History's chain; any
        other file is a usage error, never a vacuous pass.
        """
        for name in ("foo.xml", "ascmhl_chain.xml", "notes.txt"):
            f = tmp_path / name
            f.write_text("<x/>")
            rc, _, err = mhl(["verify", f])
            assert rc == 2, name
            assert "is not a .mhl file" in err, name

    def test_chain_file_stands_for_its_history(self, mhl, tmp_path):
        pkg = make_package(tmp_path / "pkg", {"a.mov": b"x" * 100})
        rc, out, _ = mhl(["verify", pkg / "ascmhl" / "ascmhl_chain.xml"])
        assert (rc, f"✅ ASC MHL verified: {pkg}" in out) == (0, True)

    def test_walk_refuses_a_non_manifest_mhl(self, mhl, tmp_path):
        """
        A .mhl that is not an MHL fails the run (exit 1) instead of contributing
        a vacuous pass.
        """
        (tmp_path / "junk.mhl").write_text("<x/>")
        rc, _, err = mhl(["verify", tmp_path])
        assert rc == 1
        assert "🚨 Not an MHL manifest: junk.mhl" in err

    def test_flattened_packing_list_is_not_verified_vacuously(self, mhl, tmp_path):
        """
        A packing list is a standalone ASC MHL manifest (spec 5.6.7): it names
        no root, so on its own it is identified and refused, with the way to
        verify it - whether named or found in a walk.
        """
        pkg = make_package(tmp_path / "pkg", {"a.mov": b"x" * 100})
        dest = tmp_path / "flat"
        flatten_ascmhl(pkg, dest)
        for target in (dest, next(dest.glob("packinglist__*.mhl"))):
            rc, out, err = mhl(["verify", target])
            assert rc == 1
            assert "Standalone ASC MHL manifest" in err
            assert "Use: mhl verify <file> --root <root_directory>" in err
            assert "MHL verified" not in out + err

    def test_root_probe_uses_the_parser_verdict(self, mhl, tmp_path):
        """
        `<:/>`: libxml2 logs a namespace error and carries on; the v2 probe
        reads the log, and the file is 40.
        """
        colon = tmp_path / "colon.mhl"
        colon.write_text("<:/>")
        rc, _, err = mhl(["verify", colon])
        assert rc == 40
        assert "Malformed XML" in err
        assert "QName" in err


# ---------------------------------------------------------------------------
# -r / --report
# ---------------------------------------------------------------------------


class TestVerifyReport:
    """
    -r writes `mhl_report_<name>_<timestamp>.log` into the target directory (a
    file target: its parent), after verifying. The report body itself is
    rendered and tested in test_report.py.
    """

    def test_open_report_names_the_log_after_the_target(self, tmp_path):
        with mhl_tool.open_report(tmp_path) as (fh, rp):
            assert rp.exists()
            fh.write("test line\n")
        assert fh.closed
        assert rp.parent == tmp_path
        assert re.fullmatch(rf"mhl_report_{re.escape(tmp_path.name)}_\d{{4}}-\d{{2}}-\d{{2}}_\d{{6}}Z\.log", rp.name)
        assert "test line" in rp.read_text(encoding="utf-8")

    def test_open_report_for_a_file_target_writes_to_its_parent(self, tmp_path):
        src_file = tmp_path / "manifest.mhl"
        src_file.write_text("")
        with mhl_tool.open_report(src_file) as (_fh, rp):
            pass
        assert rp.parent == tmp_path

    def test_report_is_the_only_file_written(self, mhl, tmp_path):
        """
        A real mixed-tree run: the report log appears, its path is printed,
        nothing else changes.
        """
        day = mixed_tree(mhl, tmp_path)
        before = snapshot(day)
        rc, out, _ = mhl(["verify", "-r", "--report", day])
        assert rc == 0
        after = snapshot(day)
        written = set(after) - set(before)
        assert len(written) == 1
        (report,) = written
        assert report.name.startswith("mhl_report_day_")
        assert f"report saved to: {day / report}" in out
        assert {k: v for k, v in after.items() if k != report} == before
        text = after[report].decode("utf-8")
        assert "Tool:       mhl-suite " in text
        assert "VERIFIED" in text

    def test_report_records_a_failed_run(self, mhl, monkeypatch, tmp_path):
        """
        A non-zero exit from the run is FAILED in the report, and still the exit
        code.
        """
        monkeypatch.setattr(mhl_tool, "_run", lambda *a, **kw: (40, [], True))
        manifest = tmp_path / "manifest.mhl"
        manifest.write_text("")
        rc, out, _ = mhl(["verify", "--report", manifest])
        assert rc == 40
        assert "report saved to" in out
        report = next(tmp_path.glob("mhl_report_*.log"))
        assert "FAILED" in report.read_text(encoding="utf-8")

    def test_report_not_created_when_no_manifests_found(self, mhl, tmp_path):
        """A directory with no MHL files leaves no report log behind."""
        rc, out, _ = mhl(["verify", "--report", tmp_path])
        assert rc == 0
        assert list(tmp_path.glob("mhl_report_*.log")) == []
        assert "report saved to" not in out

    def test_report_covers_a_standalone_manifest_verify(self, mhl, tmp_path):
        """
        With --root, the report lands in the root and names the manifest.
        """
        pkg = make_package(tmp_path / "pkg", {"a.txt": b"x"})
        flatten_ascmhl(pkg, tmp_path / "out")
        packing_list = next((tmp_path / "out").glob("packinglist__*.mhl"))
        rc, out, _ = mhl(["verify", "--report", packing_list, "--root", pkg])
        assert rc == 0
        assert "report saved to:" in out
        report = next(pkg.glob("mhl_report_*.log")).read_text(encoding="utf-8")
        assert packing_list.name in report


class TestStandaloneManifestVerify:
    """
    `mhl verify <file> --root <dir>`: the directory against a standalone ASC
    MHL manifest (a packing list, spec 5.6.7) - a Manifest Verify (5.6.4) that
    consults and writes no history.
    """

    def _packing_list(self, tmp_path):
        pkg = make_package(tmp_path / "pkg", {"a.txt": b"x", "sub/b.txt": b"yy"})
        flatten_ascmhl(pkg, tmp_path / "out")
        return pkg, next((tmp_path / "out").glob("packinglist__*.mhl"))

    def test_delivery_copy_verifies_against_the_packing_list(self, mhl, tmp_path):
        """
        The media carries no history of its own: the packing list is the record,
        the root is given.
        """
        _, packing_list = self._packing_list(tmp_path)
        copy = tmp_path / "delivery"
        make_tree(copy, {"a.txt": b"x", "sub/b.txt": b"yy"})
        rc, out, _ = mhl(["verify", str(packing_list), "--root", str(copy), "-v"])
        assert rc == 0
        assert f"ASC MHL verified: {packing_list.name}" in out
        assert "[OK] a.txt" in out
        assert terminal("[OK] sub/b.txt") in out
        assert "All MHL manifests have been successfully verified" in out
        assert not (copy / "ascmhl").exists()  # nothing written

    def test_mismatch_missing_and_unknown_files_keep_their_codes(self, mhl, tmp_path):
        root, packing_list = self._packing_list(tmp_path)
        (root / "a.txt").write_bytes(b"X")
        rc, _, err = mhl(["verify", str(packing_list), "--root", str(root)])
        assert rc == 11
        assert "hash mismatch: a.txt" in err
        (root / "a.txt").write_bytes(b"x")
        (root / "extra.txt").write_bytes(b"")
        assert mhl(["verify", str(packing_list), "--root", str(root)])[0] == 21
        (root / "extra.txt").unlink()
        (root / "sub" / "b.txt").unlink()
        assert mhl(["verify", str(packing_list), "--root", str(root)])[0] == 10

    def test_the_history_on_disk_is_neither_consulted_nor_appended(self, mhl, tmp_path):
        """
        An unchained generation would be exit 34 through the history; the
        manifest route never loads it - and, unlike a bare walk, writes no
        generation either.
        """
        root, packing_list = self._packing_list(tmp_path)
        manifest = next((root / "ascmhl").glob("*.mhl"))
        manifest.with_name(manifest.name.replace("0001", "0002", 1)).write_bytes(manifest.read_bytes())
        before = sorted((root / "ascmhl").iterdir())
        assert mhl(["verify", str(root)])[0] == 34
        assert mhl(["verify", str(packing_list), "--root", str(root)])[0] == 0
        assert sorted((root / "ascmhl").iterdir()) == before

    @pytest.mark.parametrize(
        ("content", "code", "status", "text"),
        [
            ("<x/>", 1, "ASC MHL verification error", "is not an ASC MHL manifest"),
            (
                '<hashlist version="1.1"><hash><file>a.txt</file><md5>0</md5></hash></hashlist>',
                1,
                "ASC MHL verification error",
                "is not an ASC MHL manifest",
            ),
            ("<hashlist", 40, "Malformed XML", "not well-formed"),
        ],
    )
    def test_a_manifest_that_is_no_asc_manifest_is_refused(self, mhl, tmp_path, content, code, status, text):
        """
        Zero records read out of the wrong kind of file must not become a
        verdict about the media.
        """
        root, _ = self._packing_list(tmp_path)
        bad = tmp_path / "list.mhl"
        bad.write_text(content)
        rc, _, err = mhl(["verify", str(bad), "--root", str(root)])
        assert rc == code
        assert f"{status}: list.mhl" in err
        assert text in err
        assert "Verification failed" in err

    def test_missing_manifest_is_a_usage_error(self, mhl, tmp_path):
        root, _ = self._packing_list(tmp_path)
        rc, _, err = mhl(["verify", str(tmp_path / "nope.mhl"), "--root", str(root)])
        assert rc == 2
        assert "not found" in err

    def test_root_pairs_a_standalone_manifest_with_a_directory(self, mhl, tmp_path):
        """
        The manifest names no root; only a directory can stand in for one. And
        only a standalone manifest takes one.
        """
        root, packing_list = self._packing_list(tmp_path)
        generation = next((root / "ascmhl").glob("*.mhl"))
        rc, _, err = mhl(["verify", str(packing_list), "--root", str(generation)])
        assert (rc, "is not a directory" in err) == (2, True)
        for path in (root, generation, root / "ascmhl" / "ascmhl_chain.xml"):
            rc, _, err = mhl(["verify", str(path), "--root", str(root)])
            assert (rc, f"'{path}' is not a standalone ASC MHL manifest" in err) == (2, True), path
            assert "--root pairs one with the directory it describes" in err


# ---------------------------------------------------------------------------
# Orchestration internals: discovery
# ---------------------------------------------------------------------------


class TestManifestDiscovery:
    """Which files a verify walk picks up as manifests (discovery.discover)."""

    def test_find_mhl_files(self, tmp_path):
        """find_mhl_files yields case-insensitively and skips ._ files."""
        (tmp_path / "a.mhl").write_text("")
        (tmp_path / "b.MHL").write_text("")
        (tmp_path / "._meta.mhl").write_text("")
        (tmp_path / "sub").mkdir()
        (tmp_path / "sub" / "c.MhL").write_text("")

        found = sorted(p.name for p in discovery._walk(tmp_path, recursive=True)[0])
        assert found == ["a.mhl", "b.MHL", "c.MhL"]

    def test_select_mhl_files_dedups_ascmhl(self, tmp_path):
        """ASC MHL packages should yield only one manifest per package."""
        # Two packages, each with two ascmhl manifests.
        for pkg in ["pkg1", "pkg2"]:
            ascdir = tmp_path / pkg / "ascmhl"
            ascdir.mkdir(parents=True)
            # Real v2 header so is_ascmhl_v2() classifies these as ASC MHL
            # generations to dedup.
            (ascdir / "0001.mhl").write_text('<hashlist version="2.0" xmlns="urn:ASC:MHL:v2.0"/>')
            (ascdir / "0002.mhl").write_text('<hashlist version="2.0" xmlns="urn:ASC:MHL:v2.0"/>')
        # Plus one regular MHL outside ascmhl/
        (tmp_path / "loose.mhl").write_text("")

        selected = discovery.discover(tmp_path, recursive=True)
        # Expected: 1 from pkg1 ascmhl, 1 from pkg2 ascmhl, 1 loose = 3
        assert len(selected) == 3

    def test_dot_underscore_filter_applies_only_to_filename_not_parent_dir(self, tmp_path):
        """
        Files inside a directory named '._hidden' must NOT be excluded.

        The macOS resource-fork filter checks p.name (the file's own name), not
        any parent directory component.
        """
        hidden_dir = tmp_path / "._hidden"
        hidden_dir.mkdir()
        (hidden_dir / "valid.mhl").write_text("")
        (tmp_path / "._resource.mhl").write_text("")

        found = list(discovery._walk(tmp_path, recursive=True)[0])
        names = {p.name for p in found}

        assert "valid.mhl" in names, "File inside ._hidden dir should be included"
        assert "._resource.mhl" not in names, "File named ._resource.mhl should be excluded"

    def test_windows_reserved_names_are_found_when_they_exist(self, tmp_path):
        """
        Files named CON.mhl, PRN.mhl, etc. are yielded by find_mhl_files when
        they exist on disk - none starts with '._', so the resource-fork filter
        never touches them either.

        find_mhl_files must have no special-case filtering that would silently
        drop them - an operator copying media to a card with such a filename
        (unlikely but possible) must not lose it from the verification pass.
        """
        created = []
        for stem in _WINDOWS_RESERVED_NAMES:
            f = tmp_path / f"{stem}.mhl"
            try:
                f.write_text("")
                created.append(f)
            except OSError:
                pass  # Windows: reserved name, creation refused

        if not created:
            pytest.skip("OS refused to create any reserved-name files (expected on Windows)")

        found_names = {p.name for p in discovery._walk(tmp_path, recursive=True)[0]}
        for f in created:
            assert f.name in found_names, f"{f.name} exists on disk but was not yielded by find_mhl_files"


# ---------------------------------------------------------------------------
# Progress-bar byte weights
# ---------------------------------------------------------------------------


class TestAscMhlByteWeight:
    """The byte weight an ASC MHL history contributes to the progress bar (XML only, no hashing)."""

    def test_single_generation_sums_all_sizes(self, tmp_path, write_mhl):
        """All path/@size values in a single generation file are summed."""
        ascdir = tmp_path / "ascmhl"
        ascdir.mkdir()
        write_mhl(
            ascdir,
            "0001.mhl",
            [
                {
                    "path": "Card/Clip/A001.jpg",
                    "size": "223591",
                    "action": "original",
                    "digest": "aabbccdd",
                },
                {
                    "path": "Card/Clip/A002.jpg",
                    "size": "329746",
                    "action": "original",
                    "digest": "11223344",
                },
            ],
        )
        assert _history_total(ascdir / "0001.mhl") == 223591 + 329746

    def test_verification_pass_does_not_double_count(self, tmp_path, write_mhl):
        """
        A second generation that re-verifies the same files must not add to the
        total.
        """
        ascdir = tmp_path / "ascmhl"
        ascdir.mkdir()
        entries = [
            {
                "path": "Card/Clip/A001.jpg",
                "size": "223591",
                "action": "original",
                "digest": "aabbccdd",
            },
            {
                "path": "Card/Clip/A002.jpg",
                "size": "329746",
                "action": "original",
                "digest": "11223344",
            },
        ]
        write_mhl(ascdir, "0001.mhl", entries)
        write_mhl(ascdir, "0002.mhl", [{**e, "action": "verified"} for e in entries])
        # Must equal single-generation total, not double it.
        assert _history_total(ascdir / "0002.mhl") == 223591 + 329746

    def test_new_files_in_later_generation_are_included(self, tmp_path, write_mhl):
        """Files introduced in a later generation are counted exactly once."""
        ascdir = tmp_path / "ascmhl"
        ascdir.mkdir()
        write_mhl(
            ascdir,
            "0001.mhl",
            [
                {
                    "path": "clip_A.mov",
                    "size": "1000000",
                    "action": "original",
                    "digest": "aaaaaaaa",
                },
            ],
        )
        write_mhl(
            ascdir,
            "0002.mhl",
            [
                {
                    "path": "clip_A.mov",
                    "size": "1000000",
                    "action": "verified",
                    "digest": "aaaaaaaa",
                },
                {
                    "path": "clip_B.mov",
                    "size": "2000000",
                    "action": "original",
                    "digest": "bbbbbbbb",
                },
            ],
        )
        assert _history_total(ascdir / "0002.mhl") == 1000000 + 2000000

    def test_directory_hashes_without_size_are_skipped(self, tmp_path, write_mhl):
        """
        <directoryhash><path> elements carry no size attribute and must be
        silently ignored.

        ASC MHL packages produced by transfer tools include <directoryhash>
        blocks alongside <hash> blocks. Their <path> elements have no size
        attribute - only lastmodificationdate and creationdate - so the size
        guard must skip them without raising and without affecting the total.
        """
        ascdir = tmp_path / "ascmhl"
        ascdir.mkdir()
        mhl = ascdir / "0001.mhl"
        mhl.write_text("""\
<?xml version="1.0" encoding="UTF-8"?>
<hashlist version="2.0" xmlns="urn:ASC:MHL:v2.0">
  <hashes>
    <hash>
      <path size="1073741824" lastmodificationdate="2026-01-01T00:00:00+00:00">Card/Clip/A001/A001C001.mxf</path>
      <xxh64 action="original" hashdate="2026-01-01T00:00:00+00:00">aabbccddeeff0011</xxh64>
    </hash>
    <directoryhash>
      <path lastmodificationdate="2026-01-01T00:00:00+00:00">Card/Clip/A001</path>
      <content>
        <xxh64 hashdate="2026-01-01T00:00:00+00:00">1122334455667788</xxh64>
      </content>
    </directoryhash>
  </hashes>
</hashlist>""")
        # Only the <hash><path> contributes; <directoryhash><path> has no size.
        assert _history_total(mhl) == 1073741824

    def test_ascmhl_from_shotputpro_two_generation_transfer(self, tmp_path, write_mhl):
        """
        Six files transferred in generation 1, all re-verified in generation 2.

        Exercises the full deduplication path with a realistic file count and a
        mix of large and small sizes (video + sidecar XML pattern). Expected
        total: 223591+329746+363999+153415+288179+452705 = 1_811_635
        """
        ascdir = tmp_path / "ascmhl"
        ascdir.mkdir()
        files = [
            ("Card/Clip/A001.jpg", "223591", "dd445194b1a1d26c"),
            ("Card/Clip/A002.jpg", "329746", "53999809e5545be1"),
            ("Card/Clip/A003.jpg", "363999", "b18c71bad0e551b2"),
            ("Card/Clip/A004.jpg", "153415", "5fb3c7f42e4d3470"),
            ("Card/Clip/A005.jpg", "288179", "29e214aa106f9037"),
            ("Card/Clip/A006.jpg", "452705", "5ec873de8ba744bc"),
        ]
        write_mhl(
            ascdir,
            "0001.mhl",
            [{"path": p, "size": s, "action": "original", "digest": d} for p, s, d in files],
        )
        write_mhl(
            ascdir,
            "0002.mhl",
            [{"path": p, "size": s, "action": "verified", "digest": d} for p, s, d in files],
        )
        assert _history_total(ascdir / "0002.mhl") == 1_811_635

    @pytest.mark.parametrize(
        "fixture_name",
        [
            "shotputpro_ascmhl_example.mhl",
            "silverstack_ascmhl_example.mhl",
            "ocopy_ascmhl_example.mhl",
        ],
    )
    def test_ascmhl_real_world_single_generation_total(self, tmp_path, load_fixture_mhl, fixture_name):
        """
        Real-world single-generation ASC MHL exports (with directory hashes)
        from each vendor sum to the same aligned total.
        """
        ascdir = tmp_path / "ascmhl"
        ascdir.mkdir()
        mhl = load_fixture_mhl(ascdir, fixture_name)
        assert _history_total(mhl) == _ALIGNED_FIXTURE_TOTAL_BYTES

    def test_corrupt_generation_file_is_skipped_others_still_counted(self, tmp_path, write_mhl):
        """
        A corrupt .mhl in the ascmhl dir must be silently skipped; valid
        generations still contribute their sizes to the total.

        The weight pass skips unparsable generations one by one, so a single bad
        generation doesn't zero out the entire package weight.
        """
        ascdir = tmp_path / "ascmhl"
        ascdir.mkdir()
        write_mhl(
            ascdir,
            "0001.mhl",
            [
                {
                    "path": "clip_A.mov",
                    "size": "1000000",
                    "action": "original",
                    "digest": "aaaaaaaa",
                },
            ],
        )
        (ascdir / "0002.mhl").write_text("<not valid xml")
        assert _history_total(ascdir / "0002.mhl") == 1000000

    def test_generations_parsed_in_filename_order(self, tmp_path, write_mhl):
        """
        The latest generation that vouched for the file supplies its size when
        the same path appears in several manifests.
        """
        ascdir = tmp_path / "ascmhl"
        ascdir.mkdir()
        write_mhl(
            ascdir,
            "0001.mhl",
            [
                {
                    "path": "file.mov",
                    "size": "100",
                    "action": "original",
                    "digest": "aaaaaaaa",
                },
            ],
        )
        # 0002 re-records file.mov as verified, so it vouches and its size wins.
        write_mhl(
            ascdir,
            "0002.mhl",
            [
                {
                    "path": "file.mov",
                    "size": "999",
                    "action": "verified",
                    "digest": "aaaaaaaa",
                },
            ],
        )
        assert _history_total(ascdir / "0002.mhl") == 999

    def test_superscript_only_entry_contributes_zero_sibling_generation_unaffected(self, tmp_path):
        """
        A generation containing only a superscript size contributes 0 bytes, and
        a sibling generation is unaffected.

        With isdecimal(), the superscript entry is skipped without raising
        ValueError, so the outer except does not fire and generation 0001 still
        contributes its 1000 bytes.
        """
        ascdir = tmp_path / "ascmhl"
        ascdir.mkdir()
        _write_ascmhl(
            ascdir / "0001.mhl",
            [{"path": "good.mov", "size": "1000", "action": "original", "digest": "aabb"}],
        )
        (ascdir / "0002.mhl").write_text(
            f'<?xml version="1.0" encoding="UTF-8"?>\n'
            f'<hashlist version="2.0" xmlns="{_ASCMHL_NAMESPACE}">\n'
            "  <hashes>\n"
            "    <hash>\n"
            '      <path size="\u00b3" lastmodificationdate="2026-01-01T00:00:00+00:00">'
            "superscript.mov</path>\n"
            '      <xxh64 action="original" hashdate="2026-01-01T00:00:00+00:00">ccdd</xxh64>\n'
            "    </hash>\n"
            "  </hashes>\n"
            "</hashlist>\n",
            encoding="utf-8",
        )
        assert _history_total(ascdir / "0002.mhl") == 1000

    def test_all_common_superscript_digits_are_rejected_by_guard(self, tmp_path):
        """
        The three common Unicode superscript digits - ¹ ² ³ - are all rejected
        by isdecimal() and produce no contribution; only the plain decimal
        sibling entry is counted.
        """
        ascdir = tmp_path / "ascmhl"
        ascdir.mkdir()
        mhl = ascdir / "0001.mhl"
        mhl.write_text(
            f'<?xml version="1.0" encoding="UTF-8"?>\n'
            f'<hashlist version="2.0" xmlns="{_ASCMHL_NAMESPACE}">\n'
            "  <hashes>\n"
            "    <hash>\n"
            '      <path size="\u00b9" lastmodificationdate="2026-01-01T00:00:00+00:00">'
            "sup1.mov</path>\n"
            '      <xxh64 action="original" hashdate="2026-01-01T00:00:00+00:00">aa</xxh64>\n'
            "    </hash>\n"
            "    <hash>\n"
            '      <path size="\u00b2" lastmodificationdate="2026-01-01T00:00:00+00:00">'
            "sup2.mov</path>\n"
            '      <xxh64 action="original" hashdate="2026-01-01T00:00:00+00:00">bb</xxh64>\n'
            "    </hash>\n"
            "    <hash>\n"
            '      <path size="\u00b3" lastmodificationdate="2026-01-01T00:00:00+00:00">'
            "sup3.mov</path>\n"
            '      <xxh64 action="original" hashdate="2026-01-01T00:00:00+00:00">cc</xxh64>\n'
            "    </hash>\n"
            "    <hash>\n"
            '      <path size="100" lastmodificationdate="2026-01-01T00:00:00+00:00">'
            "normal.mov</path>\n"
            '      <xxh64 action="original" hashdate="2026-01-01T00:00:00+00:00">dd</xxh64>\n'
            "    </hash>\n"
            "  </hashes>\n"
            "</hashlist>\n",
            encoding="utf-8",
        )
        assert _history_total(mhl) == 100


# ---------------------------------------------------------------------------
# Per-item dispatch (discovery.verify_item)
# ---------------------------------------------------------------------------


class TestAscMhlVerifyDispatch:
    """
    ASC MHL exit-code translation and failure rendering, verified in-process via
    mhl_suite.ascmhl_history. The schema check lives in test_xsd_check.py.
    """

    @staticmethod
    def _manifest(pkg):
        return next((pkg / "ascmhl").glob("*.mhl"))

    @pytest.mark.parametrize(
        "exit_code",
        [0, 10, 11, 12, 30, 31, 99],  # documented failures plus an unknown code
    )
    def test_verify_exit_code_propagates(self, ascmhl_setup, monkeypatch, exit_code):
        """
        verify_ascmhl's code is returned unchanged - documented failures and
        unknown codes alike (an unknown code must never be mapped to 0).
        """
        entries = (
            []
            if exit_code == 0
            else [
                VerifyEntry(path="f.mxf", status=Status.MISMATCH, hashes=[HashComparison("md5", "aa", "bb", ok=False)])
            ]
        )
        stub_verify_ascmhl(monkeypatch, exit_code, entries)
        assert call_verify(ascmhl_setup) == exit_code

    def test_dispatch_table_covers_all_known_codes(self):
        """
        The ASC MHL verify dispatch table must cover every verify exit code
        ascmhl/errors.py defines that our engine can produce, so we never fall
        through to the 'unexpected exit' branch for a documented failure.
        """
        documented_codes = {0, 10, 11, 20, 21, 30, 31, 32, 33}
        missing = documented_codes - set(discovery._ASCMHL_VERIFY_RESULTS.keys())
        assert missing == set(), f"Dispatch table missing codes: {missing}"

    def test_ascmhl_failure_detail_shown_on_terminal(self, ascmhl_setup, monkeypatch, capsys):
        """
        A failure's per-file detail (rendered from the structured report) is
        shown on the terminal so the operator sees what went wrong.
        """
        entries = [
            VerifyEntry(path="b.mxf", status=Status.MISMATCH, hashes=[HashComparison("md5", "aa", "bb", ok=False)])
        ]
        stub_verify_ascmhl(monkeypatch, 11, entries)
        discovery.verify_item(_pkg_item(ascmhl_setup), verbose=False, emit=mhl_tool._render_status)
        assert "hash mismatch: b.mxf" in capsys.readouterr().err

    def test_unchained_generation_is_a_gate_failure(self, tmp_path):
        """
        A generation file the chain never recorded fails the load like a
        tampered one.
        """
        pkg = make_package(tmp_path / "pkg", {"a.mov": b"x" * 100})
        manifest = self._manifest(pkg)
        manifest.with_name(manifest.name.replace("0001", "0002", 1)).write_bytes(manifest.read_bytes())
        rc, mr = discovery.verify_item(discovery.classify(manifest), verbose=False)
        assert rc == 34
        assert mr is not None
        assert mr.manifest_status == "error"

    def test_tampered_manifest_gate_failure_is_manifest_error(self, tmp_path):
        """
        A corrupted generation manifest fails the history load (the gate), so
        the result is a manifest integrity error.
        """
        pkg = make_package(tmp_path / "pkg", {"a.mov": b"x" * 100})
        manifest = self._manifest(pkg)
        manifest.write_text(manifest.read_text().replace("<creatorinfo>", "<creatorinfo> "))
        rc, mr = discovery.verify_item(discovery.classify(manifest), verbose=False)
        assert rc == 31  # MODIFIED_MANIFEST: the tampered bytes no longer match the chain's recorded digest
        assert mr is not None
        assert mr.manifest_status == "error"

    def test_malformed_chain_is_manifest_error(self, tmp_path):
        """
        A chain file that won't parse surfaces as the malformed-XML manifest
        error (exit 40).
        """
        pkg = make_package(tmp_path / "pkg", {"a.mov": b"x" * 100})
        (pkg / "ascmhl" / "ascmhl_chain.xml").write_text("<ascmhl_chain><not closed")
        rc, mr = discovery.verify_item(discovery.classify(self._manifest(pkg)), verbose=False)
        assert rc == 40
        assert mr is not None
        assert mr.manifest_status == "error"


class TestAscMhlVerifyIsReadOnly:
    """
    Verifying an ASC MHL History is a flatten -> Manifest Verify (spec
    5.6.7/5.6.4): nothing is written, whatever the outcome. Recording a
    verification as a new generation is `generate`'s job. Driven on real
    histories (tests.helpers.make_package).
    """

    @staticmethod
    def _item(pkg):
        return discovery.classify(next((pkg / "ascmhl").glob("*.mhl")))

    @staticmethod
    def _snapshot(pkg):
        return {p.name: p.read_bytes() for p in (pkg / "ascmhl").iterdir()}

    def test_verify_writes_nothing(self, tmp_path):
        pkg = make_package(tmp_path / "pkg", {"a.mov": b"x" * 100})
        before = self._snapshot(pkg)
        rc, _mr = discovery.verify_item(self._item(pkg), verbose=False)
        assert rc == 0
        assert self._snapshot(pkg) == before

    def test_mismatch_and_unknown_file_write_nothing(self, tmp_path):
        pkg = make_package(tmp_path / "pkg", {"a.mov": b"x" * 100, "b.mov": b"b" * 10})
        before = self._snapshot(pkg)
        (pkg / "a.mov").write_bytes(b"y" * 100)
        rc, mr = discovery.verify_item(self._item(pkg), verbose=False)
        assert rc == 11
        assert mr is not None
        assert mr.manifest_status == "failed"
        (pkg / "a.mov").write_bytes(b"x" * 100)
        (pkg / "extra.mov").write_bytes(b"new")
        emitted = []
        rc, _mr = discovery.verify_item(self._item(pkg), verbose=False, emit=emitted.append)
        assert rc == 21  # an unknown file is a verify warning, not a recording
        assert emitted[0].lines == [RenderedLine("[WARNING] 1 unknown file (list with -v)", finding=True)]
        assert _mr is not None
        assert _mr.manifest_status == "ok"
        assert self._snapshot(pkg) == before

    def test_nested_history_folds_into_one_read_only_item(self, tmp_path):
        root = tmp_path / "card"
        make_package(root / "pkg", {"clip.mov": b"inner"})
        make_package(root, {"top.txt": b"outer"})
        outer_before, inner_before = self._snapshot(root), self._snapshot(root / "pkg")
        (item,) = discovery.discover(root)
        assert isinstance(item, discovery.AscmhlHistory)
        assert item.root == root
        rc, _mr = discovery.verify_item(item, verbose=False)
        assert rc == 0
        assert self._snapshot(root) == outer_before
        assert self._snapshot(root / "pkg") == inner_before

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
    def test_locked_history_verifies_clean(self, tmp_path):
        pkg = make_package(tmp_path / "pkg", {"a.mov": b"x" * 100})
        (pkg / "ascmhl").chmod(0o555)
        try:
            rc, mr = discovery.verify_item(self._item(pkg), verbose=False)
        finally:
            (pkg / "ascmhl").chmod(0o755)
        assert rc == 0
        assert mr is not None
        assert mr.manifest_status == "ok"


class TestClassicMhlVerifyDispatch:
    """
    Classic MHL is verified in-process via the core engine. These pin exit-code
    propagation, manifest-status derivation and size-only (<null>) entry
    counting - with verify_classic stubbed so the tests don't depend on real
    hashing or the filesystem.
    """

    @pytest.fixture
    def classic_mhl(self, tmp_path):
        """
        A path for a classic manifest. The engine is stubbed per test, so the
        file contents are irrelevant.
        """
        mhl = tmp_path / "dummy.mhl"
        mhl.write_text("")
        return mhl

    @staticmethod
    def _stub_verify(monkeypatch, report):
        monkeypatch.setattr(discovery, "verify_classic", lambda *a, **kw: report)

    @pytest.mark.parametrize("exit_code", [0, 10, 11, 13])
    def test_verify_classicmhl_exit_code_propagates(self, classic_mhl, monkeypatch, exit_code):
        """The engine's report code is returned unchanged by _verify_classicmhl."""
        entries = (
            []
            if exit_code == 0
            else [
                VerifyEntry(path="f.mxf", status=Status.MISMATCH, hashes=[HashComparison("md5", "aa", "bb", ok=False)])
            ]
        )
        report = VerifyReport(entries=entries, code=exit_code)
        self._stub_verify(monkeypatch, report)
        rc, _mr = discovery.verify_item(discovery.classify(classic_mhl), verbose=False)
        assert rc == exit_code

    def test_manifest_status_is_failed_when_entries_present(self, classic_mhl, monkeypatch):
        """A non-zero code WITH per-file outcomes yields manifest_status 'failed'."""
        report = VerifyReport(
            entries=[VerifyEntry(path="f.mxf", status=Status.MISMATCH, detail="hash mismatch")],
            code=11,
        )
        self._stub_verify(monkeypatch, report)
        rc, mr = discovery.verify_item(discovery.classify(classic_mhl), verbose=False)
        assert rc == 11
        assert mr is not None
        assert mr.manifest_status == "failed"

    def test_malformed_xml_is_40_with_the_reason(self, classic_mhl):
        """
        Malformed XML is raised by the engine; the item reports 40 with
        libxml2's reason as the detail line.
        """
        classic_mhl.write_text("<hashlist><hash>")
        emitted = []
        rc, mr = discovery.verify_item(discovery.classify(classic_mhl), verbose=False, emit=emitted.append)
        assert rc == 40
        assert mr is None
        assert emitted[0].code == 40
        (reason,) = emitted[0].lines
        assert reason.finding
        assert ", line 1, column " in reason.text

    @pytest.mark.skipif(sys.platform == "win32" or os.getuid() == 0, reason="POSIX file modes, not root")
    def test_unreadable_manifest_is_an_error_with_the_reason(self, classic_mhl):
        """
        A manifest the OS refuses to read is not malformed XML (40): whether it
        is a manifest at all is unknown. The item reports 1 with the OS reason.
        """
        classic_mhl.chmod(0)
        emitted = []
        try:
            rc, mr = discovery.verify_item(discovery.classify(classic_mhl), verbose=False, emit=emitted.append)
        finally:
            classic_mhl.chmod(0o644)
        assert (rc, mr) == (1, None)
        (status,) = emitted
        assert status.table is discovery._CLASSICMHL_UNREADABLE_RESULTS
        assert status.lines == [
            RenderedLine(f"'{classic_mhl}' cannot be read: Permission denied", finding=True, verbatim=True)
        ]

    def test_null_entry_is_counted_as_size_only(self, classic_mhl, monkeypatch):
        """OK <null> results with size_only=True are counted in ManifestResult.n_size_only."""
        report = VerifyReport(
            entries=[VerifyEntry(path="clip.mxf", status=Status.OK, size_only=True)],
            code=0,
        )
        self._stub_verify(monkeypatch, report)
        rc, mr = discovery.verify_item(discovery.classify(classic_mhl), verbose=False)
        assert rc == 0
        assert mr is not None
        assert mr.n_size_only == 1

    def test_verify_classicmhl_dispatch_table_covers_engine_codes(self):
        """_CLASSICMHL_RESULTS must cover every exit code the classic engine emits."""
        engine_codes = {0, 1, 10, 11, 40}
        missing = engine_codes - set(discovery._CLASSICMHL_RESULTS.keys())
        assert missing == set(), f"Dispatch table missing codes: {missing}"


# ---------------------------------------------------------------------------
# Terminal output
# ---------------------------------------------------------------------------


class TestTerminalOutput:
    """Colour, stream routing and the per-manifest status line (log, _render_status)."""

    def test_log_routes_through_console(self, capsys):
        """
        When a console object is passed, log uses console.print, not print().
        """
        console = FakeConsole()
        toolkit.log("hello", colour="", stream=None, console=console)
        assert "hello" in console.getvalue()
        # Nothing should have leaked to the real stdout/stderr.
        captured = capsys.readouterr()
        assert "hello" not in captured.out
        assert "hello" not in captured.err

    def test_log_colours_a_stream_that_supports_it(self, monkeypatch, capsys):
        """Colour reaches a stream supports_color approves of - a TTY, or FORCE_COLOR."""
        monkeypatch.setattr(toolkit, "supports_color", lambda stream: True)
        toolkit.log_error("boom")
        assert f"{toolkit.RED}boom{toolkit.RESET}" in capsys.readouterr().err

    def test_log_stays_plain_when_stream_lacks_colour(self, monkeypatch, capsys):
        """Piped output (or NO_COLOR) must not be littered with escape sequences."""
        monkeypatch.setattr(toolkit, "supports_color", lambda stream: False)
        toolkit.log_error("boom")
        err = capsys.readouterr().err
        assert "boom" in err
        assert "\033[" not in err

    def test_log_honours_no_color_end_to_end(self, monkeypatch, capsys):
        """The env var reaches the write; nothing is frozen at import time."""
        monkeypatch.setenv("NO_COLOR", "1")
        monkeypatch.setattr(mhl_tool.sys.stderr, "isatty", lambda: True)
        toolkit.log_warning("careful")
        assert "\033[" not in capsys.readouterr().err

    def test_status_success_goes_to_stdout(self, capsys):
        """
        An exit-0 item: its status line and progress on stdout, uncoloured;
        stderr untouched.
        """
        mhl_tool._render_status(_status(0, _progress("[OK] file.bin")))
        captured = capsys.readouterr()
        assert captured.out.splitlines() == ["✅ MHL verified: manifest.mhl", "[OK] file.bin"]
        assert captured.err == ""

    def test_status_failure_goes_to_stderr_but_its_progress_to_stdout(self, capsys):
        """
        A failing item: its status line and findings on stderr, its progress
        still on stdout - each line goes by its kind, not by the item's outcome.
        No lines add nothing below the status line.
        """
        mhl_tool._render_status(
            _status(11, _progress("[OK] a.bin"), _finding("[ERROR] hash mismatch: b.bin"), _finding("    (detail)"))
        )
        captured = capsys.readouterr()
        assert captured.out.splitlines() == ["[OK] a.bin"]
        assert captured.err.splitlines() == [
            "❌ Verification failed: manifest.mhl",
            "[ERROR] hash mismatch: b.bin",
            "    (detail)",
        ]
        mhl_tool._render_status(_status(40))
        captured = capsys.readouterr()
        assert captured.out == ""
        assert captured.err.splitlines() == ["🚨 Malformed XML: manifest.mhl cannot be parsed."]

    def test_status_notice_on_success_goes_to_stderr_uncoloured(self, monkeypatch, capsys):
        """
        A passing item's notice is a finding, so stderr - but plain, even where
        colour is on.
        """
        monkeypatch.setattr(toolkit, "supports_color", lambda stream: True)
        mhl_tool._render_status(_status(0, _finding("Verified with size-only checks.")))
        assert capsys.readouterr() == ("✅ MHL verified: manifest.mhl\n", "Verified with size-only checks.\n")

    def test_status_failure_findings_are_red(self, monkeypatch, capsys):
        """
        The positive control: a failing item's findings are red; its progress
        stays plain.
        """
        monkeypatch.setattr(toolkit, "supports_color", lambda stream: True)
        mhl_tool._render_status(_status(11, _progress("[OK] a.bin"), _finding("[ERROR] hash mismatch: b.bin")))
        captured = capsys.readouterr()
        assert captured.out == "[OK] a.bin\n"
        assert f"{toolkit.RED}[ERROR] hash mismatch: b.bin{toolkit.RESET}\n" in captured.err

    def test_combined_log_keeps_the_write_order(self, monkeypatch):
        """
        stdout is block-buffered when it is not a terminal: every stderr write
        flushes it first, so a combined log (2>&1) reads in the order written.
        """
        log: list[str] = []

        class BufferedStdout(io.StringIO):  # reaches the log only when flushed
            def flush(self):
                log.append(self.getvalue())
                self.seek(0)
                self.truncate()

        class LineBufferedStderr(io.StringIO):  # straight to the log
            def write(self, s):
                log.append(s)
                return len(s)

        monkeypatch.setattr(sys, "stdout", BufferedStdout())
        monkeypatch.setattr(sys, "stderr", LineBufferedStderr())
        mhl_tool._render_status(
            _status(11, _finding("notice"), _progress("[OK] a.bin"), _finding("[ERROR] hash mismatch: b.bin"))
        )
        sys.stdout.flush()
        assert "".join(log).splitlines() == [
            "❌ Verification failed: manifest.mhl",
            "notice",
            "[OK] a.bin",
            "[ERROR] hash mismatch: b.bin",
        ]

    def test_status_routes_through_the_console(self, capsys):
        """
        With a progress bar live, every line of every item goes through its
        console, nothing leaks.
        """
        console = FakeConsole()
        mhl_tool._render_status(_status(0, _progress("[OK] file.bin"), _finding("notice")), console=console)
        mhl_tool._render_status(_status(11, _finding("[ERROR] hash mismatch: file.bin")), console=console)
        assert console.getvalue().splitlines() == [
            "✅ MHL verified: manifest.mhl",
            "[OK] file.bin",
            "notice",
            "❌ Verification failed: manifest.mhl",
            "[ERROR] hash mismatch: file.bin",
        ]
        assert capsys.readouterr() == ("", "")


def _status(code, *lines):
    return discovery.StatusLine(discovery._CLASSICMHL_RESULTS, code, "manifest.mhl", list(lines))


def _progress(text):
    return RenderedLine(text, finding=False)


def _finding(text):
    return RenderedLine(text, finding=True)


# ---------------------------------------------------------------------------
# Progress-bar byte weights (classic)
# ---------------------------------------------------------------------------


class TestClassicMhlByteWeight:
    """The byte weight a classic MHL contributes to the progress bar."""

    def test_sums_size_elements(self, tmp_path):
        """Returns the sum of <size> values for entries with a recomputable hash."""
        mhl = tmp_path / "test.mhl"
        mhl.write_text(
            '<?xml version="1.0"?>\n'
            '<hashlist version="1.1">'
            "<hash><file>a.bin</file><size>100</size><xxhash64be>aa</xxhash64be></hash>"
            "<hash><file>b.bin</file><size>200</size><xxhash64be>bb</xxhash64be></hash>"
            "</hashlist>"
        )
        assert _classic_total(mhl) == 300

    def test_returns_zero_on_parse_failure(self, tmp_path):
        """Returns 0 when the file cannot be parsed."""
        mhl = tmp_path / "broken.mhl"
        mhl.write_text("<not valid xml")
        assert _classic_total(mhl) == 0

    def test_returns_zero_for_missing_file(self, tmp_path):
        """Returns 0 when the file doesn't exist."""
        assert _classic_total(tmp_path / "ghost.mhl") == 0

    def test_skips_non_digit_size_elements(self, tmp_path):
        """Non-numeric <size> values are ignored rather than raising."""
        mhl = tmp_path / "test.mhl"
        mhl.write_text(
            '<?xml version="1.0"?>\n'
            '<hashlist version="1.1">'
            "<hash><file>a.bin</file><size>bad</size><xxhash64be>aa</xxhash64be></hash>"
            "<hash><file>b.bin</file><size>50</size><xxhash64be>bb</xxhash64be></hash>"
            "</hashlist>"
        )
        assert _classic_total(mhl) == 50

    def test_null_entry_excluded(self, tmp_path):
        """A <null> (size-only) entry reads zero bytes at verify time, so its
        <size> is excluded - only the hashed entry's size is counted."""
        mhl = tmp_path / "mixed.mhl"
        mhl.write_text(
            '<?xml version="1.0"?>\n'
            '<hashlist version="1.1">'
            "<hash><file>a.bin</file><size>100</size><xxhash64be>aa</xxhash64be></hash>"
            "<hash><file>b.bin</file><size>200</size><null></null></hash>"
            "</hashlist>"
        )
        assert _classic_total(mhl) == 100

    def test_existence_only_entry_is_zero(self, tmp_path):
        """A <null> entry with no <size> (existence-only) contributes nothing."""
        mhl = tmp_path / "existence.mhl"
        mhl.write_text(
            '<?xml version="1.0"?>\n<hashlist version="1.1"><hash><file>a.bin</file><null></null></hash></hashlist>'
        )
        assert _classic_total(mhl) == 0

    @pytest.mark.parametrize(
        "fixture_name",
        [
            "shotputpro_classicmhl_example.mhl",
            "silverstack_classicmhl_example.mhl",
            "ocopy_classicmhl_example.mhl",
            "offshoot_classicmhl_example.mhl",
        ],
    )
    def test_classicmhl_real_world_total(self, tmp_path, load_fixture_mhl, fixture_name):
        """
        Real-world classic MHL exports from each vendor sum to the same aligned
        total.
        """
        mhl = load_fixture_mhl(tmp_path, fixture_name)
        assert _classic_total(mhl) == _ALIGNED_FIXTURE_TOTAL_BYTES


# ---------------------------------------------------------------------------
# Aggregation and the progress bar
# ---------------------------------------------------------------------------


class TestVerifyAggregation:
    """
    _run over one or many items: first-non-zero exit code, the summary line, the
    ManifestResults collected for the report. Non-TTY branch.
    """

    def _stub_verify_item(self, monkeypatch, return_code: int):
        monkeypatch.setattr(mhl_tool, "verify_item", lambda *a, **kw: (return_code, None))

    def test_clean_run_prints_the_success_summary(self, tmp_path, monkeypatch, capsys):
        """A named manifest or a directory of them: exit 0 and the ✨ summary on stdout."""
        monkeypatch.setattr(mhl_tool.sys.stdout, "isatty", lambda: False)
        self._stub_verify_item(monkeypatch, 0)
        (tmp_path / "a.mhl").write_text("")
        (tmp_path / "b.mhl").write_text("")
        for src in (tmp_path / "a.mhl", tmp_path):
            rc, _, found = mhl_tool._run(src, verbose=False)
            assert (rc, found) == (0, True)
            assert "✨️ All MHL manifests have been successfully verified." in capsys.readouterr().out

    def test_run_success_notes_size_only_checks(self, tmp_path, monkeypatch, capsys):
        """A clean run that relied on a size-only (<null>) check appends the
        size-only qualifier to the success summary."""
        mr = mhl_tool.ManifestResult(
            manifest_path=tmp_path / "manifest.mhl",
            manifest_status="ok",
            file_results=[VerifyEntry(path="a.bin", status=Status.OK, size_only=True)],
        )
        monkeypatch.setattr(mhl_tool, "verify_item", lambda *a, **kw: (0, mr))
        manifest = tmp_path / "manifest.mhl"
        manifest.write_text("")
        rc, _, _ = mhl_tool._run(manifest, verbose=False)
        assert rc == 0
        out = capsys.readouterr().out
        assert "⚠️  All MHL manifests have been successfully verified (some of them with size-only checks)." in out
        assert "✨️" not in out

    def test_run_success_notes_existence_only_checks(self, tmp_path, monkeypatch, capsys):
        """A clean run that relied on an existence-only (<null>, no <size>) check warns
        and names the existence-only qualifier distinctly from size-only."""
        mr = mhl_tool.ManifestResult(
            manifest_path=tmp_path / "manifest.mhl",
            manifest_status="ok",
            file_results=[VerifyEntry(path="a.bin", status=Status.OK, existence_only=True)],
        )
        monkeypatch.setattr(mhl_tool, "verify_item", lambda *a, **kw: (0, mr))
        manifest = tmp_path / "manifest.mhl"
        manifest.write_text("")
        rc, _, _ = mhl_tool._run(manifest, verbose=False)
        assert rc == 0
        out = capsys.readouterr().out
        assert "⚠️  All MHL manifests have been successfully verified (some of them with existence-only checks)." in out
        assert "✨️" not in out

    def test_run_with_single_file_failure(self, tmp_path, monkeypatch, capsys):
        """_run with a file path returns the non-zero exit code on failure."""
        self._stub_verify_item(monkeypatch, 40)
        manifest = tmp_path / "manifest.mhl"
        manifest.write_text("")
        rc, _, _ = mhl_tool._run(manifest, verbose=False)
        assert rc == 40
        assert "failed" in capsys.readouterr().err.lower()

    def test_run_directory_first_failure_wins(self, tmp_path, monkeypatch, capsys):
        """First non-zero exit code is returned; subsequent failures don't override."""
        monkeypatch.setattr(mhl_tool.sys.stdout, "isatty", lambda: False)
        results = iter([30, 40])
        monkeypatch.setattr(mhl_tool, "verify_item", lambda *a, **kw: (next(results), None))
        for name in ["a.mhl", "b.mhl"]:
            (tmp_path / name).write_text("")
        rc, _, _ = mhl_tool._run(tmp_path, verbose=False)
        assert rc == 30

    def test_run_directory_collects_manifest_results_without_progress(self, tmp_path, monkeypatch):
        """In the non-TTY directory path, each verify_item's ManifestResult is
        collected for the report (the no-progress-bar counterpart of the bar path)."""
        monkeypatch.setattr(mhl_tool.sys.stdout, "isatty", lambda: False)
        mr = mhl_tool.ManifestResult(
            manifest_path=tmp_path / "a.mhl",
            manifest_status="ok",
            file_results=[VerifyEntry(path="a.bin", status=Status.OK)],
        )
        monkeypatch.setattr(mhl_tool, "verify_item", lambda *a, **kw: (0, mr))
        (tmp_path / "a.mhl").write_text("")
        rc, mrs, _ = mhl_tool._run(tmp_path, verbose=False)
        assert rc == 0
        assert mrs == [mr]

    @pytest.mark.skipif(sys.platform == "win32", reason="os.mkfifo is not available on Windows")
    def test_src_is_neither_file_nor_dir_still_succeeds(self, tmp_path, monkeypatch):
        """When src exists but is neither a file nor a directory (e.g. a named
        pipe), _run takes the else branch (console = None) and returns 0."""

        pipe = tmp_path / "fifo.mhl"
        os.mkfifo(pipe)
        # verify_item is never called - exit_status stays 0.
        rc, _, _ = mhl_tool._run(pipe, verbose=False)
        assert rc == 0

    def test_run_writes_structured_report(self, tmp_path, monkeypatch):
        """A successful _run feeds _render_report a result that renders both the
        VERIFIED verdict and the separator rules."""
        monkeypatch.setattr(mhl_tool.sys.stdout, "isatty", lambda: False)
        monkeypatch.setattr(mhl_tool, "verify_item", lambda *a, **kw: (0, None))
        (tmp_path / "a.mhl").write_text("")
        rc, mrs, _ = mhl_tool._run(tmp_path, verbose=False)
        buf = io.StringIO()
        mhl_tool.render_report(buf, tmp_path, mhl_tool.datetime.now(), mhl_tool.datetime.now(), mrs, rc)
        report = buf.getvalue()
        assert "VERIFIED" in report
        assert "---" in report


class TestVerifyPass:
    """_run's loop over the discovered manifests."""

    def test_each_manifest_is_verified_once_and_its_result_collected(self, tmp_path, monkeypatch):
        mr = mhl_tool.ManifestResult(
            manifest_path=tmp_path / "a.mhl",
            manifest_status="ok",
            file_results=[VerifyEntry(path="a.bin", status=Status.OK)],
        )
        verified = []

        def _verify(
            item, verbose, selection=None, emit=None, on_bytes=None, directory_hashes=False, subset=None, on_total=None
        ):
            verified.append(item.path.name)
            return 0, mr

        monkeypatch.setattr(mhl_tool, "verify_item", _verify)
        (tmp_path / "a.mhl").write_text("")
        (tmp_path / "b.mhl").write_text("")
        assert mhl_tool._run(tmp_path, verbose=False) == (0, [mr, mr], True)
        assert verified == ["a.mhl", "b.mhl"]

    def test_exit_code_is_the_first_failure(self, tmp_path, monkeypatch):
        """First non-zero exit code is preserved; a later one does not override it."""
        results = iter([(30, None), (40, None)])
        monkeypatch.setattr(mhl_tool, "verify_item", lambda *a, **kw: next(results))
        (tmp_path / "a.mhl").write_text("")
        (tmp_path / "b.mhl").write_text("")
        rc, _, _ = mhl_tool._run(tmp_path, verbose=False)
        assert rc == 30


class TestProgressBar:
    def test_verify_on_a_terminal_paces_a_bar_to_the_recorded_volume(self, mhl, mhl_tty, live_bars, tmp_path):
        """
        On a terminal verify runs under one live bar whose total is the bytes
        every found manifest records and which ends full and stays; the summary
        still reaches stdout.
        """
        make_tree(tmp_path / "A", {"a.mov": b"a" * 1000, "B/b.mov": b"b" * 2000})
        make_tree(tmp_path / "C", {"c.mov": b"c" * 500})
        assert mhl(["generate", "classic", tmp_path / "A"])[0] == 0
        assert mhl(["generate", "classic", tmp_path / "C"])[0] == 0
        rc, out, _ = mhl_tty(["verify", "-r", tmp_path])
        assert rc == 0
        (bar,) = live_bars
        (task,) = bar.progress.tasks
        assert task.total == task.completed == 3500
        assert bar.label.plain == f"{mhl_tool._VERIFY_HEADING}done"
        assert bar._bar.finished_style == "green"
        assert bar.live.transient is False
        assert "All MHL manifests have been successfully verified" in out

        (tmp_path / "C" / "c.mov").write_bytes(b"x" * 500)
        rc, _, _ = mhl_tty(["verify", "-r", tmp_path])
        assert rc == 11
        bar = live_bars[-1]
        assert bar.label.plain == f"{mhl_tool._VERIFY_HEADING}done"
        assert bar._bar.finished_style == "red"


# ---------------------------------------------------------------------------
# Byte-weight fuzzing
# ---------------------------------------------------------------------------

# Adversarial leaf values for the typed fields the ASC MHL 2.0 schema defines.
# The <path size="…"> attribute is xs:integer (so negatives are schema-legal),
# and the byte-counting helpers must treat anything non-decimal as "no size".
_fuzz_text = strategies.text(
    alphabet=strategies.characters(blacklist_categories=("Cs", "Cc", "Cn")),
    max_size=40,
)
_fuzz_size_attr = strategies.one_of(
    strategies.sampled_from(
        ["0", "1", "-5", "12345", "9" * 40, "1.5", "", "  10  ", "007", "0x1F", "abc", "+3", "NaN", "१२३"]
    ),
    strategies.integers(min_value=-10, max_value=10**15).map(str),
    strategies.none(),  # omit the attribute entirely
)
_fuzz_action = strategies.sampled_from(["original", "verified", "failed", "bogus", "", "ORIGINAL"])
# (path_text, size_attr, action, digest, is_directoryhash)
_asc_entry = strategies.tuples(_fuzz_text, _fuzz_size_attr, _fuzz_action, _fuzz_text, strategies.booleans())


def _build_ascmhl_fuzz(entries) -> bytes:
    """
    Build a well-formed ASC MHL 2.0 manifest (correct namespace + structure)
    with fuzzed <path> text/size and hash action/digest. lxml guarantees
    well-formedness so the fuzzing targets size parsing, not the serializer.

    Tags use Clark notation (``{ns}tag``) so the namespace URI is correct; we
    don't force a default-namespace nsmap because the parser under test queries
    with a ``{*}`` wildcard, so the prefix style is irrelevant.
    """
    root = etree.Element(f"{{{_ASCMHL_NAMESPACE}}}hashlist", version="2.0")
    hashes = etree.SubElement(root, f"{{{_ASCMHL_NAMESPACE}}}hashes")
    for path_text, size_attr, action, digest, is_dir in entries:
        kind = "directoryhash" if is_dir else "hash"
        h = etree.SubElement(hashes, f"{{{_ASCMHL_NAMESPACE}}}{kind}")
        p = etree.SubElement(h, f"{{{_ASCMHL_NAMESPACE}}}path")
        p.text = path_text or None
        if size_attr is not None:
            p.set("size", size_attr)
        xx = etree.SubElement(h, f"{{{_ASCMHL_NAMESPACE}}}xxh64")
        xx.text = digest or None
        if action:
            xx.set("action", action)
    return etree.tostring(root, xml_declaration=True, encoding="UTF-8")


class TestSchemaShapedAscMhlFuzz:
    """
    Schema-shaped value fuzzing of the byte-counting helpers that parse manifest
    XML directly (no external backend needed). For any well-formed, XSD-shaped
    manifest with adversarial typed values, the helpers must return a
    non-negative int and never raise - they are called while building the
    progress bar, so a crash there aborts an otherwise-fine verify run.
    """

    @given(entries=strategies.lists(_asc_entry, min_size=1, max_size=6))
    @settings(max_examples=120, suppress_health_check=[HealthCheck.too_slow])
    def test_ascmhl_byte_weight_is_nonnegative_and_never_raises(self, entries):
        xml = _build_ascmhl_fuzz(entries)
        with tempfile.TemporaryDirectory() as tmp:
            ascdir = Path(tmp) / "ascmhl"
            ascdir.mkdir()
            mhl = ascdir / "0001.mhl"
            mhl.write_bytes(xml)
            total = _history_total(mhl)
            assert isinstance(total, int)
            assert total >= 0

    @given(entries=strategies.lists(strategies.tuples(_fuzz_text, _fuzz_size_attr), max_size=6))
    @settings(max_examples=120, suppress_health_check=[HealthCheck.too_slow])
    def test_classic_byte_weight_is_nonnegative_and_never_raises(self, entries):
        root = etree.Element("hashlist", version="1.1")
        for file_text, size_text in entries:
            h = etree.SubElement(root, "hash")
            etree.SubElement(h, "file").text = file_text or None
            if size_text is not None:
                etree.SubElement(h, "size").text = size_text
        xml = etree.tostring(root, xml_declaration=True, encoding="UTF-8")
        with tempfile.TemporaryDirectory() as tmp:
            mhl = Path(tmp) / "classic.mhl"
            mhl.write_bytes(xml)
            total = _classic_total(mhl)
            assert isinstance(total, int)
            assert total >= 0


# ---------------------------------------------------------------------------
# Single hashing pass
# ---------------------------------------------------------------------------


class TestSinglePassVerify:
    """
    Locks the single-pass property: a default (non-verbose) ASC MHL verify
    hashes the package exactly once: verify_ascmhl is the sole hashing pass, for
    the terminal and the report alike, so a regression that reintroduced a
    second pass would call it more than once. (Classic MHL: see
    TestClassicMhlVerifyDispatch.)
    """

    def test_ascmhl_history_invokes_engine_once(self, monkeypatch, tmp_path):
        calls = {"n": 0}

        def _spy(
            root_path,
            *,
            selection=None,
            on_progress=None,
            history=None,
            directory_hashes=False,
            subset=None,
            on_total=None,
        ):
            calls["n"] += 1
            return discovery.VerifyReport(entries=[], code=0)

        monkeypatch.setattr(discovery, "verify_ascmhl", _spy)
        pkg = tmp_path / "ascmhl"
        pkg.mkdir()
        target = pkg / "0001.mhl"
        target.write_text("<x/>")

        discovery.verify_item(_pkg_item(target), verbose=False)

        assert calls["n"] == 1, f"expected 1 hashing pass, got {calls['n']}"


class TestVerifySubset:
    """
    `mhl verify --subset`: ordinary paths and no PATH - each path's MHL is the
    closest one above it that records it, every recording MHL at that level
    taken (spec 5.3.2/5.6.4). The status line, the closing line and the report
    say it was a subset, and what the subset cannot honour is refused before
    anything is read.
    """

    @staticmethod
    def _day(mhl, tmp_path):
        root = tmp_path / "Day01"
        make_tree(root, {"A001/C1.mov": b"a1", "A001/C2.mov": b"a2", "B002/C3.mov": b"b3"})
        assert mhl(["generate", root])[0] == 0
        return root.resolve()

    def test_subset_output_names_the_subset(self, mhl, tmp_path):
        root = self._day(mhl, tmp_path)
        (root / "B002" / "C3.mov").write_bytes(b"XX")
        rc, out, err = mhl(["verify", "--subset", root / "A001"])
        assert (rc, err) == (0, "")
        assert f"✅ ASC MHL verified: {root} (subset: 2 of 3 files)" in out
        assert "✨️ The selected files have been successfully verified." in out

        rc, _, err = mhl(["verify", "--subset", root / "A001" / "C1.mov", "--subset", root / "B002" / "C3.mov"])
        assert rc == 11
        assert f"❌ ASC MHL verification failed: {root} (subset: 2 of 3 files)" in err
        assert terminal("[ERROR] hash mismatch: B002/C3.mov") in err
        assert "❌ Verification failed for some of the selected files. See details above." in err

    def test_paths_are_ordinary_and_the_mhl_is_inferred(self, mhl, tmp_path, monkeypatch):
        root = self._day(mhl, tmp_path)
        monkeypatch.chdir(root.parent)
        assert mhl(["verify", "--subset", "Day01/A001/C1.mov"])[0] == 0  # relative to the current directory
        rc, out, err = mhl(["verify", "--subset", "Day01/A001/ghost.mov"])  # the History holds it, nothing records it
        assert (rc, out) == (2, "")
        assert "'Day01/A001/ghost.mov' is neither recorded in the history nor on disk" in err
        rc, _, err = mhl(["verify", "--subset", tmp_path / "elsewhere.mov"])
        assert (rc, "is recorded in no MHL above it" in err) == (2, True)

    def test_a_path_names_the_mhls_to_verify_against(self, mhl, tmp_path, monkeypatch):
        """
        `verify PATH --subset`: PATH's MHLs instead of the walk up - a
        directory's History and the classic MHLs beside it that record the
        path, or the one MHL file named; subset paths stay relative to the
        current directory, and one outside PATH is refused (2).
        """
        root = self._day(mhl, tmp_path)
        assert mhl(["generate", root / "A001"])[0] == 0  # A001's own History; Day01's reference goes stale
        assert mhl(["generate", "classic", root, "-a", "md5"])[0] == 0
        classic = next(root.glob("*.mhl"))
        monkeypatch.chdir(tmp_path)
        rc, out, err = mhl(["verify", "Day01", "--subset", "Day01/A001/C1.mov"])  # Day01, not the closest (A001)
        assert (rc, err) == (0, "")
        assert f"✅ ASC MHL verified: {root} (subset: 1 of 3 files)" in out
        assert f"✅ MHL verified: {classic.name} (subset: 1 of " in out
        rc, out, err = mhl(["verify", classic, "--subset", "Day01/A001/C1.mov"])  # the one MHL file named
        assert (rc, err) == (0, "")
        assert ("ASC MHL verified" in out, f"✅ MHL verified: {classic.name} (subset: 1 of " in out) == (
            False,
            True,
        )
        rc, out, err = mhl(["verify", "Day01/A001", "--subset", "Day01/A001/C1.mov"])  # PATH is the closest: as today
        assert (rc, f"✅ ASC MHL verified: {root / 'A001'} (subset: 1 of 2 files)" in out) == (0, True)

        rc, _, err = mhl(["verify", "Day01/A001", "--subset", "Day01/B002/C3.mov"])
        assert (rc, err) == (2, f"Error: 'Day01/B002/C3.mov' is outside '{root / 'A001'}'\n")
        rc, _, err = mhl(["verify", "Day01", "--subset", "A001/C1.mov"])  # relative to the cwd, never to PATH
        assert (rc, err) == (2, f"Error: 'A001/C1.mov' is outside '{root}'\n")
        rc, _, err = mhl(["verify", classic, "--subset", "Day01/A001/ghost.mov"])
        assert (rc, err) == (2, f"Error: 'Day01/A001/ghost.mov' is not recorded in '{classic}'\n")
        rc, _, err = mhl(["verify", "Day01", "--subset", "Day01/A001/ghost.mov"])  # the History holds it: as inferred
        assert (rc, "is neither recorded in the history nor on disk" in err) == (2, True)
        empty = tmp_path / "empty"
        empty.mkdir()
        rc, _, err = mhl(["verify", "empty", "--subset", "empty"])
        assert (rc, err) == (2, f"Error: no MHL files found under '{empty}' to verify the subset against\n")
        rc, _, err = mhl(["verify", "gs://bkt/Day01", "--subset", "Day01/A001/C1.mov"])
        assert (rc, "PATH and --subset are both local paths or both gs:// URLs" in err) == (2, True)

    def test_every_mhl_recording_the_path_at_its_level_is_verified(self, mhl, tmp_path):
        """
        A History and two classic MHLs beside it all record the file: three
        status lines, and one recording a different value fails the run (11)
        with its own finding, the others passing.
        """
        root = self._day(mhl, tmp_path)
        assert mhl(["generate", "classic", root, "-a", "md5"])[0] == 0
        (root / "A001" / "C1.mov").write_bytes(b"xx")  # same size, other bytes: the second classic MHL records that
        assert mhl(["generate", "classic", root, "-a", "xxh64"])[0] == 0
        (root / "A001" / "C1.mov").write_bytes(b"a1")
        first, second = sorted(root.glob("*.mhl"))
        rc, out, err = mhl(["verify", "--subset", root / "A001" / "C1.mov"])
        assert rc == 11
        assert f"✅ ASC MHL verified: {root} (subset: 1 of 3 files)" in out
        assert f"✅ MHL verified: {first.name} (subset: 1 of " in out
        assert f"❌ Verification failed: {second.name} (subset: 1 of " in err
        assert terminal("[ERROR] hash mismatch: A001/C1.mov") in err

    def test_nested_histories_resolve_to_the_closest_one(self, mhl, tmp_path):
        root = tmp_path / "Day01"
        make_tree(root, {"A001/C1.mov": b"a1", "notes.txt": b"n"})
        assert mhl(["generate", root / "A001"])[0] == 0
        assert mhl(["generate", root])[0] == 0
        rc, out, _ = mhl(["verify", "--subset", root / "A001" / "C1.mov"])
        assert (rc, f"✅ ASC MHL verified: {root / 'A001'} (subset: 1 of 1 file)" in out) == (0, True)
        rc, out, _ = mhl(["verify", "--subset", root / "A001" / "C1.mov", "--subset", root / "notes.txt"])
        assert (rc, f"✅ ASC MHL verified: {root} (subset: 2 of 2 files)" in out) == (0, True)

    def test_what_a_subset_cannot_honour_is_refused(self, mhl, tmp_path):
        root = self._day(mhl, tmp_path)
        rc, _, err = mhl(["verify", "--subset", root / "A001", "-r"])
        assert (rc, "there is no directory for -r to search" in err) == (2, True)
        rc, _, err = mhl(["verify", "--subset", root / "A001", "--subset", "gs://bucket/Day01/A001"])
        assert (rc, "--subset takes local paths or gs:// URLs, not both" in err) == (2, True)

    def test_directory_hashes_apply_to_directories_wholly_inside_the_subset(self, mhl, tmp_path):
        root = tmp_path / "Day01"
        make_tree(root, {"A001/C1.mov": b"a1", "B002/C3.mov": b"b3"})
        assert mhl(["generate", root, "--directory-hashes"])[0] == 0
        (root / "B002" / "late.mov").write_bytes(b"late")  # B002's and the root's pairs move; A001's stands
        rc, out, err = mhl(["verify", "-v", "--subset", root / "A001", "--directory-hashes"])
        assert (rc, err) == (0, "")
        assert terminal("[OK] A001/") in out
        assert "[NOTICE] directory hashes" not in out + err
        rc, _, err = mhl(["verify", "--subset", root / "A001" / "C1.mov", "--directory-hashes"])
        assert (rc, "[NOTICE] directory hashes: no directory lies wholly inside the subset" in err) == (0, True)

    def test_a_media_file_or_a_folder_inside_a_history_points_at_subset(self, mhl, tmp_path):
        root = self._day(mhl, tmp_path)
        rc, _, err = mhl(["verify", root / "A001" / "C1.mov"])
        assert rc == 2
        assert "is not a .mhl file" in err
        assert f"mhl verify --subset {shlex.quote(str(root / 'A001' / 'C1.mov'))}" in err

        rc, _, err = mhl(["verify", root / "A001"])
        assert rc == 0  # finding no MHL still warns and passes
        assert f"No MHL files found under '{root / 'A001'}'" in err
        assert f"mhl verify --subset {shlex.quote(str(root / 'A001'))}" in err

    def test_report_goes_into_the_shared_root_and_lists_the_subset(self, mhl, tmp_path):
        root = self._day(mhl, tmp_path)
        assert mhl(["verify", "--subset", root / "A001", "--subset", root / "B002" / "C3.mov", "--report"])[0] == 0
        report = next(root.glob("mhl_report_*.log")).read_text(encoding="utf-8")
        assert "Subset:     A001\nSubset:     B002/C3.mov\n" in report

        other = tmp_path / "Day02"
        make_tree(other, {"X/x.mov": b"x"})
        assert mhl(["generate", other])[0] == 0
        rc, _, err = mhl(["verify", "--subset", root / "A001", "--subset", other / "X", "--report"])
        assert (rc, "the subset spans several" in err) == (2, True)
        assert len(list(root.glob("mhl_report_*.log"))) == 1

    def test_a_classic_mhl_or_a_standalone_manifest_narrows_alike(self, mhl, tmp_path):
        card = tmp_path / "card"
        make_tree(card, {"A/a.mov": b"aa", "B/b.mov": b"bb"})
        manifest = seal_helper(mhl, card)
        (card / "B" / "b.mov").write_bytes(b"XX")
        rc, out, _ = mhl(["verify", "--subset", card / "A"])
        assert rc == 0
        assert f"✅ MHL verified: {manifest.name} (subset: 1 of 2 files)" in out

        # A packing list sits anywhere, so it stays named, with --root; its subset paths lie inside DIR.
        root = self._day(mhl, tmp_path)
        packinglist = flatten_ascmhl(root, tmp_path / "out").packinglist
        (root / "B002" / "C3.mov").write_bytes(b"XX")
        rc, out, _ = mhl(["verify", packinglist, "--root", root, "--subset", root / "A001"])
        assert rc == 0
        assert f"✅ ASC MHL verified: {packinglist.name} (subset: 2 of 3 files)" in out
        rc, _, err = mhl(["verify", packinglist, "--root", root, "--subset", card / "A"])
        assert (rc, f"is outside '{root}'" in err) == (2, True)
        rc, _, err = mhl(["verify", "--root", root, "--subset", root / "A001"])
        assert (rc, "name the manifest" in err) == (2, True)

    def test_the_bar_paces_the_subset_and_a_refused_subset_leaves_none(self, mhl, mhl_tty, live_bars, tmp_path):
        root = self._day(mhl, tmp_path)
        assert mhl_tty(["verify", "--subset", root / "A001"])[0] == 0
        (task,) = live_bars[-1].progress.tasks
        assert task.total == task.completed == 4

        assert mhl_tty(["verify", "--subset", root / "A001" / "ghost.mov"])[0] == 2
        bar = live_bars[-1]
        assert not bar.paced
        assert bar.live.transient is True
