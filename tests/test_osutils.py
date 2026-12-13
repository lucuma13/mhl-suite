"""
Tests for mhl_suite.osutils - friendly_hostname, supports_color, scan_directory,
resolve_on_disk and the durable-write helpers.

The CLI wiring that consumes the resolver (the "did you mean" not-found hint)
lives with the CLI tests; the resolver tests here pin it against a simulated
normalization-sensitive filesystem.
"""

import errno
import os
import sys
import unicodedata

import pytest

from mhl_suite import classic_seal as core_seal
from mhl_suite import osutils
from mhl_suite.sorting import sort_key
from mhl_suite.verify import ErrorKind, Status, VerifyEntry, status_line
from tests.helpers import _sensitive_fs


class TestFriendlyHostname:
    """
    friendly_hostname prefers the macOS ComputerName, with fallbacks. Shared by
    seal/generate (manifest <hostname>) and verify (report Host field).
    """

    def test_macos_uses_computer_name(self, monkeypatch):
        """On macOS the user-facing ComputerName from scutil is preferred over
        the bare network hostname."""
        monkeypatch.setattr(osutils.sys, "platform", "darwin")
        completed = osutils.subprocess.CompletedProcess(args=[], returncode=0, stdout="Luis's MacBook Pro\n", stderr="")
        monkeypatch.setattr(osutils.subprocess, "run", lambda *a, **kw: completed)
        assert osutils.friendly_hostname() == "Luis's MacBook Pro"

    def test_macos_falls_back_to_node_when_scutil_fails(self, monkeypatch):
        """If scutil is missing or errors, fall back to platform.node()."""
        monkeypatch.setattr(osutils.sys, "platform", "darwin")
        monkeypatch.setattr(osutils.subprocess, "run", lambda *a, **kw: (_ for _ in ()).throw(OSError()))
        monkeypatch.setattr(osutils.platform, "node", lambda: "fallback-host")
        assert osutils.friendly_hostname() == "fallback-host"

    def test_macos_blank_computer_name_falls_back_to_node(self, monkeypatch):
        """An empty ComputerName (scutil succeeds but the value is unset) is
        ignored, falling through to platform.node() rather than returning ''."""
        monkeypatch.setattr(osutils.sys, "platform", "darwin")
        completed = osutils.subprocess.CompletedProcess(args=[], returncode=0, stdout="\n", stderr="")
        monkeypatch.setattr(osutils.subprocess, "run", lambda *a, **kw: completed)
        monkeypatch.setattr(osutils.platform, "node", lambda: "fallback-host")
        assert osutils.friendly_hostname() == "fallback-host"

    def test_non_macos_uses_node(self, monkeypatch):
        """Off macOS, platform.node() is used directly (FQDN preserved)."""
        monkeypatch.setattr(osutils.sys, "platform", "linux")
        monkeypatch.setattr(osutils.platform, "node", lambda: "nas01.studio.local")
        assert osutils.friendly_hostname() == "nas01.studio.local"

    def test_empty_node_falls_back_to_unknown(self, monkeypatch):
        """A blank platform.node() (minimal containers) yields a stable label."""
        monkeypatch.setattr(osutils.sys, "platform", "linux")
        monkeypatch.setattr(osutils.platform, "node", lambda: "")
        assert osutils.friendly_hostname() == "unknown"

    def test_scutil_decoded_as_utf8_regardless_of_locale(self, monkeypatch):
        """
        scutil output must be decoded as UTF-8, not via the (possibly ASCII)
        locale - otherwise a ComputerName with a curly apostrophe, accent, or
        emoji would raise UnicodeDecodeError under LANG=C. A non-ASCII name must
        round-trip intact.
        """
        captured: dict = {}

        def fake_run(*a, **kw):
            captured.update(kw)
            return osutils.subprocess.CompletedProcess(
                args=[], returncode=0, stdout="Jos\u00e9\u2019s iMac \U0001f3ac\n", stderr=""
            )

        monkeypatch.setattr(osutils.sys, "platform", "darwin")
        monkeypatch.setattr(osutils.subprocess, "run", fake_run)
        assert osutils.friendly_hostname() == "Jos\u00e9\u2019s iMac \U0001f3ac"
        assert captured.get("encoding") == "utf-8"
        assert captured.get("errors") == "replace"

    def test_creatorinfo_uses_friendly_hostname(self, monkeypatch):
        """
        The manifest's creatorinfo <hostname> is sourced from the shared helper,
        not the bare network hostname.
        """
        monkeypatch.setattr(core_seal, "friendly_hostname", lambda: "Luis's MacBook Pro")
        info = core_seal._creatorinfo_element("mhl-suite test", "2026-01-01T00:00:00Z")
        assert info.findtext("hostname") == "Luis's MacBook Pro"


class TestToTerminalSep:
    """
    to_terminal_sep renders the canonical forward-slash path with the platform
    separator - the one place we leave the forward-slash form. Both CLIs route
    terminal output through it, so the same manifest shows the same separators
    whichever tool verified it.
    """

    def test_forward_slashes_become_native_separator(self, monkeypatch):
        """
        On Windows, forward slashes are rewritten to backward slashes for
        display.
        """
        monkeypatch.setattr(osutils.os, "sep", "\\")
        assert osutils.to_terminal_sep("[OK] sub/b.bin") == "[OK] sub\\b.bin"

    def test_noop_where_separator_is_already_slash(self, monkeypatch):
        """Where os.sep is already '/', the text is returned unchanged."""
        monkeypatch.setattr(osutils.os, "sep", "/")
        assert osutils.to_terminal_sep("[OK] sub/b.bin") == "[OK] sub/b.bin"

    def test_a_bucket_url_keeps_its_slashes_on_windows(self, monkeypatch):
        """
        A line naming a bucket URL is no local path: left alone whatever the
        separator.
        """
        monkeypatch.setattr(osutils.os, "sep", "\\")
        assert (
            osutils.to_terminal_sep("✅ ASC MHL verified: gs://bkt/show/A001")
            == "✅ ASC MHL verified: gs://bkt/show/A001"
        )

    def test_the_os_text_at_the_end_of_a_line_is_left_as_it_is(self, monkeypatch):
        """A file's line that ends in the OS's error message converts the path alone."""
        monkeypatch.setattr(osutils.os, "sep", "\\")
        entry = VerifyEntry("Clips/b.mov", Status.ERROR, error=ErrorKind.IO, detail="Input/output error")
        assert osutils.to_terminal_sep(status_line(entry)) == "[ERROR] cannot verify Clips\\b.mov: Input/output error"
        refused = OSError(errno.EIO, "Input/output error")
        entry.detail = osutils.unreadable_message("Clips/b.mov", refused)
        assert osutils.to_terminal_sep(status_line(entry)).endswith(
            ": 'Clips\\b.mov' cannot be read: Input/output error"
        )
        assert osutils.to_terminal_sep(osutils.TerminalLine("a/b: ", "c/d").after("x/y ")) == "x\\y a\\b: c/d"


class FakeStream:
    """A TerminalStream double: a TTY or not, with an optionally exploding isatty."""

    def __init__(self, *, tty: bool = True, isatty_raises: bool = False):
        self._tty = tty
        self._isatty_raises = isatty_raises

    def isatty(self) -> bool:
        if self._isatty_raises:
            raise ValueError("I/O operation on closed file")
        return self._tty

    def fileno(self) -> int:
        return 1


class TestSupportsColor:
    """
    supports_color decides whether ANSI codes reach a stream. It is the suite's
    single answer to that question, so a piped run stays free of escape
    sequences and the operator's NO_COLOR / FORCE_COLOR is honoured everywhere.
    """

    @pytest.mark.parametrize(
        ("env", "tty", "expected"),
        [
            ({}, True, True),
            ({}, False, False),
            ({"NO_COLOR": "1"}, True, False),
            ({"FORCE_COLOR": "1"}, False, True),
            ({"NO_COLOR": "1", "FORCE_COLOR": "1"}, True, False),  # NO_COLOR wins
            ({"NO_COLOR": ""}, True, True),  # the convention: only a non-empty value counts
        ],
    )
    def test_follows_no_color_and_force_color(self, monkeypatch, env, tty, expected):
        """
        no-color.org: NO_COLOR disables, FORCE_COLOR forces, otherwise the TTY
        decides.
        """
        for var in ("NO_COLOR", "FORCE_COLOR"):
            monkeypatch.delenv(var, raising=False)
        for var, value in env.items():
            monkeypatch.setenv(var, value)
        monkeypatch.setattr(osutils, "_enable_ansi", lambda stream: True)
        assert osutils.supports_color(FakeStream(tty=tty)) is expected

    def test_false_when_ansi_cannot_be_enabled(self, monkeypatch):
        """
        A TTY that will not take VT processing (an old Windows console) stays
        monochrome.
        """
        monkeypatch.delenv("NO_COLOR", raising=False)
        monkeypatch.delenv("FORCE_COLOR", raising=False)
        monkeypatch.setattr(osutils, "_enable_ansi", lambda stream: False)
        assert osutils.supports_color(FakeStream(tty=True)) is False

    def test_false_when_isatty_raises(self, monkeypatch):
        """A closed or replaced stream must not take the caller down with it."""
        monkeypatch.delenv("NO_COLOR", raising=False)
        monkeypatch.delenv("FORCE_COLOR", raising=False)
        assert osutils.supports_color(FakeStream(isatty_raises=True)) is False


class TestScanDirectory:
    """
    The classification every walk shares: what a manifest may contain
    (directories and regular files) and how the rest is reported.
    """

    @pytest.mark.skipif(sys.platform == "win32", reason="symlinks require elevated privileges on Windows")
    def test_classifies_entries_and_reports_the_rest(self, tmp_path):
        (tmp_path / "sub").mkdir()
        (tmp_path / "a.mov").write_bytes(b"x")
        (tmp_path / "file-link").symlink_to(tmp_path / "a.mov")
        (tmp_path / "dir-link").symlink_to(tmp_path / "sub")
        skips = []

        subdirs, files = osutils.scan_directory(str(tmp_path), lambda *args: skips.append(args))

        assert [(e.name, s.st_mode & 0o170000) for e, s in subdirs] == [("sub", 0o040000)]
        assert [(e.name, s.st_size) for e, s in files] == [("a.mov", 1)]
        assert sorted(skips) == [
            (str(tmp_path / "dir-link"), "not a regular file", False),
            (str(tmp_path / "file-link"), "not a regular file", False),
        ]

    def test_unreadable_directory_is_a_warning_with_the_os_reason(self, tmp_path, monkeypatch):
        def denied(path):
            raise PermissionError(13, "Permission denied", path)

        monkeypatch.setattr(os, "scandir", denied)
        skips = []
        assert osutils.scan_directory(str(tmp_path), lambda *args: skips.append(args)) == ([], [])
        assert skips == [(str(tmp_path), "Permission denied", True)]

    def test_entry_that_vanishes_before_stat_is_skipped(self, tmp_path, monkeypatch):
        (tmp_path / "gone.mov").write_bytes(b"x")
        (tmp_path / "kept.mov").write_bytes(b"y")
        real_scandir = os.scandir

        class _Vanishing:
            def __init__(self, real):
                self._real, self.name, self.path = real, real.name, real.path

            def is_dir(self, follow_symlinks=True):
                return False

            def is_file(self, follow_symlinks=True):
                return True

            def stat(self, follow_symlinks=True):
                raise FileNotFoundError(2, "No such file or directory", self.path)

        monkeypatch.setattr(
            os, "scandir", lambda d: [_Vanishing(e) if e.name == "gone.mov" else e for e in real_scandir(d)]
        )
        skips = []
        _subdirs, files = osutils.scan_directory(str(tmp_path), lambda *args: skips.append(args))
        assert [e.name for e, _ in files] == ["kept.mov"]
        assert skips == [(str(tmp_path / "gone.mov"), "vanished", False)]

    def test_without_a_callback_skips_are_silent(self, tmp_path, monkeypatch):
        monkeypatch.setattr(os, "scandir", lambda d: (_ for _ in ()).throw(PermissionError(13, "denied", d)))
        assert osutils.scan_directory(str(tmp_path)) == ([], [])


class TestWalkTree:
    """
    The one traversal the three walkers share: what it prunes, where it stops,
    how it reports, and that its ordered view is the suite's sort order.
    """

    @staticmethod
    def _tree(tmp_path):
        for rel in ("b.mov", "Alpha/a2.mov", "Alpha/a10.mov", "Alpha/sub/deep.mov", "beta/x.mov", ".hidden/h.mov"):
            (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / rel).write_bytes(b"x")
        (tmp_path / "empty").mkdir()

    def test_collects_files_and_directories_with_stats(self, tmp_path):
        self._tree(tmp_path)
        tree = osutils.walk_tree(str(tmp_path), skip=lambda *_: False)
        assert tree.rel == ""
        assert tree.stat is not None
        by_rel = {node.rel: node for node in tree.walk()}
        assert set(by_rel) == {"", "Alpha", "Alpha/sub", "beta", ".hidden", "empty"}
        assert (by_rel["empty"].files, by_rel["empty"].subdirs) == ([], [])
        assert [(rel, st.st_size) for _abs, rel, st in by_rel["Alpha/sub"].files] == [("Alpha/sub/deep.mov", 1)]
        assert by_rel["Alpha"].stat is not None

    def test_skip_sees_rel_and_kind_and_prunes_directories(self, tmp_path):
        self._tree(tmp_path)
        asked = []

        def skip(abs_path, rel, is_dir):
            asked.append((rel, is_dir))
            return rel == "Alpha" or rel.endswith("b.mov")

        tree = osutils.walk_tree(str(tmp_path), skip=skip)
        rels = {rel for _abs, rel, _st in tree.ordered_files()}
        assert rels == {"beta/x.mov", ".hidden/h.mov"}
        assert {("Alpha", True), ("b.mov", False)} <= set(asked)
        assert not any(rel.startswith("Alpha/") for rel, _ in asked), "a skipped directory is not entered"

    def test_stop_at_returns_the_node_unentered(self, tmp_path):
        self._tree(tmp_path)
        tree = osutils.walk_tree(str(tmp_path), skip=lambda *_: False, stop_at={str(tmp_path / "Alpha")})
        alpha = next(node for node in tree.walk() if node.rel == "Alpha")
        assert alpha.stopped
        assert (alpha.files, alpha.subdirs) == ([], [])
        assert "Alpha/a2.mov" not in {rel for _abs, rel, _st in tree.ordered_files()}

    def test_ordered_files_is_the_sort_key_order(self, tmp_path):
        self._tree(tmp_path)
        tree = osutils.walk_tree(str(tmp_path), skip=lambda *_: False)
        rels = [rel for _abs, rel, _st in tree.ordered_files()]
        assert rels == sorted(rels, key=sort_key)
        assert rels[:3] == [".hidden/h.mov", "Alpha/sub/deep.mov", "Alpha/a2.mov"], "subtree ahead of own files"

    def test_reports_relative_paths_and_dot_for_an_unreadable_root(self, tmp_path, monkeypatch):
        self._tree(tmp_path)
        real_scandir = os.scandir

        def scandir(path):
            if path.endswith("beta"):
                raise PermissionError(13, "Permission denied", path)
            return real_scandir(path)

        monkeypatch.setattr(os, "scandir", scandir)
        skips = []
        osutils.walk_tree(str(tmp_path), skip=lambda *_: False, on_skip=lambda *args: skips.append(args))
        assert skips == [("beta", "Permission denied", True)]

        monkeypatch.setattr(os, "scandir", lambda p: (_ for _ in ()).throw(PermissionError(13, "denied", p)))
        skips.clear()
        osutils.walk_tree(str(tmp_path), skip=lambda *_: False, on_skip=lambda *args: skips.append(args))
        assert skips == [(".", "denied", True)]

    def test_is_iterative(self, tmp_path, monkeypatch):
        """
        A chain deeper than Python's recursion limit (simulated: real paths that
        long exceed the OS limit) walks without a RecursionError.
        """
        depth = sys.getrecursionlimit() + 200
        real_stat = os.stat(tmp_path)

        class _Entry:
            def __init__(self, parent, name):
                self.name, self.path = name, os.path.join(parent, name)

            def is_dir(self, follow_symlinks=True):
                return self.name.startswith("d")

            def is_file(self, follow_symlinks=True):
                return not self.is_dir()

            def stat(self, follow_symlinks=True):
                return real_stat

        def scandir(path):
            level = path.count(os.sep) - str(tmp_path).count(os.sep)
            return [_Entry(path, f"d{level}")] if level < depth else [_Entry(path, "leaf.mov")]

        monkeypatch.setattr(os, "scandir", scandir)
        tree = osutils.walk_tree(str(tmp_path), skip=lambda *_: False)
        assert sum(1 for _ in tree.walk()) == depth + 1
        assert next(rel for _abs, rel, _st in tree.ordered_files()).endswith("leaf.mov")


class TestResolveOnDisk:
    """
    Unit tests for osutils.resolve_on_disk against a simulated
    normalization-sensitive filesystem.

    The host filesystem on dev machines (APFS) is normalization-*insensitive*
    and cannot host coexisting NFC + NFD entries, so the sensitive-FS behaviour
    - the entire reason the resolver exists - must be exercised with patched
    lexists/scandir rather than real files.
    """

    _BASE = os.path.join(os.sep, "vol")
    # Computed (not literal) so the distinct byte sequences survive any
    # source-file Unicode normalization: same NFC key, different on-disk forms.
    _NFC = unicodedata.normalize("NFC", "rosé")  # precomposed é (U+00E9)
    _NFD = unicodedata.normalize("NFD", "rosé")  # decomposed e + combining acute (U+0301)

    def _patch(self, monkeypatch, existing):
        lexists, scandir = _sensitive_fs(set(existing))
        monkeypatch.setattr(os.path, "lexists", lexists)
        monkeypatch.setattr(os, "scandir", scandir)

    def test_fast_path_literal_hit_does_not_scandir(self, monkeypatch):
        """When the literal path exists, resolution returns it without scanning
        - the common case, and the only correct choice when forms coexist."""
        nfc_file = os.path.join(self._BASE, self._NFC, "text.txt")
        existing = {self._BASE, os.path.join(self._BASE, self._NFC), nfc_file}
        lexists, real_scandir = _sensitive_fs(existing)
        calls: list[str] = []
        monkeypatch.setattr(os.path, "lexists", lexists)
        monkeypatch.setattr(os, "scandir", lambda d: calls.append(d) or real_scandir(d))

        result = osutils.resolve_on_disk(self._BASE, os.path.join(self._NFC, "text.txt"), {})
        assert result == nfc_file
        assert calls == []  # never scanned

    def test_scenario3_nfc_query_resolves_to_nfd_on_disk(self, monkeypatch):
        """
        Scenario 3: NFC manifest path, NFD name on a sensitive filesystem. The
        literal NFC lookup misses; the NFC-keyed index resolves the real NFD
        entry.
        """
        nfd_file = os.path.join(self._BASE, self._NFD, "text.txt")
        self._patch(
            monkeypatch,
            {self._BASE, os.path.join(self._BASE, self._NFD), nfd_file},
        )
        result = osutils.resolve_on_disk(self._BASE, os.path.join(self._NFC, "text.txt"), {})
        assert result == nfd_file

    def test_scenario2_coexisting_forms_resolve_distinctly(self, monkeypatch):
        """
        Scenario 2: NFC and NFD rosé/ both exist (sensitive FS). Each query
        resolves to its own distinct directory via the literal fast path - the
        two forms never collapse onto one.
        """
        nfc_file = os.path.join(self._BASE, self._NFC, "text.txt")
        nfd_file = os.path.join(self._BASE, self._NFD, "text.txt")
        self._patch(
            monkeypatch,
            {
                self._BASE,
                os.path.join(self._BASE, self._NFC),
                nfc_file,
                os.path.join(self._BASE, self._NFD),
                nfd_file,
            },
        )
        assert osutils.resolve_on_disk(self._BASE, os.path.join(self._NFC, "text.txt"), {}) == nfc_file
        assert osutils.resolve_on_disk(self._BASE, os.path.join(self._NFD, "text.txt"), {}) == nfd_file

    def test_intermediate_directory_normalization_mismatch(self, monkeypatch):
        """
        Normalization can differ on a non-leaf component: an ASCII parent, an
        NFD middle directory on disk addressed by an NFC manifest path, then an
        ASCII leaf. The resolver must reconcile the middle component.
        """
        real_file = os.path.join(self._BASE, "sub", self._NFD, "text.txt")
        self._patch(
            monkeypatch,
            {
                self._BASE,
                os.path.join(self._BASE, "sub"),
                os.path.join(self._BASE, "sub", self._NFD),
                real_file,
            },
        )
        result = osutils.resolve_on_disk(self._BASE, os.path.join("sub", self._NFC, "text.txt"), {})
        assert result == real_file

    def test_genuinely_missing_returns_none(self, monkeypatch):
        """A name that matches in no normalization form resolves to None."""
        self._patch(monkeypatch, {self._BASE, os.path.join(self._BASE, "other.txt")})
        assert osutils.resolve_on_disk(self._BASE, "ghost.txt", {}) is None

    def test_unreadable_directory_returns_none(self, monkeypatch):
        """
        When an intermediate component is not a scannable directory, scandir
        raises OSError and resolution returns None (treated as missing).
        """
        # 'sub' exists as a leaf (file), so scandir(base/sub) raises OSError.
        self._patch(monkeypatch, {self._BASE, os.path.join(self._BASE, "sub")})
        assert osutils.resolve_on_disk(self._BASE, os.path.join("sub", "child.txt"), {}) is None

    def test_empty_and_curdir_components_are_skipped(self, monkeypatch):
        """
        Leading './' and doubled separators yield empty / os.curdir path
        components, which must be skipped without affecting resolution.
        """
        leaf = os.path.join(self._BASE, "text.txt")
        self._patch(monkeypatch, {self._BASE, leaf})
        # rel_path like "./text.txt" → split gives [os.curdir, "text.txt"].
        rel = os.curdir + os.sep + "text.txt"
        assert osutils.resolve_on_disk(self._BASE, rel, {}) == leaf

    def test_dir_index_caches_scandir_per_directory(self, monkeypatch):
        """
        Two files in the same NFD directory, addressed via NFC, must scan that
        directory only once (cached in dir_index across resolutions).
        """
        f1 = os.path.join(self._BASE, self._NFD, "a.txt")
        f2 = os.path.join(self._BASE, self._NFD, "b.txt")
        existing = {self._BASE, os.path.join(self._BASE, self._NFD), f1, f2}
        lexists, real_scandir = _sensitive_fs(existing)
        calls: list[str] = []
        monkeypatch.setattr(os.path, "lexists", lexists)
        monkeypatch.setattr(os, "scandir", lambda d: calls.append(d) or real_scandir(d))

        index: dict[str, dict[str, str | None]] = {}
        r1 = osutils.resolve_on_disk(self._BASE, os.path.join(self._NFC, "a.txt"), index)
        r2 = osutils.resolve_on_disk(self._BASE, os.path.join(self._NFC, "b.txt"), index)
        assert r1 == f1
        assert r2 == f2
        assert calls == [self._BASE]  # scanned once; leaves hit the literal fast path

    def test_ambiguous_coexisting_equivalents_refuse_fallback(self, monkeypatch):
        """
        Two coexisting entries share one NFC identity - A+overring (U+00C5) and
        the Angstrom sign (U+212B), both NFC-normalizing to U+00C5. A third
        spelling of that identity must resolve to None: either pick would be a
        guess, and reporting the queried byte form as missing is a plain fact.
        Each coexisting form still resolves to itself via the literal path.
        """
        nfd_name = "A\u030a.txt"  # A + combining ring
        angstrom_name = "\u212b.txt"  # angstrom singleton
        nfc_query = "\u00c5.txt"  # precomposed Å - on disk in no form
        nfd_file = os.path.join(self._BASE, nfd_name)
        angstrom_file = os.path.join(self._BASE, angstrom_name)
        self._patch(monkeypatch, {self._BASE, nfd_file, angstrom_file})

        assert osutils.resolve_on_disk(self._BASE, nfc_query, {}) is None
        assert osutils.resolve_on_disk(self._BASE, nfd_name, {}) == nfd_file
        assert osutils.resolve_on_disk(self._BASE, angstrom_name, {}) == angstrom_file

    def test_allow_fallback_false_restricts_to_literal_bytes(self, monkeypatch):
        """
        allow_fallback=False (the record side of the lookup is ambiguous - two
        manifest records sharing one identity) must skip the equivalence scan
        entirely and miss, while the default still resolves the same query.
        """
        nfd_file = os.path.join(self._BASE, self._NFD, "text.txt")
        self._patch(monkeypatch, {self._BASE, os.path.join(self._BASE, self._NFD), nfd_file})
        rel = os.path.join(self._NFC, "text.txt")

        assert osutils.resolve_on_disk(self._BASE, rel, {}, allow_fallback=False) is None
        assert osutils.resolve_on_disk(self._BASE, rel, {}) == nfd_file


class TestSealContext:
    """
    seal_context gathers the OS/volume facts a seal records for name-form
    provenance. Platform probes are best effort - assertions here stay to
    what must hold on any supported host, plus unit tests of the macOS
    mount-table parse against canned output.
    """

    def test_host_facts_present_and_lowercase_filesystem(self, tmp_path):
        context = osutils.seal_context(str(tmp_path))
        assert context.get("os")
        assert context.get("kernel")
        # The filesystem probe works on every platform we ship for; the field
        # is normalized to lowercase (statfs and Windows disagree on casing).
        assert context.get("filesystem")
        assert context["filesystem"] == context["filesystem"].lower()

    def test_unresolvable_path_still_reports_host(self):
        context = osutils.seal_context(os.path.join(os.sep, "definitely", "not", "a", "path"))
        assert context.get("os")
        assert context.get("kernel")
        assert "filesystem" not in context

    def test_fskit_mount_detected_from_mount_table(self, monkeypatch):
        table = (
            "/dev/disk3s5 on /System/Volumes/Data (apfs, local, journaled, nobrowse)\n"
            "/dev/disk6s1 on /Volumes/CARD (exfat, local, nodev, nosuid, noatime, fskit, mounted by user)\n"
        )
        monkeypatch.setattr(osutils, "_mount_table", lambda: table)
        assert osutils._is_fskit_mount("/Volumes/CARD") is True
        assert osutils._is_fskit_mount("/System/Volumes/Data") is False
        assert osutils._is_fskit_mount("/Volumes/ELSEWHERE") is False

    def test_fskit_flag_requires_exact_option_not_substring(self, monkeypatch):
        """A volume named like the flag must not trip the option match."""
        table = "/dev/disk9s1 on /Volumes/X (exfat, local, fskitten, mounted by user)\n"
        monkeypatch.setattr(osutils, "_mount_table", lambda: table)
        assert osutils._is_fskit_mount("/Volumes/X") is False

    # /proc/self/mounts as the kernel writes it: mount order, octal escapes.
    _LINUX_MOUNTS = (
        "/dev/sda2 / ext4 rw,relatime 0 0\n"
        "tmpfs /run tmpfs rw,nosuid 0 0\n"
        "systemd-1 /mnt/media autofs rw,relatime,fd=42,timeout=0,direct 0 0\n"
        "//nas/media /mnt/media cifs rw,relatime,vers=3.1.1 0 0\n"
        "/dev/sdb1 /run/media/dit/CARD\\040#1 exfat rw,nosuid,nodev 0 0\n"
        "/dev/sdc1 /mnt/back\\134slash ntfs3 rw 0 0\n"
        "/dev/sdd1 /mnt/two\\012lines\\011tabbed xfs rw 0 0\n"
        "truncated-line\n"
    )

    @pytest.mark.parametrize(
        ("path", "expected"),
        [
            ("/home/dit/shoot", ("ext4", "/")),
            ("/run/user/1000", ("tmpfs", "/run")),  # the longest mount point holding the path
            ("/mnt/media", ("cifs", "/mnt/media")),  # an automount: its autofs trigger lies under what it mounted
            ("/mnt/media/day1/A001", ("cifs", "/mnt/media")),
            ("/mnt/mediaserver/day1", ("ext4", "/")),  # a sibling whose name only starts alike
            ("/run/media/dit/CARD #1/A001", ("exfat", "/run/media/dit/CARD #1")),  # whitespace comes escaped
            ("/mnt/back\\slash/clip.mov", ("ntfs3", "/mnt/back\\slash")),
            ("/mnt/two\nlines\ttabbed/clip.mov", ("xfs", "/mnt/two\nlines\ttabbed")),
        ],
    )
    def test_linux_filesystem_is_the_mount_serving_the_path(self, monkeypatch, path, expected):
        monkeypatch.setattr(osutils, "_linux_mount_table", lambda: self._LINUX_MOUNTS)
        monkeypatch.setattr(osutils.os.path, "realpath", lambda p, **_: p)
        assert osutils._proc_mounts_linux(path) == expected


class TestCollidingIdentityGroups:
    """
    colliding_identity_groups - the seal-time guard's core: names one NFC
    identity cannot tell apart must group together; everything else must not.
    Names are built from explicit escapes: a source-file literal's byte form is
    whatever the editor emitted, which is exactly the bug class under test.
    """

    _NFC = "ros\u00e9.txt"
    _NFD = "rose\u0301.txt"

    def test_equivalent_forms_group(self):
        groups = osutils.colliding_identity_groups([self._NFC, "plain.txt", self._NFD])
        assert groups == [[self._NFC, self._NFD]]

    def test_three_equivalent_spellings_one_group(self):
        """
        Precomposed Å, decomposed A+ring, and the U+212B singleton all share the
        identity U+00C5 - one group of three.
        """
        forms = ["\u00c5.txt", "A\u030a.txt", "\u212b.txt"]
        assert osutils.colliding_identity_groups(forms) == [forms]

    def test_byte_identical_duplicates_group(self):
        """
        A damaged exFAT directory can list one name twice - the same bytes twice
        is a collision too (one entry's data is unreachable).
        """
        assert osutils.colliding_identity_groups(["x.txt", "x.txt"]) == [["x.txt", "x.txt"]]

    def test_distinct_names_no_groups(self):
        assert osutils.colliding_identity_groups(["a.txt", "b.txt", self._NFC]) == []

    def test_collision_in_directory_component_groups_full_paths(self):
        """
        The identity is the whole relative path - equivalent directory spellings
        with the same leaf collide as full paths.
        """
        p1 = "ros\u00e9/clip.mov"
        p2 = "rose\u0301/clip.mov"
        assert osutils.colliding_identity_groups([p1, p2, "ros\u00e9/other.mov"]) == [[p1, p2]]


class TestUnrecordableNames:
    """
    What an MHL cannot record, and how it is shown instead. A manifest is XML
    1.0 in UTF-8 (spec 6.1, 6.2); a POSIX filename is bytes, and one that is not
    UTF-8 reaches Python with each such byte as a lone surrogate (PEP 383) -
    written here as its escape, so the cases run whatever names the host
    filesystem takes.
    """

    @pytest.mark.parametrize(
        ("text", "reason"),
        [
            ("ros\u00e9.mov", None),
            (" tab\there, new\nline, return\r.mov ", None),  # the whitespace XML carries
            ("ros\udce9.mov", "not valid UTF-8"),  # b"ros\xe9.mov", Latin-1
            ("clip\x01.mov", "control character"),
            ("clip\ufffe.mov", "not a character XML allows"),
            ("ros\udce9\x01.mov", "not valid UTF-8"),
        ],
    )
    def test_reason_a_text_cannot_be_recorded(self, monkeypatch, text, reason):
        monkeypatch.setattr(osutils.sys, "getfilesystemencoding", lambda: "utf-8")
        assert osutils.unrecordable(text) == reason

    def test_names_are_listed_once_as_the_path_down_to_them(self):
        """A directory so named is one entry, not one per file beneath it; byte order."""
        rels = ["A/ok.mov", "b\x01.mov", "B\x02/x.mov", "B\x02/y.mov", "B\x02/z\x03.mov"]
        assert osutils.unrecordable_names(rels) == ["B\x02", "B\x02/z\x03.mov", "b\x01.mov"]

    def test_refusal_shows_each_name_as_bytes_with_its_reason(self):
        message, hint = osutils.unrecordable_names_refusal(["Clips/a\x01.mov", "b\ufffe"])
        assert message == [
            "2 names cannot be recorded in an MHL:",
            "    b'Clips/a\\x01.mov'  (control character)",
            "    b'b\\xef\\xbf\\xbe'  (not a character XML allows)",
        ]
        assert hint == "Rename them, or exclude them with -e, and retry."
        message, hint = osutils.unrecordable_names_refusal(["a\x01.mov"])
        assert message[0] == "1 name cannot be recorded in an MHL:"
        assert hint == "Rename it, or exclude it with -e, and retry."
        if os.name != "nt":  # a POSIX name is bytes: the ones on disk are what is shown
            message, _ = osutils.unrecordable_names_refusal(["Clips/ros\udce9.mov"])
            assert message[1] == "    b'Clips/ros\\xe9.mov'  (not valid UTF-8)"

    def test_printed_line_takes_its_control_characters_escaped(self):
        """C0 with tab and the line breaks, DEL and C1; nothing else, and the backslash stays."""
        controls = "".join(map(chr, [*range(0x20), *range(0x7F, 0xA0)]))
        escaped = osutils.escape_control(controls)
        assert escaped == "".join(f"\\x{ord(ch):02x}" for ch in controls)
        assert osutils.escape_control(escaped) == escaped
        plain = "ros\u00e9 \\x0a ~\u00a0\u2028\u2029\u202e"
        assert osutils.escape_control(plain) == plain

    def test_free_text_takes_the_unrecordable_escaped(self):
        text = "excluded: ros\udce9*, a\x01b, c\ufffe;\n\tros\u00e9 kept"
        assert osutils.escape_unrecordable(text) == "excluded: ros\\xe9*, a\\x01b, c\\ufffe;\n\tros\u00e9 kept"

    def test_streams_write_what_they_cannot_encode_escaped(self):
        line = "ros\udce9 ros\u00e9 \U0001f3ac"
        assert line.encode("utf-8", osutils.UNENCODABLE) == b"ros\\xe9 ros\xc3\xa9 \xf0\x9f\x8e\xac"
        assert line.encode("ascii", osutils.UNENCODABLE) == b"ros\\xe9 ros\\xe9 \\U0001f3ac"
        with pytest.raises(UnicodeDecodeError):  # an encoder's handler: decoding errors are not its to settle
            b"\xe9".decode("utf-8", osutils.UNENCODABLE)


class TestDurableWrites:
    """
    replace_file / stage_replacement - how a file with previous content is
    rewritten: synced beside the target, then renamed over it.
    """

    def test_failed_sync_keeps_the_previous_content_and_no_temp(self, tmp_path, monkeypatch):
        target = tmp_path / "ascmhl_chain.xml"
        target.write_bytes(b"previous")

        def eio(_fd):
            raise OSError(errno.EIO, "Input/output error")

        monkeypatch.setattr(os, "fsync", eio)
        with pytest.raises(OSError, match="Input/output error"):
            osutils.replace_file(target, b"next")
        assert target.read_bytes() == b"previous"
        assert [p.name for p in tmp_path.iterdir()] == ["ascmhl_chain.xml"]

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
    def test_replacement_keeps_the_mode_and_a_new_file_gets_the_umask_default(self, tmp_path):
        """
        An existing file keeps its permission bits; a new one gets what a plain
        open would give it.
        """
        existing = tmp_path / "kept.xml"
        existing.write_bytes(b"old")
        existing.chmod(0o640)
        osutils.replace_file(existing, b"new")
        assert (existing.read_bytes(), existing.stat().st_mode & 0o777) == (b"new", 0o640)

        plain = tmp_path / "plain"
        plain.write_bytes(b"")  # the mode a plain open gives under this umask
        created = tmp_path / "created.xml"
        osutils.replace_file(created, b"new")
        assert created.stat().st_mode & 0o777 == plain.stat().st_mode & 0o777
