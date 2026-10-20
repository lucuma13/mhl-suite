"""
The OS-junk ignore list (mhl_suite.ignorelist).

is_os_junk classifies a bare filename as OS-generated metadata (skipped during
seal) or real user content (sealed). Its use by the seal walker is covered in
test_classic_seal; here we pin the classification itself.
"""

import pathspec
import pytest
from pathspec.patterns.gitignore.spec import GitIgnoreSpecPattern

from mhl_suite import ignorelist


class TestIsOsJunk:
    """Only OS-generated metadata is junk; hidden user files/dirs are not."""

    @pytest.mark.parametrize(
        ("name", "is_junk"),
        [
            # Exact names (case-insensitive)
            (".DS_Store", True),
            (".ds_store", False),  # case-sensitive: only the OS's exact casing matches
            (".Spotlight-V100", True),
            (".Trashes", True),
            (".fseventsd", True),
            ("Thumbs.db", True),
            (".localized", True),
            (".AppleDouble", True),
            (".LSOverride", True),
            (".DocumentRevisions-V100", True),
            (".TemporaryItems", True),
            (".VolumeIcon.icns", True),
            (".com.apple.timemachine.donotpresent", True),
            (".com.apple.timemachine.supported", True),
            (".PKInstallSandboxManager", True),
            (".PKInstallSandboxManager-SystemSoftware", True),
            (".hotfiles.btree", True),
            (".vol", True),
            (".file", True),
            ("lost+found", True),
            # Trailing-carriage-return names (real bytes in the on-disk name)
            ("Icon\r", True),
            (".HFS+ Private Directory Data\r", True),
            # Prefix matches
            ("._MyClip.mov", True),  # macOS AppleDouble resource fork
            ("._", True),  # bare '._' still matches the fork prefix
            (".disk_label", True),
            (".disk_label_2x", True),
            # NOT junk - hidden user content is sealed
            (".hidden.bin", False),
            (".git", False),  # hidden user dir - descended
            (".env", False),
            ("clip.mxf", False),
            ("Icon", False),  # plain 'Icon' (no CR) is a real file, not the marker
            ("lost+found2", False),  # exact match only
        ],
    )
    def test_is_os_junk(self, name, is_junk):
        assert ignorelist.is_os_junk(name) is is_junk


class TestOsJunkPatterns:
    """
    The same list as gitignore patterns (what a fresh ASC MHL history records)
    must classify exactly as is_os_junk does, at any depth.
    """

    spec = pathspec.PathSpec.from_lines(GitIgnoreSpecPattern, ignorelist.OS_JUNK_PATTERNS)

    @pytest.mark.parametrize("name", [*sorted(ignorelist.OS_JUNK_NAMES), "._MyClip.mov", ".disk_label_2x"])
    def test_every_junk_name_matches_at_any_depth(self, name):
        assert self.spec.match_file(name)
        assert self.spec.match_file(f"Clips/Day01/{name}")

    @pytest.mark.parametrize("name", ["Icon", "lost+found2", ".hidden.bin", "x._y", "clip.mxf", "ICONS"])
    def test_user_content_does_not_match(self, name):
        assert not self.spec.match_file(name)

    def test_trailing_cr_names_are_bracketed(self):
        # gitignore strips unescaped trailing whitespace, so a bare 'Icon\r'
        # would ignore a real file named 'Icon' instead of the Finder marker.
        assert "Icon[\r]" in ignorelist.OS_JUNK_PATTERNS
        assert not any(p.endswith("\r") for p in ignorelist.OS_JUNK_PATTERNS)
