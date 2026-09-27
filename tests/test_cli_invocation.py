"""
How `mhl` is invoked, whatever the verb: the top-level parser, the
bare-invocation rule and the -h/-a slip hint.
"""

from importlib.metadata import metadata

import pytest

from mhl_suite import __version__

from .helpers import make_tree, seal_helper


def make_card(tmp_path):
    card = tmp_path / "card"
    make_tree(card, {"a.txt": b"x"})
    return card


class TestParser:
    """The top-level parser (build_parser)."""

    def test_version_flag(self, mhl):
        rc, out, _ = mhl(["--version"])
        assert (rc, out) == (0, f"{__version__}\n")

    def test_help_is_long_only(self, mhl):
        rc, out, _ = mhl(["--help"])
        assert rc == 0
        assert metadata("mhl-suite")["Summary"] in out
        assert "seal" in out  # the verb list
        rc, _, err = mhl(["-h"])
        assert rc == 2
        assert "Did you mean" not in err


class TestBareDispatch:
    """
    The bare-invocation rule (dispatch_bare_argument): a bare .mhl is
    verified; a bare directory is refused.
    """

    def test_leading_global_flag_is_transparent(self, mhl, tmp_path):
        """`mhl -v <file>.mhl` dispatches like `mhl <file>.mhl -v`."""
        manifest = seal_helper(mhl, make_card(tmp_path))
        rc, out, _ = mhl(["-v", manifest])
        assert rc == 0
        assert "[OK] a.txt" in out

    def test_bare_file_that_is_no_manifest_is_invalid_choice(self, mhl, tmp_path):
        """
        Only a directory or a .mhl is inferred; anything else reaches argparse
        as an unknown verb.
        """
        plain = tmp_path / "plain_text_file.txt"
        plain.write_text("data")
        rc, _, err = mhl([plain])
        assert rc == 2
        assert "invalid choice" in err

    @pytest.mark.parametrize("verb", ["seal", "generate"])
    def test_explicit_verb_is_not_intercepted(self, mhl, tmp_path, verb):
        """
        A recognised verb first is passed through untouched: a directory after
        it is the verb's argument, not a bare directory to refuse.
        """
        card = make_card(tmp_path)
        rc, _, err = mhl([verb, "-v", card])
        assert (rc, err) == (0, "")
        assert list(card.rglob("*.mhl"))


class TestAlgorithmHelpHint:
    """
    `verb -h <algo>` might slip for `verb -a <algo>` ('-h' for "hash"); there is
    no -h, so the usage error points at -a.
    """

    @pytest.mark.parametrize("verb", ["seal", "generate", "verify"])
    def test_hint_points_to_algorithm_flag(self, mhl, tmp_path, verb):
        rc, out, err = mhl([verb, "-h", "md5", tmp_path])
        assert (rc, out) == (2, "")
        assert "unrecognized argument: -h; did you mean '-a md5' (-a / --algorithm)?" in err
        assert not list(tmp_path.rglob("*.mhl"))

    def test_help_after_a_verb_gets_no_hint(self, mhl):
        rc, _, err = mhl(["seal", "--help", "md5"])
        assert rc == 0
        assert "did you mean" not in err

    def test_verb_without_dash_a_gets_no_hint(self, mhl):
        """
        A name after -h only means -a where -a exists; xsd takes none.
        """
        rc, _, err = mhl(["xsd", "-h", "md5"])
        assert rc == 2
        assert "did you mean" not in err
