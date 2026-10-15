"""
How `mhl` is invoked, whatever the verb: the top-level parser, the
bare-invocation rule, the dialect default and the -h/-a slip hint.
"""

import signal
from importlib.metadata import metadata

import pytest

from mhl_suite import __version__
from mhl_suite import hashing as core_hashing
from mhl_suite.testing import seal_helper
from tests.helpers import make_tree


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
        assert "generate" in out  # the verb list
        rc, _, err = mhl(["-h"])
        assert rc == 2
        assert "Did you mean" not in err

    def test_seal_is_not_a_verb(self, mhl, tmp_path):
        """2.0 folds seal into `generate classic`, with no alias."""
        card = make_card(tmp_path)
        rc, _, err = mhl(["seal", card])
        assert rc == 2
        assert "invalid choice: 'seal'" in err
        assert not list(card.rglob("*.mhl"))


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

    @pytest.mark.parametrize("verb", [["generate", "classic"], ["generate", "asc"], ["generate"]])
    def test_explicit_verb_is_not_intercepted(self, mhl, tmp_path, verb):
        """
        A recognised verb first is passed through untouched: a directory after
        it is the verb's argument, not a bare directory to refuse.
        """
        card = make_card(tmp_path)
        rc, _, err = mhl([*verb, "-v", card])
        assert (rc, err) == (0, "")
        assert list(card.rglob("*.mhl"))


class TestDialectDefault:
    """
    generate and refactor name the dialect they write, `asc` when none is given
    (default_dialect).
    """

    @pytest.mark.parametrize("argv", [["generate"], ["-v", "generate"], ["generate", "-v"]])
    def test_generate_without_a_dialect_writes_an_asc_history(self, mhl, tmp_path, argv):
        card = make_card(tmp_path)
        rc, _, err = mhl([*argv, card])
        assert (rc, err) == (0, "")
        assert (card / "ascmhl" / "ascmhl_chain.xml").is_file()
        assert not list(card.glob("*.mhl"))

    def test_only_the_first_argument_is_a_dialect(self, mhl, tmp_path, monkeypatch):
        """
        A directory named like a dialect is taken as a path when spelt as one;
        bare, it is the dialect.
        """
        make_tree(tmp_path / "classic", {"a.txt": b"x"})
        monkeypatch.chdir(tmp_path)
        rc, _, err = mhl(["generate", "classic"])
        assert rc == 2
        assert "the following arguments are required: path" in err
        rc, _, err = mhl(["generate", "./classic"])
        assert (rc, err) == (0, "")
        assert (tmp_path / "classic" / "ascmhl").is_dir()

    @pytest.mark.parametrize("verb", ["generate", "refactor"])
    def test_verb_help_lists_both_dialects(self, mhl, verb):
        rc, out, _ = mhl([verb, "--help"])
        assert rc == 0
        assert "{asc,classic}" in out
        assert "defaults to asc" in out


class TestAlgorithmHelpHint:
    """
    `verb -h <algo>` might slip for `verb -a <algo>` ('-h' for "hash"); there is
    no -h, so the usage error points at -a.
    """

    @pytest.mark.parametrize("verb", [["generate", "classic"], ["generate"], ["verify"]])
    def test_hint_points_to_algorithm_flag(self, mhl, tmp_path, verb):
        rc, out, err = mhl([*verb, "-h", "md5", tmp_path])
        assert (rc, out) == (2, "")
        assert "unrecognized argument: -h; did you mean '-a md5' (-a / --algorithm)?" in err
        assert not list(tmp_path.rglob("*.mhl"))

    def test_hint_follows_the_dialect(self, mhl, tmp_path):
        """xxh128 is an ASC MHL format only: a hint for asc, none for classic."""
        rc, _, err = mhl(["generate", "-h", "xxh128", tmp_path])
        assert (rc, "did you mean '-a xxh128'" in err) == (2, True)
        rc, _, err = mhl(["generate", "classic", "-h", "xxh128", tmp_path])
        assert (rc, "did you mean" in err) == (2, False)

    def test_help_after_a_verb_gets_no_hint(self, mhl):
        rc, _, err = mhl(["generate", "classic", "--help", "md5"])
        assert rc == 0
        assert "did you mean" not in err

    def test_verb_without_dash_a_gets_no_hint(self, mhl):
        """
        A name after -h only means -a where -a exists; xsd takes none.
        """
        rc, _, err = mhl(["xsd", "-h", "md5"])
        assert rc == 2
        assert "did you mean" not in err


class TestInterrupt:
    """
    A signal mid-run, whatever the verb was doing: one line on stderr naming it,
    the shell's 128+n status and the tree left as it was.
    """

    @pytest.fixture(autouse=True)
    def _default_disposition(self):
        # A runner may inherit an ignored SIGTERM, which `mhl` respects: start
        # from the terminal's default, restore afterwards.
        before = signal.getsignal(signal.SIGTERM)
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        yield
        signal.signal(signal.SIGTERM, before)

    @pytest.mark.parametrize(
        ("signum", "code", "word"), [(signal.SIGINT, 130, "interrupted"), (signal.SIGTERM, 143, "terminated")]
    )
    @pytest.mark.parametrize("verb", [["generate"], ["generate", "classic"], ["verify"]])
    def test_signal_mid_hash(self, mhl, mhl_tty, live_bars, tmp_path, monkeypatch, verb, signum, code, word):
        card = make_card(tmp_path)
        if verb == ["verify"]:
            seal_helper(mhl, card)
        before = sorted(card.rglob("*"))

        def signal_lands(*args, **kwargs):
            signal.raise_signal(signum)  # delivered to this thread, as a real one would be
            raise AssertionError("the handler did not unwind")

        # The sequential path hashes on the main thread, where the signal lands
        # in the read loop itself.
        monkeypatch.setattr(core_hashing, "get_hashes", signal_lands)
        rc, out, err = mhl_tty([*verb, card])  # under the live bar
        assert (rc, err) == (code, f"{word}\n")
        assert "Traceback" not in out
        assert sorted(card.rglob("*")) == before
        bar = live_bars[-1]
        assert bar.label.plain.endswith(f" {word}")
        assert bar._bar.finished_style == "red"
