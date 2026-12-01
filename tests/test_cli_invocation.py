"""
How `mhl` is invoked, whatever the verb: the top-level parser, the dialect
default and the -h/-a slip hint.
"""

import errno
import io
import os
import re
import signal
import sys
from importlib.metadata import metadata

import pytest

from mhl_suite import __version__, ascmhl_history
from mhl_suite import hashing as core_hashing
from mhl_suite.cli import toolkit
from mhl_suite.testing import seal_helper
from tests.helpers import make_tree, odd_name, unlistable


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
    the shell's 128+n status and the tree left as it was. A reader of the output
    that stops early ends the run the same way, without the line.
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

    @pytest.mark.skipif(os.name == "nt", reason="Windows has no SIGPIPE")
    @pytest.mark.parametrize("verb", [["generate"], ["generate", "classic"], ["verify"]])
    def test_a_reader_that_stops_early_ends_the_run_without_a_word(self, mhl, mhl_process, tmp_path, verb):
        """
        `mhl verify -v card | head`: no signal lands, the write fails - at the
        first line when the streams are unbuffered, else when the buffer is
        flushed, at the latest as the run ends.
        """
        card = make_card(tmp_path)
        if verb == ["verify"]:
            seal_helper(mhl, card)
        before = sorted(card.rglob("*"))
        run = mhl_process([*verb, "-v", card], env={"PYTHONUNBUFFERED": "1"}, reader_gone=True)
        assert (run.returncode, run.stderr) == (141, b"")
        assert sorted(card.rglob("*")) == before
        run = mhl_process([*verb, "-v", card], reader_gone=True)
        assert (run.returncode, run.stderr) == (141, b"")

    def test_a_broken_pipe_that_is_not_the_output_keeps_its_traceback(self):
        with pytest.raises(BrokenPipeError), toolkit.quiet_broken_pipe():
            raise BrokenPipeError(errno.EPIPE, "Broken pipe")

    @pytest.mark.parametrize(
        "error", [OSError(errno.ENOSPC, "No space left on device"), BrokenPipeError()], ids=["full disk", "pipe"]
    )
    def test_any_other_output_failure_is_left_to_the_interpreter(self, monkeypatch, error):
        """
        A full disk under a redirected stdout, or a pipe whose reader cannot be
        told to have gone, is reported as the run exits, as it always was.
        """

        class Unwritable:
            def flush(self):
                raise error

            def fileno(self):
                raise io.UnsupportedOperation

        monkeypatch.setattr(sys, "stdout", Unwritable())
        with toolkit.quiet_broken_pipe():
            pass


class TestUnreadableHistory:
    @pytest.mark.parametrize("verb", ["generate", "flatten", "rename", "refactor", "verify", "diff"])
    def test_a_history_file_that_cannot_be_read_is_named(self, mhl, tmp_path, monkeypatch, verb):
        """A read that fails midway names no file; the line does."""
        card = tmp_path / "card"
        make_tree(card, {"a.mov": b"aa"})
        assert mhl(["generate", card])[0] == 0
        before = sorted(tmp_path.rglob("*"))

        def fails(_source):
            raise OSError(errno.EIO, "Input/output error")

        monkeypatch.setattr(ascmhl_history, "_chain_entries", fails)
        argv = {
            "flatten": [card, tmp_path / "out"],
            "rename": [card / "a.mov", card / "b.mov"],
            "refactor": ["classic", card],
        }.get(verb, [card])
        rc, out, err = mhl([verb, *argv])

        status = {"verify": f"🚨 ASC MHL verification error: {card}\n", "diff": f"🚨 Cannot diff: {card}\n"}
        chain = card / "ascmhl" / "ascmhl_chain.xml"
        assert (rc, out) == (1, "")
        assert err.startswith(f"{status.get(verb, 'Error: ')}'{chain}' cannot be read: Input/output error\n")
        assert sorted(tmp_path.rglob("*")) == before


class TestUnreadableDirectory:
    """
    A directory the search for MHLs cannot list is reported where its MHLs
    would have come, by verify, diff and xsd alike: exit 1, the pass going on.
    """

    @pytest.fixture
    def shoot(self, mhl, tmp_path, monkeypatch):
        """Two cards, the second one not to be listed."""
        shoot = tmp_path / "shoot"
        make_tree(shoot, {"A001/a.mov": b"aa", "A002/a.mov": b"aa"})
        assert mhl(["generate", shoot / "A001"])[0] == 0
        unlistable(monkeypatch, shoot / "A002")
        return shoot

    @pytest.mark.parametrize(
        ("verb", "others", "code", "closing"),
        [
            ("verify", "", 1, "Some"),
            ("verify", "changed", 11, "Verification failed for some of the MHL files, and some"),
            ("diff", "", 1, "Some"),
            ("diff", "changed", 13, "Differences found for some of the MHL files, and some"),
            ("diff", "stray", 1, "Some MHL files could not be diffed, and some"),
            ("diff", "changed stray", 13, "Differences found, some MHL files could not be diffed, and some"),
            ("xsd", "", 1, "Some"),
            ("xsd", "stray", 1, "Schema check failed for some of the MHL files, and some"),
        ],
    )
    def test_it_is_reported_and_the_pass_goes_on(self, mhl, shoot, verb, others, code, closing):
        if "changed" in others:
            (shoot / "A001" / "a.mov").write_bytes(b"aaaa")
        if "stray" in others:
            (shoot / "stray.mhl").write_bytes(b"<x/>")
        rc, out, err = mhl([verb, "-r", shoot])

        card = shoot / "A002"
        assert rc == code
        assert str(shoot / "A001") in out + err  # the other card had its turn
        assert f"🚨 Unreadable directory: {card}\n'{card}' cannot be read: Permission denied\n" in err
        assert err.endswith(f"❌ {closing} directories are unreadable. See details above.\n")

    @pytest.mark.parametrize("verb", ["verify", "diff", "xsd"])
    @pytest.mark.parametrize("unlisted", ["A001", "A001/ascmhl"])
    def test_the_named_directory_and_its_history_folder_count_too(self, mhl, shoot, monkeypatch, verb, unlisted):
        unlistable(monkeypatch, shoot / unlisted)
        options = ["--directory-hashes"] if verb == "verify" else []  # no notice about classic MHLs either
        rc, out, err = mhl([verb, *options, shoot / "A001"])
        assert (rc, out) == (1, "")
        assert err == (
            f"🚨 Unreadable directory: {shoot / unlisted}\n"
            f"'{shoot / unlisted}' cannot be read: Permission denied\n"
            "❌ Some directories are unreadable. See details above.\n"
        )

    @pytest.mark.parametrize("unlisted", ["A001", "A001/ascmhl"])
    def test_a_subset_run_at_it_ends_with_the_error(self, mhl, shoot, monkeypatch, unlisted):
        unlistable(monkeypatch, shoot / unlisted)
        rc, out, err = mhl(["verify", shoot / "A001", "--subset", shoot / "A001" / "a.mov"])
        assert (rc, out, err) == (1, "", f"Error: '{shoot / unlisted}' cannot be read: Permission denied\n")

    def test_a_pass_that_does_not_reach_it_says_nothing_of_it(self, mhl, shoot):
        rc, out, err = mhl(["verify", shoot])
        assert (rc, out) == (0, "")
        assert err == f"No MHL files directly under '{shoot}' (1 found below; use -r for recursive search)\n"

    def test_the_report_lists_it(self, mhl, shoot):
        assert mhl(["verify", "-r", "--report", shoot])[0] == 1
        log = next(shoot.glob("mhl_report_*.log")).read_text(encoding="utf-8")
        assert "❌ FAILED | 1 manifest | 1 file | 1 verified | 1 directory unreadable\n" in log
        assert f"🚨 unreadable directory: {shoot / 'A002'}\n   (Permission denied)\n" in log
        assert log.count("📄") == 1


class TestFileNameEncoding:
    """
    An MHL path is UTF-8 text (spec 6.2); a POSIX file name is bytes. The CLI
    reads names as UTF-8 whatever the locale - restarting the interpreter in
    UTF-8 Mode where it would decode them otherwise - and a name that is not
    UTF-8 at all is printed, and written to the report, with its bytes escaped.
    So are the control characters a name carries.
    """

    def test_names_are_recorded_as_utf8_whatever_the_locale(self, mhl, mhl_process, tmp_path):
        card = tmp_path / "card"
        make_tree(card, {"ros\u00e9.mov": b"aa"})
        # The C locale with UTF-8 Mode switched off: file names decode as ASCII.
        run = mhl_process(["generate", "classic", card], env={"LC_ALL": "C", "PYTHONUTF8": "0"})
        assert run.returncode == 0, run.stderr
        assert "ros\u00e9.mov".encode() in next(card.glob("*.mhl")).read_bytes()
        assert mhl(["verify", card])[0] == 0  # the manifest names the file on disk

    @pytest.mark.parametrize("dialect", ["asc", "classic"])
    def test_whitespace_in_a_name_is_kept_as_it_is(self, mhl, tmp_path, dialect):
        """
        A path keeps its whitespace: inside the name or at either end, line
        breaks included. U+0085, U+2028 and U+2029 are plain characters to XML,
        though str.splitlines breaks at them. So does the sealed directory's
        own name, which its MHLs are named after.
        """
        card = odd_name(tmp_path, " card\r\none\n", None)
        make_tree(card, {"a.mov": b"aa"})
        for odd in " \t\r\n\x85\u2028\u2029":
            odd_name(card, f"clip{odd}one.mov")
            odd_name(card, f"{odd}ends{odd}")
        assert mhl(["generate", dialect, "-a", "md5", card])[0] == 0  # md5: a digest either dialect records
        assert mhl(["verify", card])[0] == 0
        assert mhl(["rename", card / " ends ", card / "\rmoved\n"])[0] == 0
        assert mhl(["verify", card])[0] == 0
        other, source = ("classic", card) if dialect == "asc" else ("asc", next(card.glob("*.mhl")))
        assert mhl(["refactor", other, source])[0] == 0  # its disk check finds each name as recorded
        assert mhl(["verify", card])[0] == 21  # both read back: the other dialect's MHL is an unknown file

    @pytest.mark.parametrize("dialect", ["asc", "classic"])
    def test_control_characters_in_a_name_are_printed_escaped(self, mhl, mhl_tty, live_bars, tmp_path, dialect):
        """
        A line break, a carriage return or an escape sequence in a name reaches
        neither the terminal nor the report as itself: no verb prints a line of
        a name's making, on a pipe or under the live bar.
        """
        forged = "\n[OK] forged.mov  md5: 0"
        shoot = odd_name(tmp_path, f"shoot{forged}", None)
        card = odd_name(shoot, "card\r\x7f", None)  # its MHLs are named after it
        make_tree(card, {"a.mov": b"aa"})
        kept = odd_name(card, f"kept\t\r\x85{forged}")
        printed, on_terminal = [], []

        def run(*argv, tty=False):
            code, out, err = (mhl_tty if tty else mhl)(list(argv))
            (on_terminal if tty else printed).append(out + err)
            return code

        assert run("generate", dialect, "-v", "-a", "md5", card) == 0
        odd_name(card, f"new\x01\x1b[2K{forged}")  # a name no MHL records: only ever printed
        assert run("verify", "-v", "--report", card) in (0, 21)
        report = next(card.glob("mhl_report_*.log")).read_text(encoding="utf-8")
        assert run("verify", "-v", card, tty=True) in (0, 21)
        assert run("diff", "-v", card) == 21
        assert run("xsd", "-r", shoot) == 0
        assert run("generate", dialect, card) == 2  # the sealers refuse it, by its bytes
        assert run("generate", dialect, "-v", "-a", "md5", "-e", "new*", card, tty=True) == 0
        assert run("rename", kept, card / f"moved{forged}") == 0
        if dialect == "asc":
            assert run("refactor", "classic", "-e", "new*", card) == 0
            assert run("flatten", "-v", card, shoot / "out") == 0
        else:
            assert run("refactor", "asc", min(card.glob("*.mhl"))) == 0
            assert run("refactor", "asc", min(card.glob("*.mhl")), "--root", shoot / "nope") == 2
        assert run("verify", shoot / f"nope{forged}") == 2  # argparse's usage error
        assert run("verify", card / "a.mov") == 2  # with its hint
        assert run("verify", card, "--nope\r\x1b[2K") == 2  # what argparse itself quotes
        assert run("verify", "--subset", card / f"nope{forged}") == 2
        assert run("verify", odd_name(shoot, f"bare{forged}", None)) == 0  # no MHL there

        for text in (*printed, report):
            assert not re.search("[\x00-\x09\x0b-\x1f\x7f-\x9f]", text), text  # a line's end is the only one left
        for text in (*printed, report, *on_terminal):
            # after an escaped line break, or one inside the bytes a refusal shows
            assert not re.search(r"(?<!\\x0a)(?<!\\n)\[OK\] forged", text), text
        for text in (printed[0], report, *on_terminal):
            assert "\\x0a[OK] forged" in text
        for text in on_terminal:  # rich writes control sequences of its own
            assert "\x1b[2K\n" not in text  # the unknown file's
            assert "\x7f" not in text
            assert "\x85" not in text
        labels = [bar._shown[0] for bar in live_bars]  # each names the card, or the MHL named after it
        assert all("card\\x0d\\x7f" in label for label in labels), labels

    def test_a_name_that_is_not_utf8_is_shown_with_its_bytes_escaped(self, mhl, mhl_process, tmp_path):
        card = tmp_path / "card"
        make_tree(card, {"a.mov": b"aa"})
        assert mhl(["generate", card])[0] == 0
        odd_name(card, "ros\udce9.mov")
        run = mhl_process(["verify", "-v", "--report", card])
        assert run.returncode == 21  # an unknown file: a warning
        assert b"[WARNING] unknown file: ros\\xe9.mov" in run.stdout + run.stderr
        report = next(card.glob("mhl_report_*.log")).read_text(encoding="utf-8")  # the report stays UTF-8
        assert "ros\\xe9.mov" in report

    @pytest.mark.skipif(os.name == "nt", reason="a Windows argument is UTF-16 text: no bytes that could fail to decode")
    def test_an_argument_that_is_not_utf8_is_named_with_its_bytes_escaped(self, mhl_process, tmp_path):
        """A name need not exist on any filesystem to arrive as an argument."""
        run = mhl_process(["verify", tmp_path / "ros\udce9.mov"])
        assert run.returncode == 2
        assert run.stderr.endswith(b"ros\\xe9.mov' not found\n")

    def test_mhls_beneath_a_directory_whose_name_is_not_utf8_are_read(self, mhl, tmp_path):
        """lxml labels what it parses with the file's path, as UTF-8 - which a POSIX path need not be."""
        shoot = odd_name(tmp_path, "ros\udce9", None)
        asc, classic = shoot / "asc", shoot / "classic"
        make_tree(asc, {"Clips/a.mov": b"aa"})
        make_tree(classic, {"Clips/a.mov": b"aa"})
        assert mhl(["generate", "asc", "-a", "md5", asc])[0] == 0  # md5: a digest either dialect records
        assert mhl(["generate", "classic", classic])[0] == 0
        for card in (asc, classic):
            for verb in ("verify", "diff", "xsd"):
                assert mhl([verb, card])[0] == 0, (verb, card.name)
        assert mhl(["flatten", asc, shoot / "lists"])[0] == 0
        packing_list = next((shoot / "lists").glob("*.mhl"))
        assert mhl(["refactor", "classic", packing_list, "--root", asc])[0] == 0  # reads the standalone manifest
        assert mhl(["refactor", "asc", next(classic.glob("*.mhl"))])[0] == 0  # reads the classic one
        assert mhl(["xsd", classic])[0] == 0
