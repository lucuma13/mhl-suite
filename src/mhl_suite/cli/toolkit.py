"""
The toolkit an mhl-aware CLI is built from: `start_up` for the first call of its
entry point (UTF-8 Mode, streams that escape what they cannot encode), the
logging helpers and their colour rule, `fail` for an engine error, the signal
handling, `quiet_broken_pipe` for a reader that stops early, the live progress
bar, the argparse scaffolding (`make_parser`, the `-e/--exclude` options and the
`existing` path type).

Nothing here prints on its own account: the helpers render what a CLI hands them
and return the exit code to end with; the caller exits. `quiet_broken_pipe`
alone ends the run itself.

Every line they print is escaped here (osutils.escape_control), so a name that
carries a line break or an escape sequence cannot pass for a line of the tool's.
"""

import argparse
import codecs
import contextlib
import os
import select
import signal
import sys
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, NoReturn, Protocol, TextIO

from rich.console import Console, Group
from rich.live import Live
from rich.progress import BarColumn, Progress, TextColumn
from rich.text import Text

from mhl_suite._exit_codes import WARNINGS, ExitCode, SignalExit
from mhl_suite.errors import MhlError
from mhl_suite.osutils import UNENCODABLE, escape_control, not_found_message, supports_color

if TYPE_CHECKING:
    from collections.abc import Callable, Generator, Iterable
    from types import FrameType

    # What signal.getsignal hands back and signal.signal takes: a handler, a
    # SIG_* constant, or None for one not installed from Python.
    _SignalHandler = Callable[[int, FrameType | None], object] | int | None

# -----------------------------------------------------------------------------
# Terminal colours
# -----------------------------------------------------------------------------
# The codes are unconditional; whether they are actually emitted is decided per
# write by osutils.supports_color(), which suppresses colour when the stream is
# not a TTY and honours NO_COLOR / FORCE_COLOR.

RED = "\033[0;31m"
ORANGE = "\033[38;5;208m"
RESET = "\033[0m"


# -----------------------------------------------------------------------------
# Logging helpers
# -----------------------------------------------------------------------------
# When a rich Progress bar is active, bare print()/sys.stderr.write() calls
# would tear through the live display. Callers that hold a Progress instance
# pass its console here via the `console` parameter so all terminal output is
# routed through rich's rendering pipeline instead.


class ConsoleLike(Protocol):
    """
    Structural type for the `console` argument threaded through the CLIs.

    Output is routed through a rich Console when a progress bar is live, but the
    only method ever used is .print(). Typing against this minimal Protocol
    rather than the concrete rich Console keeps the annotation honest about what
    is required and lets the test doubles (e.g. FakeConsole) satisfy it without
    an `Any` escape hatch or a cast. markup/highlight/soft_wrap are declared
    keyword-only so their call sites stay type-checked; msg is positional-only
    so a single-positional double like FakeConsole conforms.
    """

    def print(self, msg: object, /, *, markup: bool = ..., highlight: bool = ..., soft_wrap: bool = ...) -> None: ...


def log(
    msg: str,
    *,
    colour: str,
    stream: TextIO | None,
    console: "ConsoleLike | None" = None,
) -> None:
    """Print one line to a stream with colour, or route it through a rich Console (see log_lines)."""
    log_lines((msg,), colour=colour, stream=stream, console=console)


def log_lines(
    lines: "Iterable[str]",
    *,
    colour: str,
    stream: TextIO | None,
    console: "ConsoleLike | None" = None,
) -> None:
    """
    Print lines to a stream with colour, in one write, or route them through a
    rich Console. Each line is escaped, so none can break into more.

    If `console` is a rich Console instance, output is routed through it so the
    live progress bar is not disrupted. A write to stderr flushes stdout first:
    stdout is block-buffered when it is not a terminal, and the flush keeps a
    combined log (2>&1) in the order the lines were written.
    """
    msg = "\n".join(escape_control(line) for line in lines)
    if console is not None:
        # markup=False: filenames contain bracket sequences (e.g. "[26_163234]")
        # that rich would misinterpret as markup tags. highlight=False: prevents
        # rich auto-colouring numbers/paths. soft_wrap=True: rich would
        # otherwise break a long path at the console width with real newlines,
        # splitting it on copy.
        console.print(msg, markup=False, highlight=False, soft_wrap=True)
        return
    if stream is sys.stderr:
        sys.stdout.flush()
    if colour and stream is not None and supports_color(stream):
        print(f"{colour}{msg}{RESET}", file=stream)
    else:
        print(msg, file=stream)


def log_success(
    msg: str,
    console: "ConsoleLike | None" = None,
) -> None:
    log(msg, colour="", stream=sys.stdout, console=console)


def log_warning(
    msg: str,
    console: "ConsoleLike | None" = None,
) -> None:
    log(msg, colour=ORANGE, stream=sys.stderr, console=console)


def log_error(
    msg: str,
    console: "ConsoleLike | None" = None,
) -> None:
    log(msg, colour=RED, stream=sys.stderr, console=console)


# -----------------------------------------------------------------------------
# Start-up
# -----------------------------------------------------------------------------
# What a CLI settles before it reads a path or prints one: file names decode as
# UTF-8, and a name that is no text at all still prints.


def start_up() -> None:
    """The first call of a CLI's entry point: the start-up steps, in order."""
    _ensure_utf8_mode()
    _escape_unencodable_output()


def _ensure_utf8_mode() -> None:
    """
    Restart the interpreter in UTF-8 Mode unless file names already decode as
    UTF-8.

    A POSIX file name is bytes, an MHL path UTF-8 text. Before Python 3.15 the
    bytes are decoded with the locale's encoding, so under a non-UTF-8 locale -
    LANG=en_US is ISO-8859-1 - the UTF-8 bytes of a name read as other
    characters: a manifest records a name that is not on disk, and one sealed
    elsewhere reads as missing. UTF-8 Mode decodes names as UTF-8 whatever the
    locale. It is 3.15's default (PEP 686); a 3.15 run that switched it off
    (PYTHONUTF8=0) is restarted the same way.

    The new interpreter replaces this process - same pid, same streams - so the
    caller sees one run. Nothing to do on macOS, whose filesystem encoding is
    UTF-8 by definition, nor on Windows, where names are UTF-16. An interpreter
    started with its own -X utf8 setting is left to it, which is also what keeps
    the restart from repeating.
    """
    if os.name == "nt" or sys.flags.utf8_mode or not sys.executable or "utf8" in getattr(sys, "_xoptions", {}):
        return
    if codecs.lookup(sys.getfilesystemencoding()).name == "utf-8":
        return
    os.execv(sys.executable, [sys.executable, "-X", "utf8", *sys.orig_argv[1:]])  # noqa: S606 - this very interpreter


def _escape_unencodable_output() -> None:
    """
    Have stdout and stderr write what they cannot encode as escapes rather than
    raise: a line naming a file whose name is not valid UTF-8 still prints.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            with contextlib.suppress(ValueError, OSError):  # a detached or replaced stream: left as it is
                reconfigure(errors=UNENCODABLE)


# -----------------------------------------------------------------------------
# Errors and signals
# -----------------------------------------------------------------------------


def fail(error: "Exception | str") -> int:
    """
    Present an engine error and return the exit code to end with: the error's
    own for an MhlError, else USAGE. The caller exits with it. An MhlError
    escapes its own lines; anything else is one line.
    """
    shown = str(error) if isinstance(error, MhlError) else escape_control(str(error))
    sys.stderr.write(f"Error: {shown}\n")
    return int(error.code) if isinstance(error, MhlError) else int(ExitCode.USAGE)


class Signalled(KeyboardInterrupt):
    """
    SIGTERM, raised in the main thread by the handler install_signal_handlers()
    sets. A KeyboardInterrupt, so the one `except` for Ctrl+C unwinds both the
    same way; `code` is the SignalExit to end with.
    """

    def __init__(self, code: SignalExit) -> None:
        super().__init__(code.name)
        self.code = code


_SIGNAL_WORDS = {SignalExit.SIGINT: "interrupted", SignalExit.SIGTERM: "terminated"}


def install_signal_handlers() -> None:
    """
    Make SIGTERM unwind like Ctrl+C (Signalled). A signal the parent ignores
    stays ignored.
    """
    if signal.getsignal(signal.SIGTERM) == signal.SIG_DFL:
        signal.signal(signal.SIGTERM, _raise_signalled)


def _raise_signalled(*_: object) -> None:
    raise Signalled(SignalExit.SIGTERM)


def interrupted(exc: BaseException, note: str = "", console: "ConsoleLike | None" = None) -> int:
    """
    Present the signal `exc` stands for and return the exit code to end with.
    The caller exits with it.
    """
    code = exc.code if isinstance(exc, Signalled) else SignalExit.SIGINT
    word = _SIGNAL_WORDS[code]
    log_error(f"{word}: {note}" if note else word, console=console)
    return int(code)


@contextlib.contextmanager
def quiet_broken_pipe() -> "Generator[None]":
    """
    Around a CLI's whole run: a reader of stdout or stderr that stops early
    (`mhl verify -v card | head`) ends it without a word, with the status of a
    process SIGPIPE ended.

    Python ignores SIGPIPE and the write raises BrokenPipeError instead, so the
    run unwinds as it does for Ctrl+C. The streams are flushed in here: left to
    the interpreter's exit, a flush that fails is reported and the status is
    120. A BrokenPipeError with both readers still there is another pipe's and
    propagates.
    """
    try:
        yield
    except SystemExit:
        _flush_streams()
        raise
    except BrokenPipeError:
        _exit_if_reader_gone()
        raise
    _flush_streams()


def _flush_streams() -> None:
    """
    What the run wrote goes out here, where a reader that has gone can still end
    it quietly. Any other failure is left for the interpreter to report as it
    exits.
    """
    for stream in (sys.stdout, sys.stderr):
        if stream is not None:
            try:
                stream.flush()
            except BrokenPipeError:
                _exit_if_reader_gone()
            except (OSError, ValueError):
                pass


def _exit_if_reader_gone() -> None:
    """
    End the run with SIGPIPE's status when the reader of stdout or stderr has
    gone. What is still buffered goes nowhere, so the exit finds nothing to fail
    on.
    """
    gone = [stream for stream in (sys.stdout, sys.stderr) if _reader_gone(stream)]
    if not gone:
        return
    devnull = os.open(os.devnull, os.O_WRONLY)
    for stream in gone:
        os.dup2(devnull, stream.fileno())
    os.close(devnull)
    sys.exit(int(SignalExit.SIGPIPE))


def _reader_gone(stream: "TextIO | None") -> bool:
    """
    Whether `stream` is a pipe or socket whose other end has closed. Never on
    Windows, which has no poll() and no SIGPIPE.
    """
    if stream is None or not hasattr(select, "poll"):
        return False
    try:
        poller = select.poll()
        poller.register(stream.fileno(), select.POLLOUT)
        return any(event & (select.POLLERR | select.POLLHUP) for _fd, event in poller.poll(0))
    except (OSError, ValueError):  # a stream with no descriptor
        return False


# -----------------------------------------------------------------------------
# Progress bar
# -----------------------------------------------------------------------------
# One byte-paced bar per run, for every verb that hashes, and only on a
# terminal: off one, live_bar yields a NullBar whose methods do nothing and
# whose console is None, so callers run one code path.


# Frames that stand in for the heading's emoji until the total arrives: the
# lens tilting right then left. Both glyphs are two cells wide, so the text
# after them holds still.
_SCAN_FRAMES = ("🔎", "🔍")
_SCAN_INTERVAL = 0.35  # seconds per frame
_PAUSED = "paused"
_RESUME_HINT = "type 'fg' to resume"
_ORANGE_STYLE = "color(208)"  # ORANGE, as rich spells it


def _verdict_style(code: int) -> str:
    """The colour a finished bar takes from the run's exit code."""
    if code == 0:
        return "green"
    return _ORANGE_STYLE if code in WARNINGS else "red"


def _signal_of(exc: BaseException) -> SignalExit:
    """The signal a KeyboardInterrupt stands for."""
    return exc.code if isinstance(exc, Signalled) else SignalExit.SIGINT


class Bar:
    """
    A rich Live display: a label over a byte-paced bar. Until given a total, the
    heading's emoji wiggles as a magnifier and the bar sits empty. `finish`
    fixes the frame that stays when the run ends.

    Live + Group(Text, Progress) rather than two Progress tasks because rich
    renders all columns on every task row - there is no per-task column
    visibility. This keeps the label line and the bar line clean.
    """

    def __init__(self, heading: str) -> None:
        # no_color is passed explicitly so the display answers to the same
        # predicate as our own ANSI writes; rich's built-in NO_COLOR handling
        # keys off the variable merely being present.
        self.console = Console(file=sys.stdout, force_terminal=True, no_color=not supports_color(sys.stdout))
        self.heading = heading
        self.label = Text()
        self._status = Text()
        self._shown = ("scanning…", "dim")  # the running label, put back after a pause
        self._scanning = True
        self._finished = False
        self._paused = False
        self._previous: dict[int, _SignalHandler] = {}  # the signal handlers in place before start()
        self._bar = BarColumn(bar_width=None, complete_style="green", finished_style="green")
        self.progress = Progress(self._bar, TextColumn("{task.percentage:>5.1f}%"), console=self.console)
        # A placeholder total of 1 keeps the bar still and empty; rich pulses
        # a task whose total is None.
        self._task = self.progress.add_task(" ", total=1)
        self.live = self._live()
        self.show(*self._shown)

    def _live(self) -> Live:
        # transient is decided when the display ends.
        return Live(console=self.console, refresh_per_second=20, transient=True, get_renderable=self._render)

    def _render(self) -> Group:
        line = self.label
        if self._scanning:
            frame = _SCAN_FRAMES[int(self.console.get_time() / _SCAN_INTERVAL) % len(_SCAN_FRAMES)]
            _, _, rest = self.heading.partition(" ")
            line = Text.assemble((f"{frame} {rest}", "bold"), self._status)
        return Group(line, self.progress)

    # -- lifecycle -------------------------------------------------------------

    def start(self) -> None:
        """Begin the display and take over SIGTSTP/SIGCONT while it is live."""
        if hasattr(signal, "SIGTSTP"):
            self._previous = {s: signal.getsignal(s) for s in (signal.SIGTSTP, signal.SIGCONT)}
            signal.signal(signal.SIGTSTP, self._on_stop)
            signal.signal(signal.SIGCONT, self._on_continue)
        self.live.start()

    def stop(self) -> None:
        """
        End the display, giving the signals back. The last frame stays when the
        bar ever paced work; a bar that never got a total is cleared instead.
        """
        for signum, handler in self._previous.items():
            if handler is not None:
                signal.signal(signum, handler)
        self._previous = {}
        if self.paced and not self._finished:
            self.finish(0)
        self.live.transient = not self.paced
        self.live.stop()

    @property
    def paced(self) -> bool:
        """Whether the bar was ever given a total."""
        return not self._scanning

    # -- the label -------------------------------------------------------------

    def _set_label(self, text: str, style: str) -> None:
        self._status = Text(text, style=style)
        self.label = Text.assemble((self.heading, "bold"), self._status)

    def show(self, text: str, style: str = "cyan") -> None:
        """Rewrite the label line: the heading, then `text` in `style`."""
        text = escape_control(text)
        self._shown = (text, style)
        self._set_label(text, style)

    def finish(self, code: int = 0, label: str = "done") -> None:
        """
        Fix the frame that stays: `label` in place of the item, the bar in the
        colour of `code`'s severity.
        """
        if self._finished:
            return
        self._finished = True
        style = _verdict_style(code)
        self._bar.complete_style = self._bar.finished_style = style
        self._set_label(label, style)

    def interrupted(self, exc: BaseException) -> None:
        """The frame of a run a signal stopped."""
        code = _signal_of(exc)
        self.finish(int(code), _SIGNAL_WORDS[code])

    # -- pause / resume (SIGTSTP, SIGCONT) -------------------------------------

    def _on_stop(self, _signum: int, _frame: object) -> None:
        """SIGTSTP: leave the frame, a line under it saying how to come back, then stop for real."""
        self._paused = True
        self._set_label(_PAUSED, _ORANGE_STYLE)
        self.live.transient = False
        self.live.stop()
        self.console.print(Text(_RESUME_HINT, style=_ORANGE_STYLE))
        signal.signal(signal.SIGTSTP, signal.SIG_DFL)
        os.kill(os.getpid(), signal.SIGTSTP)
        # Back here on SIGCONT (fg) - or at once where the kernel discards a stop
        # (an orphaned process group, say under a script runner): the display
        # comes back either way, SIGCONT's own handler then has nothing to do.
        self._on_continue(signal.SIGCONT, None)

    def _on_continue(self, _signum: int, _frame: object) -> None:
        """SIGCONT (fg): a fresh bar below the shell's lines, the label as it was."""
        if not self._paused:
            return
        self._paused = False
        signal.signal(signal.SIGTSTP, self._on_stop)
        self._set_label(*self._shown)
        self.live = self._live()
        self.live.start()

    # -- progress --------------------------------------------------------------

    def total(self, n: int) -> None:
        """
        Pace the bar against `n` bytes and stop the wiggle. Zero keeps it
        wiggling.
        """
        if n:
            self._scanning = False
            self.progress.update(self._task, total=n)

    def advance(self, n: int) -> None:
        """Add `n` bytes read; thread-safe, so hashing workers call it."""
        self.progress.advance(self._task, n)

    def reach(self, n: int) -> None:
        """Set the bytes done outright."""
        self.progress.update(self._task, completed=n)


class NullBar:
    """Bar's stand-in off a terminal."""

    console = None

    def show(self, text: str, style: str = "cyan") -> None: ...
    def finish(self, code: int = 0, label: str = "done") -> None: ...
    def interrupted(self, exc: BaseException) -> None: ...
    def total(self, n: int) -> None: ...
    def advance(self, n: int) -> None: ...
    def reach(self, n: int) -> None: ...


@contextlib.contextmanager
def live_bar(heading: str) -> "Generator[Bar | NullBar]":
    """
    A live Bar for the duration of the block on a terminal. Its last frame
    stays on screen afterwards, since a run that takes hours is read long after
    it ended: the caller's `finish(code)` verdict, else "done"; the signal's
    word when one stopped the run part way; "failed" when an error did. A bar
    that never got a total is cleared.
    """
    if not sys.stdout.isatty():
        yield NullBar()
        return
    bar = Bar(heading)
    bar.start()
    try:
        yield bar
    except KeyboardInterrupt as exc:
        bar.interrupted(exc)
        raise
    except BaseException:
        bar.finish(int(ExitCode.ERROR), "failed")
        raise
    finally:
        bar.stop()


# -----------------------------------------------------------------------------
# argparse scaffolding
# -----------------------------------------------------------------------------


class _Parser(argparse.ArgumentParser):
    """
    An ArgumentParser whose usage errors are escaped line by line: they quote
    what was typed. A message of several lines escapes its names as it is
    composed (an MhlError's text does).
    """

    def error(self, message: str) -> "NoReturn":
        super().error("\n".join(escape_control(line) for line in message.split("\n")))


# Every parser: help is `--help` only (the CLI's global options add it), no -h.
make_parser = partial(_Parser, add_help=False)


def existing(value: str) -> Path:
    """
    argparse type=: `value` resolved absolute, or the usage error for a path
    that does not exist.
    """
    src = Path(value).resolve()
    if not src.exists():
        raise argparse.ArgumentTypeError(not_found_message(str(src)))
    return src


def add_exclude_arguments(parser: argparse.ArgumentParser, *, help_suffix: str = "") -> None:
    """
    The path-exclusion option: `-e/--exclude PATTERN`, repeatable, gitignore
    syntax (anchor with a leading `/` for one path). No `--exclude-from`: a
    pattern list lives on the command line, as with gcloud/gsutil rsync.
    """
    parser.add_argument(
        "-e",
        "--exclude",
        action="append",
        default=[],
        metavar="PATTERN",
        help=f"exclude pattern (gitignore syntax; repeatable, anchor with a leading /){help_suffix}",
    )
