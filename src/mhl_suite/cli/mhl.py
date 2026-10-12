#!/usr/bin/env python3
"""
mhl - one tool for classic MHL and ASC MHL (CLI).

The engines never print or exit: they return results or raise MhlError, and
this module renders them and maps them to exit codes.

    mhl generate [asc]|classic <directory>- generate a classic MHL manifest or an ASC MHL history
    mhl verify [path] [-r]                - verify MHLs, both dialects, read-only
    mhl diff [path] [-r]                  - unknown/missing files and size differences, no hashing
    mhl flatten <directory> <dest>        - consolidate an ASC MHL history into a packing list
    mhl refactor [asc]|classic <src...>   - write an MHL from transfer reports or from a different version MHL
    mhl rename <old> <new>                - rename and update every MHL recording it
    mhl xsd <path> [-r]                   - validate against the XML Schema Definitions

A named file is that file (a generation stands for its History), a directory the
manifests whose scope it is - its ascmhl/ History and the .mhl files directly in
it - and with -r/--recursive every manifest under it.

verify writes nothing. For an ASC MHL history it is a flatten (5.6.7) plus a
Manifest Verify (5.6.4) done in memory; the History Verify with its appended
generation is `generate` (the 5.6 operations are conceptual, 5.6.1.1). Its exit
code is the first non-zero one across the manifests verified; diff's likewise.
"""

import argparse
import contextlib
import os
import signal
import sys
from datetime import datetime
from functools import partial
from importlib.metadata import metadata
from itertools import groupby
from operator import attrgetter
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple, Protocol, TextIO

from rich.console import Console, Group
from rich.live import Live
from rich.progress import BarColumn, Progress, TextColumn
from rich.text import Text

from mhl_suite import __version__
from mhl_suite._exit_codes import WARNINGS, ExitCode, SignalExit
from mhl_suite.algorithms import (
    ASC_NAMES,
    CLASSIC_NAMES,
    NULL_TAG,
    asc_canonical_name,
    classic_canonical_name,
)
from mhl_suite.ascmhl_generate import DEFAULT_ALGORITHM, GenerateOptions, generate_ascmhl
from mhl_suite.ascmhl_history import ASCMHL_FOLDER
from mhl_suite.ascmhl_ops import flatten_ascmhl
from mhl_suite.classic_seal import DEFAULT_ALGORITHM as CLASSIC_DEFAULT_ALGORITHM
from mhl_suite.classic_seal import seal_classic
from mhl_suite.discovery import (
    AscmhlHistory,
    DiscoveredItem,
    StandaloneManifest,
    StatusLine,
    classic_mhls_in,
    classify,
    diff_item,
    discover,
    hashlist_dialect,
    is_chain_file,
    schema_check_file,
    schema_targets,
    verify_item,
)
from mhl_suite.errors import MhlError
from mhl_suite.osutils import not_found_message, supports_color, to_terminal_sep, unreadable_message
from mhl_suite.refactor_mhl import (
    REPORT,
    ResolvedSources,
    load_asc_sources,
    load_classic_source,
    resolve_sources,
    source_kind,
    write_ascmhl_from_sources,
    write_classic_from_source,
)
from mhl_suite.refactor_report import (
    ResolvedRoot,
    TransferReport,
    group_jobs,
    load_job,
    locate_root,
    resolve_root,
    retarget,
    write_ascmhl_history,
    write_classic_mhl,
)
from mhl_suite.rename import rename as rename_item
from mhl_suite.report import ManifestResult, open_report, render_report
from mhl_suite.update_checker import run_with_update_check
from mhl_suite.verify import (
    VERIFY_ALL,
    OnLine,
    VerifyReport,
    failure_paren,
    render_generate_lines,
    render_verify_lines,
    status_line,
    verify_exit_code,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Iterator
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


class _ConsoleLike(Protocol):
    """
    Structural type for the `console` argument threaded through this module.

    Output is routed through a rich Console when a progress bar is live, but the
    only method ever used is .print(). Typing against this minimal Protocol
    rather than the concrete rich Console keeps the annotation honest about what
    is required and lets the test doubles (e.g. FakeConsole) satisfy it without
    an `Any` escape hatch or a cast. markup/highlight/soft_wrap are declared
    keyword-only so their call sites stay type-checked; msg is positional-only
    so a single-positional double like FakeConsole conforms.
    """

    def print(self, msg: object, /, *, markup: bool = ..., highlight: bool = ..., soft_wrap: bool = ...) -> None: ...


def _log(
    msg: str,
    *,
    colour: str,
    stream: TextIO | None,
    console: "_ConsoleLike | None" = None,
) -> None:
    """
    Print to a stream with colour, or route through a rich Console.

    If `console` is a rich Console instance, output is routed through it so the
    live progress bar is not disrupted. A write to stderr flushes stdout first:
    stdout is block-buffered when it is not a terminal, and the flush keeps a
    combined log (2>&1) in the order the lines were written.
    """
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
    console: "_ConsoleLike | None" = None,
) -> None:
    _log(msg, colour="", stream=sys.stdout, console=console)


def log_warning(
    msg: str,
    console: "_ConsoleLike | None" = None,
) -> None:
    _log(msg, colour=ORANGE, stream=sys.stderr, console=console)


def log_error(
    msg: str,
    console: "_ConsoleLike | None" = None,
) -> None:
    _log(msg, colour=RED, stream=sys.stderr, console=console)


# -----------------------------------------------------------------------------
# Errors and report lines
# -----------------------------------------------------------------------------


def fail(error: "Exception | str") -> int:
    """
    Present an engine error and return the exit code to end with: the error's
    own for an MhlError, else USAGE. The caller exits with it.
    """
    sys.stderr.write(f"Error: {error}\n")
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


def interrupted(exc: BaseException, note: str = "", console: "_ConsoleLike | None" = None) -> int:
    """
    Present the signal `exc` stands for and return the exit code to end with.
    The caller exits with it.
    """
    code = exc.code if isinstance(exc, Signalled) else SignalExit.SIGINT
    word = _SIGNAL_WORDS[code]
    log_error(f"{word}: {note}" if note else word, console=console)
    return int(code)


def print_lines(lines: "Iterable[str]") -> None:
    """
    Print rendered report lines; paths are stored forward-slash, the terminal
    shows the native separator.
    """
    for line in lines:
        print(to_terminal_sep(line))


def line_sink(verbose: bool, console: "_ConsoleLike | None" = None) -> "OnLine | None":
    """
    Where an engine that streams sends each entry's line as it happens: stdout
    under -v - through `console` while a progress bar is live - else None.
    """
    if not verbose:
        return None
    return lambda line: _log(to_terminal_sep(line), colour="", stream=sys.stdout, console=console)


# -----------------------------------------------------------------------------
# Per-manifest status
# -----------------------------------------------------------------------------
# verify gives a single short status line per manifest - the orchestrator's
# dispatch table maps the exit code to (template, severity), and the severity
# picks the logger - followed by the per-file detail (which file mismatched,
# which manifest is missing) from the structured VerifyReport, rendered by
# mhl_suite.verify's renderer.

_LOGGERS = {"success": log_success, "warning": log_warning}  # anything else is an error


def _render_status(sl: StatusLine, console: "_ConsoleLike | None" = None) -> None:
    """
    Render one orchestrator StatusLine to the terminal. The lines under it go by
    their own kind, not by the manifest's outcome: findings to stderr - in the
    status line's colour when the manifest did not pass, plain for a passing
    one's notice - and progress ([SKIP], [OK]) to stdout, plain.
    """
    template, severity = sl.table[sl.code]
    _LOGGERS.get(severity, log_error)(template.format(target=sl.label), console=console)
    colour = "" if not sl.code else ORANGE if severity == "warning" else RED
    for finding, run in groupby(sl.lines, key=attrgetter("finding")):
        text = to_terminal_sep("\n".join(line.text for line in run))
        if finding:
            _log(text, colour=colour, stream=sys.stderr, console=console)
        else:
            _log(text, colour="", stream=sys.stdout, console=console)


# -----------------------------------------------------------------------------
# Progress bar helpers
# -----------------------------------------------------------------------------
# One byte-paced bar per run, for every verb that hashes, and only on a
# terminal: off one, _live_bar yields a _NullBar whose methods do nothing and
# whose console is None, so callers run one code path.


_VERIFY_HEADING = "🔎 Verifying… "
_GENERATE_ASC_HEADING = "📝 Generating… "
_GENERATE_CLASSIC_HEADING = "🔏 Generating… "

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


class _Bar:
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


class _NullBar:
    """_Bar's stand-in off a terminal."""

    console = None

    def show(self, text: str, style: str = "cyan") -> None: ...
    def finish(self, code: int = 0, label: str = "done") -> None: ...
    def interrupted(self, exc: BaseException) -> None: ...
    def total(self, n: int) -> None: ...
    def advance(self, n: int) -> None: ...
    def reach(self, n: int) -> None: ...


@contextlib.contextmanager
def _live_bar(heading: str) -> "Iterator[_Bar | _NullBar]":
    """
    A live _Bar for the duration of the block on a terminal. Its last frame
    stays on screen afterwards, since a run that takes hours is read long after
    it ended: the caller's `finish(code)` verdict, else "done"; the signal's
    word when one stopped the run part way; "failed" when an error did. A bar
    that never got a total is cleared.
    """
    if not sys.stdout.isatty():
        yield _NullBar()
        return
    bar = _Bar(heading)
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


class _HashingHooks(NamedTuple):
    """The callbacks a writing engine is run with, and `finish` for its verdict."""

    on_line: "OnLine | None"
    on_total: "Callable[[int], None]"
    on_progress: "Callable[[int], None]"
    finish: "Callable[[int], None]"


@contextlib.contextmanager
def _hashing_progress(heading: str, path: str, verbose: bool) -> "Iterator[_HashingHooks]":
    """
    The hooks for one generate run under a _live_bar: pulsing while the engine
    walks the tree, then named after the root and byte-paced from the moment it
    reports the volume it is about to hash (on_total). -v lines go through the
    bar's console, so they print above it.
    """
    name = os.path.basename(os.path.abspath(path))
    with _live_bar(heading) as bar:

        def on_total(n: int) -> None:
            bar.total(n)
            bar.show(name)

        yield _HashingHooks(line_sink(verbose, bar.console), on_total, bar.advance, bar.finish)


# -----------------------------------------------------------------------------
# Argument types
# -----------------------------------------------------------------------------


def _existing(value: str) -> Path:
    """
    `value` resolved absolute, or the usage error for a path that does not
    exist.
    """
    src = Path(value).resolve()
    if not src.exists():
        raise argparse.ArgumentTypeError(not_found_message(str(src)))
    return src


def walk_path(*, schema: bool = False) -> "Callable[[str], Path]":
    """
    argparse type= for the path verify, diff and xsd walk, resolved absolute. A
    usage error when it does not exist or when it is a file that is not one of
    the accepted types. argparse applies the type to the string default too, so
    `.` goes through the same check.
    """
    accepted = (".mhl", ".xml") if schema else (".mhl",)
    what = "a .mhl or .xml file" if schema else "a .mhl file"

    def vet(value: str) -> Path:
        src = _existing(value)
        if src.is_file() and src.suffix.lower() not in accepted and not is_chain_file(src):
            raise argparse.ArgumentTypeError(f"'{src}' is not {what}")
        return src

    return vet


def root_path(value: str) -> Path:
    """
    argparse type= for --root (verify, diff): an existing directory, resolved
    absolute - the media a standalone ASC MHL manifest describes.
    """
    src = _existing(value)
    if not src.is_dir():
        raise argparse.ArgumentTypeError(f"'{src}' is not a directory")
    return src


def history_path(verb: str) -> "Callable[[str], str]":
    """
    argparse type= for the `path` of generate asc/flatten: the media directory
    carrying an ASC MHL history - given directly, or by any of its generation
    files. A directory is left to the engine, except that flatten refuses one
    holding classic MHLs and no history; a classic manifest is refused by name.
    generate asc takes a directory, so a file that is no manifest is reported as
    not one.
    """
    only_asc = f"{verb} works on ASC MHL histories only"

    def vet(value: str) -> str:
        if not os.path.exists(value):
            raise argparse.ArgumentTypeError(not_found_message(value))
        if not os.path.isfile(value):
            if (
                verb != "generate asc"
                and not os.path.isdir(os.path.join(value, ASCMHL_FOLDER))
                and classic_mhls_in(value)
            ):
                raise argparse.ArgumentTypeError(
                    f"'{value}' holds classic MHL files but no ASC MHL history\n  {only_asc}"
                )
            return value
        item = classify(Path(value))
        if isinstance(item, AscmhlHistory):
            return str(item.root)
        dialect = hashlist_dialect(value)
        if dialect == "asc":
            raise argparse.ArgumentTypeError(
                f"'{value}' is not a generation of an ASC MHL history\n  Use: mhl verify <file> --root <root_directory>"
            )
        if dialect == "classic":
            raise argparse.ArgumentTypeError(f"'{value}' is a classic MHL manifest\n  {only_asc}")
        raise argparse.ArgumentTypeError(
            f"'{value}' is not {'a directory' if verb == 'generate asc' else 'an ASC MHL manifest'}"
        )

    return vet


# -----------------------------------------------------------------------------
# -a / --algorithm
# -----------------------------------------------------------------------------


def parse_algorithm_list(value: str, *, resolve: "Callable[[str], str | None]", choices: "Iterable[str]") -> list[str]:
    """
    argparse type= core of every `-a` (generate asc|classic, verify): a
    comma-separated list of names, case-insensitive, each put through the
    dialect's `resolve` and de-duplicated in order; empty is "no algorithm
    given"; an unknown name is a usage error listing `choices`.
    """
    names = [raw.strip().lower() for raw in value.split(",") if raw.strip()]
    if not names:
        raise argparse.ArgumentTypeError("no algorithm given")
    resolved: list[str] = []
    for name in names:
        canonical = resolve(name)
        if canonical is None:
            raise argparse.ArgumentTypeError(
                f"'{name}' is not a supported algorithm (choose from {', '.join(choices)})"
            )
        resolved.append(canonical)
    return list(dict.fromkeys(resolved))


def _classic_name(name: str) -> "str | None":
    """
    `null`, or the canonical classic name - so `xxhash` and `xxh64` collapse to
    <xxhash64be>.
    """
    return NULL_TAG if name == NULL_TAG else classic_canonical_name(name)


def parse_classic_algorithms(value: str) -> list[str]:
    """
    argparse type= for `generate classic -a`: canonical classic names (or
    `null`, whose exclusivity the engine enforces).
    """
    return parse_algorithm_list(value, resolve=_classic_name, choices=[*CLASSIC_NAMES, NULL_TAG])


def combine_classic_algorithms(parsed: "list[list[str]] | None") -> list[str]:
    """
    Merge repeated `generate classic -a` occurrences in order; no `-a` at all
    means the engine's default.
    """
    if not parsed:
        return [CLASSIC_DEFAULT_ALGORITHM]
    return list(dict.fromkeys(name for group in parsed for name in group))


def parse_asc_algorithms(value: str) -> list[str]:
    """argparse type= for `generate asc -a`: canonical ASC MHL format names."""
    return parse_algorithm_list(value, resolve=asc_canonical_name, choices=ASC_NAMES)


def combine_asc_algorithms(parsed: "list[list[str]] | None") -> tuple[str, ...]:
    """
    Merge repeated `generate asc -a` occurrences into one ordered tuple. Empty when
    none was given: the engine then continues in the history's own format(s), or
    starts a fresh history in its default.
    """
    if not parsed:
        return ()
    return tuple(dict.fromkeys(name for group in parsed for name in group))


def _verify_name(name: str) -> "str | None":
    """
    The suite's canonical name for a verify `-a` spelling in either dialect
    (xxh128, c4, … or classic's legacy `xxhash`), or None.
    """
    return asc_canonical_name(name) or classic_canonical_name(name)


def parse_verify_selection(value: str) -> "str | list[str]":
    """
    argparse type= for `verify -a`: every format name of both dialects, or the
    keyword `all` - anywhere in the list it returns the VERIFY_ALL sentinel,
    every recorded format, superseding any names. Applied per manifest: a file
    recording none of the requested formats fails, whichever dialect.
    """
    if VERIFY_ALL in (raw.strip().lower() for raw in value.split(",")):
        return VERIFY_ALL
    return parse_algorithm_list(value, resolve=_verify_name, choices=[*ASC_NAMES, VERIFY_ALL])


def combine_selection(parsed: "list[str | list[str]] | None") -> "str | list[str] | None":
    """
    Merge repeated `verify -a` occurrences (action="append", one parsed value
    each) into one selection: None when none was given, VERIFY_ALL if given
    anywhere, else the names flattened and de-duplicated in order.
    """
    if not parsed:
        return None
    if VERIFY_ALL in parsed:
        return VERIFY_ALL
    return list(dict.fromkeys(name for group in parsed for name in group))


# -----------------------------------------------------------------------------
# generate asc|classic
# -----------------------------------------------------------------------------


def _notice(message: str) -> None:
    sys.stderr.write(to_terminal_sep(f"[NOTICE] {message}") + "\n")


def generate_classic(
    path: str,
    algorithms: "list[str]",
    verbose: bool,
    output_dir: "str | None",
    patterns: tuple[str, ...] = (),
) -> None:
    """
    Seal a directory with a classic MHL.
    """
    if os.path.isdir(os.path.join(path, ASCMHL_FOLDER)):
        _notice(f"'{path}' also holds an ASC MHL history")
    try:
        with _hashing_progress(_GENERATE_CLASSIC_HEADING, path, verbose) as hooks:
            result = seal_classic(
                path,
                algorithms,
                output_dir,
                exclude_patterns=patterns,
                on_line=hooks.on_line,
                on_total=hooks.on_total,
                on_progress=hooks.on_progress,
            )
            hooks.finish(int(result.code))
    except MhlError as e:
        sys.exit(fail(e))
    for line in result.findings():
        sys.stderr.write(to_terminal_sep(line) + "\n")
    sys.exit(int(result.code))


def generate_asc(
    path: str, algorithms: tuple[str, ...], directory_hashes: bool, patterns: tuple[str, ...], verbose: bool
) -> None:
    """Generate a new generation: initiate or append one per history level."""
    classic = classic_mhls_in(path)
    if classic:
        _notice(f"'{path}' also holds classic MHL files: {', '.join(classic)}")
    options = GenerateOptions(algorithms=algorithms, directory_hashes=directory_hashes, ignore_patterns=patterns)
    try:
        with _hashing_progress(_GENERATE_ASC_HEADING, path, verbose) as hooks:
            result = generate_ascmhl(
                path, options, on_line=hooks.on_line, on_total=hooks.on_total, on_progress=hooks.on_progress
            )
            hooks.finish(int(result.generate_code))
    except MhlError as e:
        sys.exit(fail(e))
    print_lines(result.lines(verbose))
    sys.exit(int(result.generate_code))


def gather_exclude_patterns(patterns: "list[str] | None", spec_file: "str | None") -> tuple[str, ...]:
    """
    `-e` patterns plus the non-empty lines of an `--exclude-from` file, in order.
    """
    out = list(patterns or [])
    if spec_file is not None:
        try:
            with open(spec_file, encoding="utf-8") as fh:
                out.extend(line.rstrip("\n") for line in fh if line.strip())
        except OSError as exc:
            sys.exit(fail(unreadable_message(spec_file, exc)))
    return tuple(out)


# -----------------------------------------------------------------------------
# verify / xsd
# -----------------------------------------------------------------------------


def _item_display_name(item: DiscoveredItem) -> str:
    """The short name shown on the progress label: the manifest's filename."""
    return item.latest.name if isinstance(item, AscmhlHistory) else item.path.name


def _warn_nothing_found(src: Path, below: int) -> None:
    """
    The warning for a directory holding no MHL file where it was looked for;
    `below` counts what a recursive search would find, which -r then reaches.
    """
    if below:
        log_warning(f"No MHL files directly under '{src}' ({below} found below; use -r for recursive search)")
    else:
        log_warning(f"No MHL files found under '{src}'")


def _pass_items(src: Path, recursive: bool, manifest: "Path | None" = None) -> "list[DiscoveredItem]":
    """
    The items of a verify or diff pass: `src` paired with `manifest`, the one
    item, else what discovery finds at `src`.
    """
    if manifest is not None:
        return [StandaloneManifest(path=manifest, root=src)]
    items = discover(src, recursive=recursive)
    if src.is_dir() and not items:
        _warn_nothing_found(src, 0 if recursive else len(discover(src, recursive=True)))
    return items


def _run(
    src: Path,
    verbose: bool,
    manifest: "Path | None" = None,
    selection: "str | list[str] | None" = None,
    recursive: bool = False,
    directory_hashes: bool = False,
) -> "tuple[int, list[ManifestResult], bool]":
    """
    Execute the verification pass on `src` - or, with `manifest`, verify the
    directory `src` against that standalone ASC MHL manifest.

    Returns (exit_status, manifest_results, found).

    exit_status: 0 if every MHL verified, otherwise the first non-zero code
    encountered in walk order. The first-non-zero rule gives automation a
    stable, non-zero signal on any failure without attempting to rank severity
    across independent manifests. The one exception is unknown files (21), a
    warning rather than a failure.

    manifest_results: collected per-manifest outcomes used to render the
    structured report when --report is active. Always populated regardless of
    whether --report was requested.

    found: True if at least one manifest was located to verify. False only when
    a directory scan turns up no MHL files (or src is neither file nor
    directory). manifest_results can't stand in for this: a file that cannot be
    verified as a manifest at all (not one, malformed XML, a standalone ASC MHL
    manifest met in a walk) produces no per-manifest result, so the report
    decision needs an explicit signal.

    Note: because the exit code is the first failure rather than the worst, a
    later more-severe failure (e.g. exit 11 hash mismatch) can be masked by an
    earlier milder one (e.g. exit 10 missing file). The per-manifest status
    lines printed to the terminal always show the full picture; the exit code is
    intentionally coarse.

    On a terminal the pass runs under a live bar and all output produced during
    it - per-manifest status lines, backend ERROR: lines, verbose OK: lines - is
    routed through the bar's console so the display is not disrupted. The bar
    stays when the pass ends; the summary line prints after it. Otherwise each
    line goes to the stream of its kind (see _render_status).
    """
    # Discovery finds and classifies every manifest once (a single file verifies
    # just itself); each item parses/loads itself lazily and caches the result,
    # so the weights below and the verify pass share one parse.
    items = _pass_items(src, recursive, manifest)
    if not items:
        return 0, [], False
    if directory_hashes and any(not isinstance(item, AscmhlHistory | StandaloneManifest) for item in items):
        _notice("directory hashes apply to ASC MHLs only; classic MHLs record none")

    exit_status = 0
    manifest_results: list[ManifestResult] = []
    with _live_bar(_VERIFY_HEADING) as bar:
        # Byte weights pace the bar; they come from the items' own parsed
        # manifests (XML parse only, no hashing). Classic MHL requires a <size>
        # on every entry, so a zero weight there means a malformed manifest. ASC
        # MHL's size is optional. Verify is the source of truth, the weight only
        # paces the bar. Without a bar nothing is parsed ahead.
        weights = [item.weight() for item in items] if bar.console is not None else [0] * len(items)
        bar.total(sum(weights))
        done = 0
        for item, weight in zip(items, weights, strict=True):
            bar.show(_item_display_name(item))
            # The bar advances per chunk as files hash (from worker threads
            # under the adaptive controller; rich locks); after each manifest it
            # is set to the running weight, which covers entries that read no
            # media bytes (directory/<null>) and corrects any over-read.
            code, mr = verify_item(
                item,
                verbose,
                selection,
                emit=lambda sl: _render_status(sl, bar.console),
                on_bytes=bar.advance,
                directory_hashes=directory_hashes,
            )
            done += weight
            bar.reach(done)
            if mr is not None:
                manifest_results.append(mr)
            exit_status = _pass_code(exit_status, code)
        bar.finish(exit_status)

    _log_summary(exit_status, manifest_results)
    return exit_status, manifest_results, True


def _pass_code(exit_status: int, code: int) -> int:
    """
    A pass's exit code after one more item: the first non-zero code, except that
    a warning is replaced by a later failure.
    """
    if exit_status == 0 or (exit_status in WARNINGS and code != 0 and code not in WARNINGS):
        return code
    return exit_status


def _log_summary(exit_status: int, manifest_results: "list[ManifestResult]") -> None:
    """The closing line of a pass: success on stdout, failure on stderr."""
    if exit_status == 0:
        # Flag when any manifest relied on non-hash checks (<null>) - the ✨
        # becomes a ⚠️ warning and the qualifier is appended.
        has_size_only = any(mr.n_size_only for mr in manifest_results)
        has_existence_only = any(mr.n_existence_only for mr in manifest_results)
        kinds = [k for k, present in (("size-only", has_size_only), ("existence-only", has_existence_only)) if present]
        emoji = "⚠️" if kinds else "✨️"
        suffix = f" (some of them with {' and '.join(kinds)} checks)." if kinds else "."
        log_success(
            f"{emoji} All MHL manifests have been successfully verified{suffix}",
        )
    elif exit_status == ExitCode.NEW_FILES:
        log_warning("⚠️ All MHL manifests have been verified, but unknown files were found. See details above.")
    elif exit_status in WARNINGS:
        log_warning("⚠️ All MHL manifests have been verified, with warnings. See details above.")
    else:
        log_error(
            "❌ Verification failed for some of the MHL files. See details above.",
        )


def _schema_check(src: Path, recursive: bool) -> int:
    """
    Validate the MHL files at `src` (every one under it with `recursive`, or
    `src` itself) against the XSD its kind calls for, one status line per file
    (see discovery.schema_targets). Returns the first non-zero code in path
    order - verify's rule - with every file checked all the same.
    """
    targets = schema_targets(src, recursive=recursive)
    if not targets:
        _warn_nothing_found(src, 0 if recursive else len(schema_targets(src, recursive=True)))
        return 0
    exit_status = 0
    for path in targets:
        code = schema_check_file(path, emit=_render_status)
        exit_status = exit_status or code
    if exit_status == 0:
        log_success("✨️ All MHL files are schema valid.")
    else:
        log_error("❌ Schema check failed for some of the MHL files. See details above.")
    return exit_status


def verify(
    src: Path,
    verbose: bool,
    selection: "str | list[str] | None",
    manifest: "Path | None",
    report: bool,
    recursive: bool = False,
    directory_hashes: bool = False,
) -> None:
    """
    Verify the MHLs at `src` (every one under it with `recursive`, or `src`
    itself), read-only, and exit on the first non-zero code. With `report`,
    write the verification report into the target directory - after verifying,
    so a directory with no MHL files does not leave an empty log behind.
    `directory_hashes` also compares ASC MHL directory hashes.
    """
    if not report:
        sys.exit(_run(src, verbose, manifest, selection, recursive, directory_hashes)[0])
    started_at = datetime.now().astimezone()
    exit_status, manifest_results, found = _run(src, verbose, manifest, selection, recursive, directory_hashes)
    finished_at = datetime.now().astimezone()
    if found:
        with open_report(src) as (rf, rp):
            render_report(rf, src, started_at, finished_at, manifest_results, exit_status)
        print(f"report saved to: {rp}")
    sys.exit(exit_status)


# -----------------------------------------------------------------------------
# diff / flatten
# -----------------------------------------------------------------------------


# The codes of a diff that ran and found a difference; unknown files (21) only
# warn, and any other non-zero code means the item could not be diffed.
_DIFF_FINDING_CODES = (ExitCode.MISSING, ExitCode.SIZE_MISMATCH)


def diff(
    src: Path, verbose: bool, manifest: "Path | None" = None, recursive: bool = False, patterns: tuple[str, ...] = ()
) -> None:
    """
    Diff the MHLs at `src` - verify's discovery rule, or `src` against a
    standalone `manifest` - each alone: unknown, missing and size-differing
    files. `patterns` exclude paths from a classic manifest's unknown files, as
    a `generate classic -e` left them out. Exits with the first non-zero code (unknown
    files, a warning, yield to a later failure); the closing line tells found
    differences from items that could not be diffed at all.
    """
    items = _pass_items(src, recursive, manifest)
    if not items:
        sys.exit(0)
    if patterns and any(isinstance(item, AscmhlHistory | StandaloneManifest) for item in items):
        _notice("exclude patterns apply to classic MHLs only; ASC MHLs use their recorded ignore patterns")
    exit_status = 0
    differences = undiffable = False
    for item in items:
        code = diff_item(item, verbose, emit=_render_status, exclude_patterns=patterns)
        exit_status = _pass_code(exit_status, code)
        differences = differences or code in _DIFF_FINDING_CODES
        undiffable = undiffable or code not in (ExitCode.OK, ExitCode.NEW_FILES, *_DIFF_FINDING_CODES)
    if exit_status == 0:
        log_success("✨️ No differences found.")
    elif exit_status == ExitCode.NEW_FILES:
        log_warning("⚠️ No differences found, but unknown files were found. See details above.")
    elif undiffable and differences:
        log_error("❌ Differences found, and some MHL files could not be diffed. See details above.")
    elif undiffable:
        log_error("❌ Some MHL files could not be diffed. See details above.")
    else:
        log_error("❌ Differences found for some of the MHL files. See details above.")
    sys.exit(exit_status)


def flatten(path: str, destination: str, verbose: bool) -> None:
    """Consolidate a history into a packing list plus collection entry."""
    try:
        packinglist, collection = flatten_ascmhl(path, destination)
    except MhlError as e:
        sys.exit(fail(e))
    print(f"Created packing list: {packinglist}")
    if verbose:
        print(f"Updated collection: {collection}")


# -----------------------------------------------------------------------------
# refactor
# -----------------------------------------------------------------------------


def run_refactor(
    report_paths: "list[str]",
    verbose: bool,
    write: "Callable[[TransferReport, ResolvedRoot], int]",
    *,
    root: "str | None",
    records_directories: bool,
    patterns: tuple[str, ...] = (),
) -> None:
    """
    The `refactor` command around a dialect's own manifest writer, once per job:
    load the job, find the directory it describes, resolve the report against it
    and call `write(report, resolved)`, which returns 0 or the exit code of its
    failure. A failed job does not stop the others; the exit code is the first
    non-zero one.
    """
    if root is not None and not os.path.isdir(root):
        sys.exit(fail(f"--root '{root}' is not a directory"))
    codes = [
        refactor_job(paths, verbose, write, root, records_directories, patterns) for paths in group_jobs(report_paths)
    ]
    sys.exit(next((code for code in codes if code), 0))


def refactor_job(
    paths: "list[str]",
    verbose: bool,
    write: "Callable[[TransferReport, ResolvedRoot], int]",
    root: "str | None",
    records_directories: bool,
    patterns: tuple[str, ...] = (),
) -> int:
    """One job of `run_refactor`: 0, or the exit code of its failure; 10 when a listed path is absent from disk."""
    report = load_report_root(paths, root)
    if isinstance(report, int):
        return report
    (directory,) = report.destinations
    resolved = resolve_report_root(
        report, directory, verbose, warn_absent_empty_dirs=records_directories, patterns=patterns
    )
    return resolved if isinstance(resolved, int) else write(report, resolved)


def load_report_root(report_paths: "list[str]", root: "str | None" = None) -> "TransferReport | int":
    """
    Load one job's report(s) and return the job retargeted onto the one
    directory it describes: `root`, else the sibling of the report's folder
    named as one of its destinations. The exit code when that fails.
    """
    try:
        report = load_job(report_paths)
        report = locate_root(report) if root is None else retarget(report, root)
    except MhlError as e:
        return fail(e)
    for label in report.unsupported_labels:
        sys.stderr.write(f"[WARNING] {label} digests cannot be recorded in an MHL; ignored\n")
    return report


def resolve_report_root(
    report: TransferReport,
    root: str,
    verbose: bool,
    *,
    warn_absent_empty_dirs: bool = False,
    patterns: tuple[str, ...] = (),
) -> "ResolvedRoot | int":
    """
    Check the report's entries under `root` against disk. Directories, OS
    metadata and the rows `patterns` exclude show as [SKIP] lines (verbose);
    absent empty folders as a [WARNING] summary line (`warn_absent_empty_dirs`)
    or verbose [SKIP] ones. Any other listed path absent from disk is an [ERROR]
    line and makes the root unusable (exit code 10). [SKIP] lines go to stdout,
    [WARNING] and [ERROR] lines to stderr.
    """
    try:
        resolved = resolve_root(report, root, patterns)
    except MhlError as e:
        return fail(e)
    if verbose:
        for rel in resolved.directories:
            print(to_terminal_sep(f"[SKIP] {rel} (directory)"))
        for rel, reason in resolved.skipped:
            print(to_terminal_sep(f"[SKIP] {rel} ({reason})"))
        if not warn_absent_empty_dirs:
            for rel in resolved.absent_empty_directories:
                print(to_terminal_sep(f"[SKIP] {rel} (empty directory, not on disk)"))
        sys.stdout.flush()  # the findings below go to stderr: keep them after these in a merged log
    if warn_absent_empty_dirs and (dirs := resolved.absent_empty_directories):
        noun = "directory" if len(dirs) == 1 else "directories"
        sys.stderr.write(to_terminal_sep(f"[WARNING] {len(dirs)} missing empty {noun}: {', '.join(dirs)}") + "\n")
    for rel, kind in resolved.absent:
        sys.stderr.write(to_terminal_sep(f"[ERROR] missing {kind}: {rel}") + "\n")
    return int(ExitCode.MISSING) if resolved.absent else resolved


def _stderr_line(line: str) -> None:
    sys.stderr.write(to_terminal_sep(line) + "\n")


def refactor_ascmhl(report_paths: "list[str]", verbose: bool, root: "str | None") -> None:
    """
    Initiate an ASC MHL history from each job's transfer report, in the
    directory the report describes (see refactor.write_ascmhl_history).
    """

    def write(report: "TransferReport", resolved: "ResolvedRoot") -> int:
        try:
            manifest = write_ascmhl_history(report, resolved, on_line=line_sink(verbose))
        except MhlError as e:
            return fail(e)
        if verbose:
            print(f"Created new generation: {manifest}")
        return 0

    run_refactor(report_paths, verbose, write, root=root, records_directories=True)


def refactor_classic(
    report_paths: "list[str]",
    verbose: bool,
    output_dir: "str | None",
    root: "str | None",
    patterns: tuple[str, ...] = (),
) -> None:
    """
    Write a classic MHL from each job's transfer report, into the directory the
    report describes - `root`, else the sibling of the report's folder named as
    its destination. The rows `patterns` match are left out, and the patterns
    disclosed in the manifest's <log>.
    """

    def write(report: "TransferReport", resolved: "ResolvedRoot") -> int:
        try:
            write_classic_mhl(
                report, resolved, output_dir=output_dir, on_line=line_sink(verbose), on_warning=_stderr_line
            )
        except MhlError as e:
            return fail(e)
        return 0

    run_refactor(report_paths, verbose, write, root=root, records_directories=False, patterns=patterns)


def report_resolved_sources(resolved: ResolvedSources, verbose: bool) -> int:
    """
    Show the disk check of an MHL refactor: skipped paths as verbose [SKIP]
    lines (stdout), absent files and size differences as [ERROR] lines (stderr).
    Returns the exit code that stops the refactor, or 0.
    """
    if verbose:
        for rel, reason in resolved.skipped:
            print(to_terminal_sep(f"[SKIP] {rel} ({reason})"))
        sys.stdout.flush()  # the findings below go to stderr: keep them after these in a merged log
    for rel in resolved.missing:
        _stderr_line(f"[ERROR] missing file: {rel}")
    for entry in resolved.size_mismatches:
        _stderr_line(f"{status_line(entry)}  ({failure_paren(entry)})")
    return int(resolved.code)


def refactor_ascmhl_from_mhls(paths: "list[str]", verbose: bool, root: "str | None") -> None:
    """
    Initiate an ASC MHL history from classic MHLs and standalone ASC MHL
    manifests of one directory, one generation each, oldest first. A later
    generation's digest that differs from an earlier one's is recorded `failed`
    and reported as a hash mismatch.
    """
    try:
        root, sources = load_asc_sources(paths, root)
    except MhlError as e:
        sys.exit(fail(e))
    warned: set[str] = set()
    for source in sources:
        for tag, why in source.unsupported:
            if tag not in warned:
                warned.add(tag)
                _stderr_line(f"[WARNING] {tag} digests cannot be recorded in an ASC MHL ({why}); ignored")
    resolved = resolve_sources(sources, root)
    if code := report_resolved_sources(resolved, verbose):
        sys.exit(code)
    try:
        manifests, entries = write_ascmhl_from_sources(sources, resolved, on_line=line_sink(verbose))
    except MhlError as e:
        sys.exit(fail(e))
    report = VerifyReport(entries=entries)
    for line in render_generate_lines(report, verbose, streamed=verbose):
        _stderr_line(line)
    if verbose:
        for manifest in manifests:
            print(f"Created new generation: {manifest}")
    sys.exit(int(verify_exit_code(entries)))


def refactor_classic_from_mhls(
    paths: "list[str]", verbose: bool, output_dir: "str | None", root: "str | None", patterns: tuple[str, ...] = ()
) -> None:
    """
    Write a classic MHL from each ASC MHL history or standalone ASC MHL
    manifest. A failed source does not stop the others; the exit code is the
    first non-zero one.
    """
    codes = [_refactor_classic_source(path, verbose, output_dir, root, patterns) for path in dict.fromkeys(paths)]
    sys.exit(next((code for code in codes if code), 0))


def _refactor_classic_source(
    path: str, verbose: bool, output_dir: "str | None", root: "str | None", patterns: tuple[str, ...]
) -> int:
    try:
        root, source = load_classic_source(path, root)
    except MhlError as e:
        return fail(e)
    for rel in source.unusable:
        _stderr_line(f"[WARNING] no usable hash entry: {rel} (not recorded)")
    resolved = resolve_sources([source], root, exclude_patterns=patterns, fill_from_disk=True)
    if code := report_resolved_sources(resolved, verbose):
        return code
    try:
        write_classic_from_source(
            source, resolved, output_dir=output_dir, on_line=line_sink(verbose), on_warning=_stderr_line
        )
    except MhlError as e:
        return fail(e)
    return 0


# -----------------------------------------------------------------------------
# rename
# -----------------------------------------------------------------------------


def rename(old: str, new: str, verbose: bool) -> None:
    """
    Rename a file/directory and update every MHL that records it: the closest
    ASC MHL history gets a generation recording previousPath (spec 5.6.6), the
    classic MHLs above it get their <file> paths rewritten.
    """
    try:
        result = rename_item(old, new)
    except MhlError as e:
        sys.exit(fail(e))
    for report in result.reports:
        print_lines(render_verify_lines(report, verbose))
    # Always listed, -v or not: a rename edits MHLs other tools wrote, possibly
    # several folders up, and the user must be able to see which.
    for edit in result.edits:
        changes = []
        if edit.renamed:
            changes.append(f"{edit.renamed} {'entry' if edit.renamed == 1 else 'entries'} renamed")
        if edit.rehashed:
            changes.append(f"{edit.rehashed} MHL {'record' if edit.rehashed == 1 else 'records'} re-hashed")
        print(f"Updated MHL: {edit.path} ({', '.join(changes)})")
    if verbose and result.generation is not None:
        print(f"Created new generation: {result.generation}")
    sys.exit(result.code)


# -----------------------------------------------------------------------------
# argparse scaffolding
# -----------------------------------------------------------------------------

_SUBCOMMANDS = {"generate", "verify", "diff", "flatten", "refactor", "rename", "xsd"}
_GLOBAL_FLAGS = {"-v", "--verbose"}  # valid before the subcommand, so the dispatcher looks past them
_DIALECT_VERBS = {"generate", "refactor"}  # the verbs that name the dialect they write
_DIALECTS = ("asc", "classic")
_DEFAULT_DIALECT = "asc"


# Every parser: help is `--help` only (global_opts), no -h.
_parser = partial(argparse.ArgumentParser, add_help=False)


def build_parser(
    prog: str, description: str
) -> "tuple[argparse.ArgumentParser, argparse._SubParsersAction, argparse.ArgumentParser]":
    """
    The tool's top-level parser: a global --help and -v, --version, and a
    required verb. Returns (parser, subparsers, global_opts).
    """
    global_opts = _parser()
    global_opts.add_argument("--help", action="help", help="show this help message and exit")
    global_opts.add_argument(
        "-v", "--verbose", action="store_true", default=argparse.SUPPRESS, help="display detailed logs"
    )
    parser = _parser(prog=prog, description=description, parents=[global_opts])
    parser.add_argument("--version", action="version", version=__version__)
    subparsers = parser.add_subparsers(dest="command", required=True, parser_class=_parser)
    return parser, subparsers, global_opts


def parse_and_run(parser: argparse.ArgumentParser) -> None:
    """Parse sys.argv, normalise a never-given -v to False, and run the verb's `func`."""
    args = parser.parse_args()
    if not hasattr(args, "verbose"):
        args.verbose = False
    args.func(args)


def dispatch_bare_argument(parser: argparse.ArgumentParser) -> None:
    """
    The bare-invocation rule: with no verb, a .mhl file is verified, and a
    directory is refused. Leading global flags are looked past, so `mhl -v
    <file>` works like `mhl <file> -v`.
    """
    raw = sys.argv[1:]
    at = next((i for i, t in enumerate(raw) if t not in _GLOBAL_FLAGS), len(raw))
    if at == len(raw) or raw[at] in _SUBCOMMANDS or raw[at].startswith("-"):
        return
    target = raw[at]
    if os.path.isdir(target):
        parser.error(
            f"'{target}' is a directory; name the verb:\n"
            f"  mhl generate {target}           create or extend an ASC MHL history\n"
            f"  mhl generate classic {target}   write a classic MHL\n"
            f"  mhl verify {target}             verify its MHLs (-r: every MHL under it)"
        )
    elif target.lower().endswith(".mhl"):
        sys.argv[at + 1 : at + 1] = ["verify"]


def default_dialect() -> None:
    """
    generate and refactor name the dialect they write as a subcommand, `asc`
    when none is given: `mhl generate <dir>` is `mhl generate asc <dir>`. Only
    the first argument after the verb (global flags looked past) is taken as a
    dialect, so a directory named like one is spelt `./classic`. `--help`
    without a dialect is the verb's own help, listing both.
    """
    raw = sys.argv[1:]
    at = next((i for i, t in enumerate(raw) if t not in _GLOBAL_FLAGS), len(raw))
    if at == len(raw) or raw[at] not in _DIALECT_VERBS:
        return
    rest = raw[at + 1 :]
    first = next((i for i, t in enumerate(rest) if t not in _GLOBAL_FLAGS), len(rest))
    if (first < len(rest) and rest[first] in _DIALECTS) or "--help" in rest:
        return
    sys.argv.insert(at + 2 + first, _DEFAULT_DIALECT)


def hint_algorithm_flag(verbs: "dict[str, tuple[argparse.ArgumentParser, Callable[[str], bool]]]") -> None:
    """
    `verb -h <algo>` might slip for `verb -a <algo>` ('-h' for "hash"; there is
    no -h). When -h is immediately followed by a name `valid` accepts for that
    verb, the usage error points at -a instead of argparse's generic one. Runs
    after the parsers are built and the dialect defaulted, before parsing.
    `verbs` is keyed by verb, or by `verb dialect` for generate and refactor.
    """
    argv = sys.argv[1:]
    for i in range(len(argv) - 1):
        if argv[i] != "-h":
            continue
        at = next((j for j, t in enumerate(argv[:i]) if t in _SUBCOMMANDS), None)
        if at is None:
            continue
        key = argv[at]
        if key in _DIALECT_VERBS:
            key += " " + next((t for t in argv[at + 1 : i] if t in _DIALECTS), _DEFAULT_DIALECT)
        if key not in verbs:
            continue
        parser, valid = verbs[key]
        if valid(argv[i + 1]):
            parser.error(f"unrecognized argument: -h; did you mean '-a {argv[i + 1]}' (-a / --algorithm)?")


# -----------------------------------------------------------------------------
# CLI entry point
# -----------------------------------------------------------------------------


def main() -> None:
    """
    Console-script entry point: the CLI body runs inside the PyPI update check.
    """
    run_with_update_check("mhl-suite", __version__, _main)


def _add_parsers(
    subparsers: "argparse._SubParsersAction", global_opts: argparse.ArgumentParser
) -> "dict[str, argparse.ArgumentParser]":
    """Every verb's parser; returns those that take -a, by verb (`generate <dialect>` for generate)."""
    generate_p = subparsers.add_parser(
        "generate",
        help="write a new ASC MHL history generation (default) or a classic MHL",
        description="Write an MHL of a directory; the dialect defaults to asc.",
        parents=[global_opts],
    )
    generate_dialects = generate_p.add_subparsers(dest="dialect", required=True, parser_class=_parser)

    generate_asc_p = generate_dialects.add_parser(
        "asc", help="verify data and write a new ASC MHL history generation (default)", parents=[global_opts]
    )
    generate_asc_p.add_argument(
        "path", type=history_path("generate asc"), help="directory to generate a generation for, or a generation .mhl"
    )
    generate_asc_p.add_argument(
        "-a",
        "--algorithm",
        type=parse_asc_algorithms,
        action="append",
        default=None,
        metavar="ALGO[,ALGO...]",
        help=f"hash algorithm: {', '.join(ASC_NAMES)} (default: pre-existing, or {DEFAULT_ALGORITHM})",
    )
    generate_asc_p.add_argument(
        "--directory-hashes",
        action="store_true",
        help="record directory hashes and compare them against the history's",
    )
    _add_exclude_arguments(generate_asc_p, help_suffix=" relative to PATH, recorded in the history from here on")
    generate_asc_p.set_defaults(
        func=lambda a: generate_asc(
            a.path,
            combine_asc_algorithms(a.algorithm),
            a.directory_hashes,
            gather_exclude_patterns(a.exclude, a.exclude_from),
            a.verbose,
        )
    )

    generate_classic_p = generate_dialects.add_parser(
        "classic", help="write a classic MHL of a directory, nothing verified first", parents=[global_opts]
    )
    generate_classic_p.add_argument("path", help="directory to write a classic MHL of")
    generate_classic_p.add_argument(
        "-a",
        "--algorithm",
        type=parse_classic_algorithms,
        action="append",
        default=None,
        metavar="ALGO[,ALGO...]",
        help=f"hash algorithm: {', '.join([*CLASSIC_NAMES, NULL_TAG])} (default: {CLASSIC_DEFAULT_ALGORITHM})",
    )
    generate_classic_p.add_argument(
        "-o",
        "--output-dir",
        dest="output_dir",
        default=None,
        metavar="DIR",
        help="directory to write the MHL into (default: directory root)",
    )
    _add_exclude_arguments(generate_classic_p)
    generate_classic_p.set_defaults(
        func=lambda a: generate_classic(
            a.path,
            combine_classic_algorithms(a.algorithm),
            a.verbose,
            a.output_dir,
            gather_exclude_patterns(a.exclude, a.exclude_from),
        )
    )

    verify_p = subparsers.add_parser("verify", help="verify MHLs, read-only (both dialects)", parents=[global_opts])
    _add_walk_arguments(verify_p, schema=False, root_help="the directory a standalone ASC MHL manifest describes")
    verify_p.add_argument(
        "-a",
        "--algorithm",
        type=parse_verify_selection,
        action="append",
        default=None,
        metavar="ALGO[,ALGO...]",
        help=f"hash algorithm: {', '.join([*ASC_NAMES, VERIFY_ALL])} (default: fastest recorded)",
    )
    verify_p.add_argument(
        "--directory-hashes",
        action="store_true",
        help="also compare recorded directory hashes (ASC MHL only)",
    )
    verify_p.add_argument("--report", action="store_true", help="export a verification report to the target directory")
    verify_p.set_defaults(func=lambda a: _verify_args(verify_p, a))

    diff_p = subparsers.add_parser(
        "diff",
        help="report unknown, missing and size-differing files, no hashing (both dialects)",
        parents=[global_opts],
    )
    _add_walk_arguments(diff_p, schema=False, root_help="the directory a standalone ASC MHL manifest describes")
    _add_exclude_arguments(diff_p, help_suffix=", as given to generate classic (classic MHLs only)")
    diff_p.set_defaults(func=lambda a: _diff_args(diff_p, a))

    flatten_p = subparsers.add_parser(
        "flatten", help="consolidate an ASC MHL history into a packing-list manifest", parents=[global_opts]
    )
    flatten_p.add_argument(
        "path", type=history_path("flatten"), help="directory carrying an ascmhl history, or a generation .mhl"
    )
    flatten_p.add_argument("destination", help="directory to write the packing list and collection into")
    flatten_p.set_defaults(func=lambda a: flatten(a.path, a.destination, a.verbose))

    refactor_p = subparsers.add_parser(
        "refactor",
        help="refactor transfer reports or MHLs into ASC MHL histories (default) or classic MHLs",
        description="Refactor reports or MHLs into another MHL; the dialect defaults to asc.",
        parents=[global_opts],
    )
    dialects = refactor_p.add_subparsers(dest="dialect", required=True, parser_class=_parser)
    for dialect, help_text, source_help in (
        (
            "asc",
            "initiate an ASC MHL history from each job's report, or from classic MHLs and standalone manifests "
            "(default)",
            "transfer reports, or classic MHLs and standalone ASC MHL manifests of one directory "
            "(one generation each, oldest first)",
        ),
        (
            "classic",
            "write a classic MHL from each job's report, or from each ASC MHL history or standalone manifest",
            "transfer reports, or ASC MHL histories (directory, ascmhl folder or generation file) "
            "and standalone ASC MHL manifests",
        ),
    ):
        dialect_p = dialects.add_parser(dialect, help=help_text, parents=[global_opts])
        dialect_p.add_argument(
            "source",
            nargs="+",
            help=f"{source_help}; a ShotPut Pro job's .txt and .csv (same folder, same name) are read together",
        )
        dialect_p.add_argument(
            "--root",
            default=None,
            metavar="DIR",
            help="the directory the source describes (default: for a report, the folder beside it named as its "
            "destination; for a classic MHL, its folder)",
        )
        if dialect == "classic":
            dialect_p.add_argument(
                "-o",
                "--output-dir",
                dest="output_dir",
                default=None,
                metavar="DIR",
                help="directory to write the MHL into (default: directory root)",
            )
            _add_exclude_arguments(dialect_p)
        dialect_p.set_defaults(func=lambda a, p=dialect_p: _refactor_args(p, a))

    rename_p = subparsers.add_parser(
        "rename", help="rename a file or directory and update every MHL that records it", parents=[global_opts]
    )
    rename_p.add_argument("old", help="current path")
    rename_p.add_argument("new", help="new path")
    rename_p.set_defaults(func=lambda a: rename(a.old, a.new, a.verbose))

    xsd_p = subparsers.add_parser("xsd", help="validate against the XML Schema Definition", parents=[global_opts])
    _add_walk_arguments(xsd_p, schema=True)
    xsd_p.set_defaults(func=lambda a: sys.exit(_schema_check(a.path, a.recursive)))

    return {"generate asc": generate_asc_p, "generate classic": generate_classic_p, "verify": verify_p}


def _add_exclude_arguments(parser: argparse.ArgumentParser, *, help_suffix: str = "") -> None:
    """The path-exclusion options shared by `generate asc|classic`, `diff` and `refactor classic`."""
    parser.add_argument(
        "-e",
        "--exclude",
        action="append",
        default=None,
        metavar="PATTERN",
        help=f"exclude pattern (gitignore syntax){help_suffix}",
    )
    parser.add_argument(
        "--exclude-from",
        dest="exclude_from",
        default=None,
        metavar="FILE",
        help="file of exclude patterns, one per line",
    )


def _add_walk_arguments(parser: argparse.ArgumentParser, *, schema: bool, root_help: "str | None" = None) -> None:
    """
    The path and discovery options of verify, diff and xsd: a named
    file is that file, a directory the MHLs whose scope it is, and --recursive
    every one under it. --root (verify, diff) names the media a standalone ASC
    MHL manifest describes.
    """
    if schema:
        parser.add_argument(
            "path",
            type=walk_path(schema=True),
            help="a .mhl manifest or ascmhl_chain/collection .xml, or a directory whose MHL files to check",
        )
    else:
        parser.add_argument(
            "path",
            nargs="?",
            default=".",
            type=walk_path(),
            help="an MHL file, or a directory whose MHLs to take (default: current directory)",
        )
    parser.add_argument("-r", "--recursive", action="store_true", help="search the directory's whole tree for MHLs")
    if root_help is not None:
        parser.add_argument("--root", default=None, metavar="DIR", type=root_path, help=root_help)


def _standalone_pair(parser: argparse.ArgumentParser, a: argparse.Namespace) -> "tuple[Path, Path | None]":
    """
    (directory, manifest) for verify/diff: with --root, the root and `path` as
    its standalone manifest; else `path` and None. What `path` holds is the
    loader's call, but a directory or a History's own file is refused here:
    neither is a standalone manifest, and a History knows its root.
    """
    if a.root is None:
        return a.path, None
    if not a.path.is_file() or is_chain_file(a.path) or isinstance(classify(a.path), AscmhlHistory):
        parser.error(
            f"'{a.path}' is not a standalone ASC MHL manifest\n  --root pairs one with the directory it describes"
        )
    return a.root, a.path


def _verify_args(parser: argparse.ArgumentParser, a: argparse.Namespace) -> None:
    src, manifest = _standalone_pair(parser, a)
    verify(src, a.verbose, combine_selection(a.algorithm), manifest, a.report, a.recursive, a.directory_hashes)


def _diff_args(parser: argparse.ArgumentParser, a: argparse.Namespace) -> None:
    src, manifest = _standalone_pair(parser, a)
    diff(src, a.verbose, manifest, a.recursive, gather_exclude_patterns(a.exclude, a.exclude_from))


def _refactor_args(parser: argparse.ArgumentParser, a: argparse.Namespace) -> None:
    patterns = gather_exclude_patterns(a.exclude, a.exclude_from) if a.dialect == "classic" else ()
    try:
        kinds = [source_kind(source).kind for source in a.source]
    except MhlError as e:
        sys.exit(fail(e))
    if any(kind != REPORT for kind in kinds):
        if REPORT in kinds:
            parser.error("pass transfer reports or MHLs, not both")
        if a.root is not None and not os.path.isdir(a.root):
            sys.exit(fail(f"--root '{a.root}' is not a directory"))
        if a.dialect == "asc":
            refactor_ascmhl_from_mhls(a.source, a.verbose, a.root)
        else:
            if a.root is not None and len(dict.fromkeys(a.source)) > 1:
                parser.error("--root names the directory of one standalone ASC MHL manifest; pass that one only")
            refactor_classic_from_mhls(a.source, a.verbose, a.output_dir, a.root, patterns)
        return
    if a.root is not None and len(group_jobs(a.source)) > 1:
        parser.error("--root names the directory of one job; pass that job's report(s) only")
    if a.dialect == "asc":
        refactor_ascmhl(a.source, a.verbose, a.root)
    else:
        refactor_classic(a.source, a.verbose, a.output_dir, a.root, patterns)


def _main() -> None:
    parser, subparsers, global_opts = build_parser("mhl", metadata("mhl-suite")["Summary"])
    takes_algorithm = _add_parsers(subparsers, global_opts)
    dispatch_bare_argument(parser)
    default_dialect()
    hint_algorithm_flag(
        {
            "generate classic": (takes_algorithm["generate classic"], lambda name: _classic_name(name) is not None),
            "generate asc": (takes_algorithm["generate asc"], lambda name: asc_canonical_name(name) is not None),
            "verify": (takes_algorithm["verify"], lambda name: name == VERIFY_ALL or _verify_name(name) is not None),
        }
    )
    install_signal_handlers()
    try:
        parse_and_run(parser)
    except KeyboardInterrupt as e:
        sys.exit(interrupted(e))


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
