"""
Package-wide fixtures shared across the test suite.

The mhl CLI is driven in-process: the `mhl` fixture swaps sys.argv /
sys.stdout / sys.stderr, calls main(), catches SystemExit, and returns
(exit_code, stdout, stderr), so every test module inherits it.
"""

import io
import sys

import pytest

from mhl_suite.cli import mhl as mhl_tool
from tests.helpers import make_package


@pytest.fixture(autouse=True)
def _no_update_check(monkeypatch):
    """Keep the CLIs' PyPI update check inert for every test (no network, no
    real cache-dir writes). test_update_checker's enabled_env fixture deletes
    the variable again for the tests that exercise the checker itself."""
    monkeypatch.setenv("NO_UPDATE_CHECK", "1")


class _TerminalIO(io.StringIO):
    """A captured stream that reports itself as a terminal."""

    def isatty(self):
        return True


def _invoke(argv, stdout_type=io.StringIO):
    old_argv, old_stdout, old_stderr = sys.argv, sys.stdout, sys.stderr
    sys.argv = ["mhl", *(str(arg) for arg in argv)]
    out, err = stdout_type(), io.StringIO()
    sys.stdout, sys.stderr = out, err
    exit_code = 0
    try:
        try:
            mhl_tool.main()
        except SystemExit as e:
            exit_code = e.code if e.code is not None else 0
    finally:
        sys.argv, sys.stdout, sys.stderr = old_argv, old_stdout, old_stderr
    return exit_code, out.getvalue(), err.getvalue()


@pytest.fixture
def mhl():
    """Execute the mhl CLI in-process and capture."""
    return _invoke


@pytest.fixture
def mhl_tty():
    """
    As `mhl`, with a stdout that is a terminal (the live progress bar branch).
    """
    return lambda argv: _invoke(argv, _TerminalIO)


@pytest.fixture
def live_bars(monkeypatch):
    """
    Every progress bar a CLI run shows: the real _Bar, each instance kept for
    inspection.
    """
    bars = []
    real = mhl_tool._Bar

    def _recording(heading):
        bars.append(real(heading))
        return bars[-1]

    monkeypatch.setattr(mhl_tool, "_Bar", _recording)
    return bars


@pytest.fixture
def package(tmp_path):
    """A generated, clean ASC MHL package with a couple of files."""
    return make_package(tmp_path / "pkg", {"top.txt": b"hello\n", "A/a1.txt": b"aaa\n", "A/a2.txt": b"bbb\n"})
