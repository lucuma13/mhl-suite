"""
Test builders for suites that drive the `mhl` CLI: run it in-process and
capture, seal a directory through it, write a minimal classic MHL by hand.
"""

import io
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from lxml import etree

from mhl_suite.cli import mhl as mhl_tool

if TYPE_CHECKING:
    from collections.abc import Callable


class TerminalIO(io.StringIO):
    """A captured stream that reports itself as a terminal."""

    def isatty(self) -> bool:
        return True


def invoke_mhl(argv: "list[object]", *, tty: bool = False) -> tuple[int, str, str]:
    """
    Run the mhl CLI in-process on `argv` (the arguments after `mhl`, str()'d)
    with sys.stdout / sys.stderr captured, and return (exit code, stdout,
    stderr). With `tty` stdout claims to be a terminal, which is the live
    progress bar branch.
    """
    old_argv, old_stdout, old_stderr = sys.argv, sys.stdout, sys.stderr
    sys.argv = ["mhl", *(str(arg) for arg in argv)]
    out, err = (TerminalIO() if tty else io.StringIO()), io.StringIO()
    sys.stdout, sys.stderr = out, err
    exit_code = 0
    try:
        try:
            mhl_tool.main()
        except SystemExit as e:
            exit_code = int(e.code) if isinstance(e.code, int) else 0 if e.code is None else 1
    finally:
        sys.argv, sys.stdout, sys.stderr = old_argv, old_stdout, old_stderr
    return exit_code, out.getvalue(), err.getvalue()


def seal_helper(mhl: "Callable[[list[object]], tuple[int, str, str]]", path: Path, algo: str = "md5") -> Path:
    """
    Seal `path` with `generate classic -a <algo>` through `mhl` (invoke_mhl, or
    a fixture over it) and return the manifest's path.
    """
    rc, _, _ = mhl(["generate", "classic", str(path), "-a", algo])
    assert rc == 0  # noqa: S101 - a builder for tests
    return next(path.glob("*.mhl"))


def make_mhl(dest_dir: Path, entries: list[dict]) -> Path:
    """
    Write a minimal classic MHL (`manual.mhl` in `dest_dir`) referencing the
    given entries; each dict carries 'file', 'size' and 'md5'.
    """
    root = etree.Element("hashlist", version="1.1")
    for e in entries:
        h = etree.SubElement(root, "hash")
        etree.SubElement(h, "file").text = e["file"]
        etree.SubElement(h, "size").text = e["size"]
        etree.SubElement(h, "lastmodificationdate").text = "2025-01-01T00:00:00Z"
        etree.SubElement(h, "md5").text = e["md5"]
        etree.SubElement(h, "hashdate").text = "2025-01-01T00:00:00Z"
    mhl = dest_dir / "manual.mhl"
    etree.ElementTree(root).write(str(mhl), xml_declaration=True, encoding="UTF-8")
    return mhl
