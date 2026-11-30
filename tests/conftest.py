"""
Package-wide fixtures shared across the test suite.

The mhl CLI is driven in-process: the `mhl` fixture is mhl_suite.testing's
invoke_mhl - it swaps sys.argv / sys.stdout / sys.stderr, calls main(), catches
SystemExit, and returns (exit_code, stdout, stderr) - so every test module
inherits it.
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from mhl_suite.cli import toolkit
from mhl_suite.testing import invoke_mhl
from tests.fake_gcloud import FakeGcs
from tests.helpers import make_package


@pytest.fixture(autouse=True)
def _no_update_check(monkeypatch):
    """Keep the CLIs' PyPI update check inert for every test (no network, no
    real cache-dir writes). test_update_checker's enabled_env fixture deletes
    the variable again for the tests that exercise the checker itself."""
    monkeypatch.setenv("NO_UPDATE_CHECK", "1")


@pytest.fixture
def mhl():
    """Execute the mhl CLI in-process and capture."""
    return invoke_mhl


@pytest.fixture
def mhl_process():
    """
    Run the mhl CLI as a process of its own - the one way to see what the
    interpreter's start-up and the real streams' encoding do - and return the
    CompletedProcess, its output as bytes. `env` is laid over the environment.
    With `reader_gone`, stdout is a pipe nobody reads any more.
    """

    def run(argv, env=None, *, reader_gone=False):
        command = [sys.executable, "-m", "mhl_suite.cli.mhl", *(os.fspath(arg) for arg in argv)]
        environ = {**os.environ, **(env or {})}
        if not reader_gone:
            return subprocess.run(command, capture_output=True, env=environ, check=False)
        reader, writer = os.pipe()
        os.close(reader)
        try:
            return subprocess.run(command, stdout=writer, stderr=subprocess.PIPE, env=environ, check=False)
        finally:
            os.close(writer)

    return run


@pytest.fixture
def mhl_tty():
    """
    As `mhl`, with a stdout that is a terminal (the live progress bar branch).
    """
    return lambda argv: invoke_mhl(argv, tty=True)


@pytest.fixture
def live_bars(monkeypatch):
    """
    Every progress bar a CLI run shows: the real Bar, each instance kept for
    inspection.
    """
    bars = []
    real = toolkit.Bar

    def _recording(heading):
        bars.append(real(heading))
        return bars[-1]

    monkeypatch.setattr(toolkit, "Bar", _recording)
    return bars


@pytest.fixture
def package(tmp_path):
    """A generated, clean ASC MHL package with a couple of files."""
    return make_package(tmp_path / "pkg", {"top.txt": b"hello\n", "A/a1.txt": b"aaa\n", "A/a2.txt": b"bbb\n"})


@pytest.fixture
def fake_gcloud(tmp_path, monkeypatch):
    """
    A `gcloud` first on PATH - tests/fake_gcloud.py's main, launched through
    this interpreter (and a gcloud.cmd beside it, the name shutil.which finds
    on Windows) - serving `storage ls/rsync/cp/rm` from fake buckets under a
    tmp directory. Returns the FakeGcs handle: its buckets, the calls it saw.
    """
    buckets = tmp_path / "buckets"
    buckets.mkdir()
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "gcloud-calls.jsonl"
    repo_root = Path(__file__).resolve().parent.parent
    body = (
        f"import sys\nsys.path.insert(0, {str(repo_root)!r})\n"
        "from tests.fake_gcloud import main\nsys.exit(main(sys.argv[1:]))\n"
    )
    script = bin_dir / "fake_gcloud_main.py"
    script.write_text(body, encoding="utf-8")
    launcher = bin_dir / "gcloud"
    launcher.write_text(f"#!{sys.executable}\n{body}", encoding="utf-8")
    launcher.chmod(0o755)
    (bin_dir / "gcloud.cmd").write_text(f'@"{sys.executable}" "{script}" %*\r\n', encoding="utf-8")
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    monkeypatch.setenv("MHL_FAKE_GCS_ROOT", str(buckets))
    monkeypatch.setenv("MHL_FAKE_GCS_LOG", str(log))
    monkeypatch.delenv("MHL_FAKE_GCS_NO_ACCOUNT", raising=False)
    return FakeGcs(buckets, log)
