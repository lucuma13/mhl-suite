"""
Google Cloud Storage through the gcloud CLI: what `mhl verify gs://…` and `mhl
generate gs://…` read a bucket with, and append through.

mhl-suite carries no HTTP client and no credentials: every call is a `gcloud
storage` subprocess - `ls --json` for the listing (`-r` for a run's prefix, one
level for the subset inference's walk up the prefixes), one `rsync` that brings
the manifests (`ascmhl/` folders and `.mhl` objects, nothing else) down to a temp
directory, `cp` with `--if-generation-match` for the generation appended, `rm`
for its take-back. gcloud is an optional *prerequisite*, resolved only when an
argument starts with `gs://`; authentication, proxies and Context-Aware Access
are its business. No media byte ever moves: the engine compares the recorded md5
with each object's `md5Hash` metadata (mhl_suite.bucket).

Three layers:
  * BucketUrl - `gs://bucket/prefix` taken apart, the object names under it.
  * BucketEntry / parse_listing - the listing reduced to what the engine needs;
    the JSON shape is pinned by tests/fixtures/gcloud_ls_example.json, a real
    `gcloud storage ls -r --json` capture.
  * Store / GcloudStore - the five calls, as a Protocol so another transport (a
    fake in the tests, an external consumer's own) drops in.

Errors surface as MhlError with gcloud's own reason as the text: not installed
(2), not logged in (1), not found (2), anything else (1).
"""

import base64
import json
import os
import shutil
import subprocess
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Protocol

from mhl_suite._exit_codes import ExitCode
from mhl_suite.errors import MhlError

if TYPE_CHECKING:
    from pathlib import Path

SCHEME = "gs://"
GCLOUD_INSTALL_URL = "https://cloud.google.com/sdk/docs/install"

# The rsync exclude that fetches the manifests and nothing else: the content of
# every `ascmhl/` folder at any depth (a History) and every `.mhl` object (a
# classic manifest, or a loose ASC MHL one). `gcloud storage rsync --exclude`
# takes Python regexes and re.match()es each one against the object's path
# relative to the source container, so two negative look-aheads keep exactly
# those. No leading `^`: re.match anchors already, and `^` is cmd.exe's escape
# character, which gcloud.cmd on Windows would swallow.
MANIFESTS_ONLY_EXCLUDE = r"(?!(.*/)?ascmhl/)(?!.*\.(?i:mhl)$).*"

_MD5_LENGTH = 16
NO_OBJECTS = "matched no objects"


def is_bucket_url(text: str) -> bool:
    """True for a `gs://…` argument."""
    return text.startswith(SCHEME)


@dataclass(frozen=True)
class BucketUrl:
    """
    A bucket and a prefix under it - the "directory" a run works on. `prefix` is
    posix with no leading or trailing slash, '' for the bucket root.
    """

    bucket: str
    prefix: str = ""

    @classmethod
    def parse(cls, text: str) -> "BucketUrl":
        """
        `gs://bucket[/prefix[/]]` taken apart; ValueError when it is not one.
        """
        if not is_bucket_url(text):
            raise ValueError(f"'{text}' is not a {SCHEME} URL")
        bucket, _, prefix = text[len(SCHEME) :].partition("/")
        if not bucket:
            raise ValueError(f"'{text}' names no bucket")
        prefix = prefix.strip("/")
        if prefix and any(part in ("", ".", "..") for part in prefix.split("/")):
            raise ValueError(f"'{text}' is not a plain prefix")
        return cls(bucket, prefix)

    def __str__(self) -> str:
        return f"{SCHEME}{self.bucket}/{self.prefix}" if self.prefix else f"{SCHEME}{self.bucket}"

    @property
    def name(self) -> str:
        """
        The folder name a History here goes by: the prefix's last component,
        else the bucket.
        """
        return self.prefix.rpartition("/")[2] if self.prefix else self.bucket

    def relative(self, object_name: str) -> "str | None":
        """
        `object_name` relative to the prefix, or None when it is not under it.
        """
        if not self.prefix:
            return object_name
        if object_name == self.prefix:
            return ""
        if object_name.startswith(self.prefix + "/"):
            return object_name[len(self.prefix) + 1 :]
        return None

    def object_name(self, rel: str) -> str:
        """The bucket-relative name of the object at `rel` under the prefix."""
        if not rel:
            return self.prefix
        return f"{self.prefix}/{rel}" if self.prefix else rel

    def object_url(self, rel: str) -> str:
        """The `gs://` URL of the object at `rel` under the prefix."""
        return f"{SCHEME}{self.bucket}/{self.object_name(rel)}"

    def join(self, rel: str) -> "BucketUrl":
        """The prefix `rel` below this one (itself for '' or '.')."""
        rel = rel.strip("/")
        if rel in ("", "."):
            return self
        return BucketUrl(self.bucket, self.object_name(rel))


@dataclass(frozen=True)
class BucketEntry:
    """
    One listed object, or a folder. `md5` is the object's `md5Hash` as lowercase
    hex, None when GCS stores none. `mtime` is the modification time a local
    tree would show for it: the `goog-reserved-file-mtime` an upload preserves
    from the source file, else `updated`.
    """

    name: str
    size: int = 0
    generation: int = 0
    md5: "str | None" = None
    time_created: "str | None" = None
    mtime: float = 0.0

    @property
    def is_folder(self) -> bool:
        return self.name.endswith("/")


def md5_hex(md5_hash: str) -> str:
    """
    The 32 hex digits of a base64 `md5Hash`; ValueError for anything that is not
    16 bytes of base64.
    """
    try:
        raw = base64.b64decode(md5_hash, validate=True)
    except ValueError as exc:
        raise ValueError(f"md5Hash {md5_hash!r} is not base64") from exc
    if len(raw) != _MD5_LENGTH:
        raise ValueError(f"md5Hash {md5_hash!r} is not an md5 digest")
    return raw.hex()


def _epoch(text: "str | None") -> float:
    """
    An RFC 3339 timestamp as seconds since the epoch, 0.0 when absent or
    unreadable.
    """
    if not text:
        return 0.0
    try:
        return datetime.fromisoformat(text).timestamp()
    except ValueError:
        return 0.0


def _object_entry(metadata: "dict[str, object]") -> BucketEntry:
    custom = metadata.get("metadata")
    file_mtime = custom.get("goog-reserved-file-mtime") if isinstance(custom, dict) else None
    md5_hash = metadata.get("md5Hash")
    created = metadata.get("timeCreated")
    return BucketEntry(
        name=str(metadata["name"]),
        size=int(str(metadata.get("size", 0))),
        generation=int(str(metadata.get("generation", 0))),
        md5=md5_hex(str(md5_hash)) if md5_hash else None,
        time_created=str(created) if created else None,
        mtime=float(str(file_mtime)) if file_mtime else _epoch(str(metadata.get("updated") or created or "")),
    )


def parse_listing(text: str) -> list[BucketEntry]:
    """
    The entries of a `gcloud storage ls -r --json` output: every cloud object
    with its metadata, every listing prefix as a folder. Items of another type
    are left out. ValueError for output that is not the listing shape.
    """
    try:
        items = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"not JSON: {exc}") from exc
    if not isinstance(items, list):
        raise ValueError("not a JSON array")
    entries: list[BucketEntry] = []
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("an item is not an object")
        kind = item.get("type")
        try:
            if kind == "prefix":
                url = str(item["url"])
                entries.append(BucketEntry(name=url[len(SCHEME) :].partition("/")[2]))
            elif kind == "cloud_object":
                metadata = item["metadata"]
                if not isinstance(metadata, dict):
                    raise TypeError("metadata is not an object")
                entries.append(_object_entry(metadata))
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"item {item.get('url', '?')}: {exc}") from exc
    return entries


# -----------------------------------------------------------------------------
# The store
# -----------------------------------------------------------------------------


class PreconditionFailed(MhlError):
    """
    A conditional write refused: the object's generation was not the one
    expected (HTTP 412).
    """

    code = ExitCode.ERROR


class Store(Protocol):
    """
    The five calls a bucket run makes. `list` is every entry under the prefix;
    `children` the entries one level down - the prefix's own objects and the
    prefixes directly below it, or the object `url` itself names - empty when
    nothing is there; `fetch` brings the manifests under it - `ascmhl/` folders
    and `.mhl` objects at their relative places, nothing else - into the
    directory `into`; `put` writes a local file to an object URL only if the
    object's generation is `if_generation_match` (0: must not exist), raising
    PreconditionFailed otherwise; `delete` removes an object. Each raises
    MhlError for whatever the transport cannot do.
    """

    def children(self, url: BucketUrl) -> list[BucketEntry]: ...

    def list(self, url: BucketUrl) -> list[BucketEntry]: ...

    def fetch(self, url: BucketUrl, into: "Path") -> None: ...

    def put(self, path: "Path", target: str, *, if_generation_match: int) -> None: ...

    def delete(self, target: str) -> None: ...


class GcloudStore:
    """The Store over the gcloud CLI (see module docstring)."""

    def __init__(self, binary: str) -> None:
        self.binary = binary

    @classmethod
    def resolve(cls, url: BucketUrl) -> "GcloudStore":
        """
        The store over the `gcloud` on PATH (gcloud.cmd on Windows), or the
        error for a machine without one.
        """
        binary = shutil.which("gcloud")
        if binary is None:
            raise MhlError("needs the gcloud CLI on PATH", subject=url, hint=f"Install it: {GCLOUD_INSTALL_URL}")
        return cls(binary)

    def _run(self, *args: str) -> "subprocess.CompletedProcess[str]":
        """
        One non-interactive `gcloud storage` call, both streams captured;
        gcloud's own progress is never shown.
        """
        env = {**os.environ, "CLOUDSDK_CORE_DISABLE_PROMPTS": "1"}
        return subprocess.run(
            [self.binary, "storage", *args, "--quiet", "--verbosity=error"],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            check=False,
        )

    @staticmethod
    def _parsed(stdout: str, url: BucketUrl) -> list[BucketEntry]:
        try:
            return parse_listing(stdout)
        except ValueError as exc:
            raise MhlError(f"listing could not be read: {exc}", subject=url, code=ExitCode.ERROR) from exc

    def children(self, url: BucketUrl) -> list[BucketEntry]:
        proc = self._run("ls", "--json", str(url))
        if proc.returncode:
            if NO_OBJECTS in _error_reason(proc).lower():
                return []  # nothing at that name: a step of the walk up, not a failure
            raise _failure(proc, str(url), "listed")
        return self._parsed(proc.stdout, url)

    def list(self, url: BucketUrl) -> list[BucketEntry]:
        proc = self._run("ls", "-r", "--json", str(url))
        if proc.returncode:
            raise _failure(proc, str(url), "listed")
        return self._parsed(proc.stdout, url)

    def fetch(self, url: BucketUrl, into: "Path") -> None:
        proc = self._run("rsync", "-r", str(url), os.fspath(into), f"--exclude={MANIFESTS_ONLY_EXCLUDE}")
        if proc.returncode:
            raise _failure(proc, str(url), "fetched")

    def put(self, path: "Path", target: str, *, if_generation_match: int) -> None:
        proc = self._run(
            "cp",
            f"--if-generation-match={if_generation_match}",
            "--content-type=application/xml",
            os.fspath(path),
            target,
        )
        if proc.returncode:
            raise _failure(proc, target, "written")

    def delete(self, target: str) -> None:
        proc = self._run("rm", target)
        if proc.returncode:
            raise _failure(proc, target, "deleted")


def _error_reason(proc: "subprocess.CompletedProcess[str]") -> str:
    """
    gcloud's reason for a failed call: its first `ERROR:` line without the
    `(gcloud.storage.<verb>)` tag, else the last line it wrote, else the exit
    status.
    """
    lines = [line.strip() for line in proc.stderr.splitlines() if line.strip()]
    for line in lines:
        if line.startswith("ERROR:"):
            text = line[len("ERROR:") :].strip()
            if text.startswith("(") and ") " in text:
                text = text.split(") ", 1)[1]
            return text
    return lines[-1] if lines else f"gcloud exited with status {proc.returncode}"


def _failure(proc: "subprocess.CompletedProcess[str]", subject: str, verb: str) -> MhlError:
    """The MhlError for a failed gcloud call, by what gcloud said."""
    reason = _error_reason(proc)
    lowered = reason.lower()
    if "active account" in lowered:
        return MhlError("gcloud is not logged in", hint="Run: gcloud auth login", code=ExitCode.ERROR)
    if NO_OBJECTS in lowered or "not found: 404" in lowered:
        return MhlError("not found", subject=subject)
    if "412" in reason or "precondition" in lowered:
        return PreconditionFailed(reason, subject=subject)
    return MhlError(f"could not be {verb}: {reason}", subject=subject, code=ExitCode.ERROR)
