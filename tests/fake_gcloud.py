"""
A fake Google Cloud Storage for the bucket tests, in two guises over one
FakeBucket - a directory of objects with a sidecar of per-object metadata
(generation, md5 or none for a composite, timeCreated, preserved mtime):

  * FakeStore - the in-process mhl_suite.gcloud.Store, for mhl_suite.bucket's
    engine-level tests: no subprocess, no PATH.
  * main() - the `gcloud` the conftest `fake_gcloud` fixture puts first on PATH,
    serving `storage ls --json` (with `-r`, and one level without), `rsync -r
    --exclude`, `cp --if-generation-match` and `rm` with gcloud's output and error texts (the
    listing shape of tests/fixtures/gcloud_ls_example.json, the 412 text, the
    not-logged-in text), for mhl_suite.gcloud.GcloudStore and the CLI.

Environment of the script: MHL_FAKE_GCS_ROOT (a directory with one FakeBucket
per bucket name), MHL_FAKE_GCS_LOG (every argv appended as a JSON line, for
argv-pinning tests), MHL_FAKE_GCS_NO_ACCOUNT (set: every call fails as gcloud
does with no active account).
"""

import base64
import hashlib
import json
import os
import re
import shutil
import sys
from datetime import UTC, datetime
from pathlib import Path

from mhl_suite.errors import MhlError
from mhl_suite.gcloud import MANIFESTS_ONLY_EXCLUDE, BucketEntry, BucketUrl, PreconditionFailed, parse_listing

META_FILE = ".objects.json"
FIRST_GENERATION = 1791810000000000  # the magnitude GCS uses: microseconds since the epoch

NOT_FOUND = "{url} not found: 404."
NO_OBJECTS = "One or more URLs matched no objects."
PRECONDITION = "HTTPError 412: At least one of the pre-conditions you specified did not hold."
NO_ACCOUNT = (
    "You do not currently have an active account selected.\nPlease run:\n\n  $ gcloud auth login\n\n"
    "to obtain new credentials."
)
# gcloud writes this to stderr on the corp machines whenever it repairs the
# Puppet-emptied certificate config; the error parser must look past it.
NOISE = "Created enterprise-certificate-proxy configuration file [/etc/certificate_config.json]."


class GenerationMismatch(Exception):
    """A conditional put refused."""


class FakeGcs:
    """What the `fake_gcloud` fixture hands a test: the buckets directory and the calls the script saw."""

    def __init__(self, buckets: Path, log: Path) -> None:
        self.buckets = buckets
        self.log = log

    def bucket(self, name: str) -> "FakeBucket":
        return FakeBucket(self.buckets / name)

    @property
    def calls(self) -> list[list[str]]:
        """Every argv the fake gcloud was run with, in order."""
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines() if line]


class FakeBucket:
    """One bucket: objects as files under `root`, their metadata in `.objects.json`."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)
        self._meta_path = root / META_FILE

    @property
    def name(self) -> str:
        return self.root.name

    def _load(self) -> dict:
        if self._meta_path.exists():
            return json.loads(self._meta_path.read_text(encoding="utf-8"))
        return {"next": FIRST_GENERATION, "objects": {}}

    def _save(self, meta: dict) -> None:
        self._meta_path.write_text(json.dumps(meta, indent=1), encoding="utf-8")

    def put(
        self,
        name: str,
        data: bytes,
        *,
        composite: bool = False,
        mtime: float | None = None,
        time_created: str | None = None,
        if_generation_match: int | None = None,
    ) -> int:
        """Write an object and return its new generation; GenerationMismatch when the precondition fails."""
        meta = self._load()
        current = meta["objects"].get(name, {}).get("generation", 0)
        if if_generation_match is not None and if_generation_match != current:
            raise GenerationMismatch(name)
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        generation = meta["next"]
        meta["next"] += 1
        now = datetime.now(UTC).isoformat(timespec="microseconds")
        meta["objects"][name] = {
            "generation": generation,
            "md5": None if composite else base64.b64encode(hashlib.md5(data).digest()).decode("ascii"),
            "size": len(data),
            "timeCreated": time_created or now,
            "updated": now,
            "mtime": None if mtime is None else int(mtime),
        }
        self._save(meta)
        return generation

    def delete(self, name: str) -> bool:
        meta = self._load()
        if name not in meta["objects"]:
            return False
        del meta["objects"][name]
        self._save(meta)
        (self.root / name).unlink()
        return True

    def generation(self, name: str) -> int:
        return self._load()["objects"].get(name, {}).get("generation", 0)

    def read(self, name: str) -> bytes:
        return (self.root / name).read_bytes()

    def names(self, prefix: str = "") -> list[str]:
        """The object names `gcloud storage ls -r gs://bucket/prefix` would list, sorted."""
        return sorted(
            name for name in self._load()["objects"] if not prefix or name == prefix or name.startswith(prefix + "/")
        )

    def listing(self, prefix: str = "") -> list[dict]:
        """The `ls -r --json` items for `prefix`: one `prefix` item per folder, one `cloud_object` per object."""
        names = self.names(prefix)
        if not names:
            return []
        folders: set[str] = set()
        for name in names:
            parts = name.split("/")
            for depth in range(1, len(parts)):
                folders.add("/".join(parts[:depth]) + "/")
        return self._items(
            [f for f in sorted(folders) if not prefix or f.startswith(prefix + "/") or f == prefix + "/"], names
        )

    def children(self, prefix: str = "") -> list[dict]:
        """
        The `ls --json` items for `prefix` without `-r`, as gcloud lists them:
        the object `prefix` names, or - for a folder - its objects and the
        folders directly in it, one `prefix` item each.
        """
        objects = self._load()["objects"]
        if prefix in objects:
            return self._items([], [prefix])
        below = [n for n in self.names(prefix) if n != prefix]
        head = len(prefix) + 1 if prefix else 0
        own = [n for n in below if "/" not in n[head:]]
        folders = sorted({n[:head] + n[head:].partition("/")[0] + "/" for n in below if "/" in n[head:]})
        return self._items(folders, own)

    def _items(self, folders: list[str], names: list[str]) -> list[dict]:
        objects = self._load()["objects"]
        items: list[dict] = [{"url": f"gs://{self.name}/{folder}", "type": "prefix"} for folder in folders]
        for name in names:
            info = objects[name]
            metadata = {
                "bucket": self.name,
                "contentType": "application/octet-stream",
                "crc32c": "AAAAAA==",
                "etag": "CMLWt9XEtJcDEAE=",
                "generation": str(info["generation"]),
                "id": f"{self.name}/{name}/{info['generation']}",
                "kind": "storage#object",
                "metageneration": "1",
                "name": name,
                "size": str(info["size"]),
                "storageClass": "STANDARD",
                "timeCreated": info["timeCreated"],
                "updated": info["updated"],
            }
            if info["md5"] is not None:
                metadata["md5Hash"] = info["md5"]
            else:
                metadata["componentCount"] = 2
            if info["mtime"] is not None:
                metadata["metadata"] = {"goog-reserved-file-mtime": str(info["mtime"])}
            items.append(
                {"url": f"gs://{self.name}/{name}#{info['generation']}", "type": "cloud_object", "metadata": metadata}
            )
        return items

    def rsync(self, prefix: str, dest: Path, exclude: str | None) -> list[str]:
        """
        `rsync -r gs://bucket/prefix dest [--exclude]`: every object under
        `prefix` whose path relative to it the exclude regex does not
        re.match (gcloud's rule), copied to its relative place under `dest`.
        """
        copied = []
        pattern = re.compile(exclude) if exclude else None
        for name in self.names(prefix):
            rel = name[len(prefix) + 1 :] if prefix else name
            if not rel or (pattern is not None and pattern.match(rel)):
                continue
            target = dest / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(self.root / name, target)
            copied.append(name)
        return copied


def entry_of(bucket: FakeBucket, name: str) -> BucketEntry:
    """The BucketEntry the real parser makes of one object's listing."""
    return next(e for e in parse_listing(json.dumps(bucket.listing(name))) if e.name == name)


# -----------------------------------------------------------------------------
# The in-process Store
# -----------------------------------------------------------------------------


class FakeStore:
    """mhl_suite.gcloud.Store over FakeBuckets under `buckets`, every write remembered."""

    def __init__(self, buckets: Path) -> None:
        self.buckets = buckets
        self.puts: list[tuple[str, int]] = []  # (object URL, generation it was conditioned on)
        self.deleted: list[str] = []

    def bucket(self, name: str) -> FakeBucket:
        return FakeBucket(self.buckets / name)

    def children(self, url: BucketUrl) -> list[BucketEntry]:
        return parse_listing(json.dumps(self.bucket(url.bucket).children(url.prefix)))

    def list(self, url: BucketUrl) -> list[BucketEntry]:
        items = self.bucket(url.bucket).listing(url.prefix)
        if not items:
            raise MhlError("not found", subject=url)
        return parse_listing(json.dumps(items))

    def fetch(self, url: BucketUrl, into: Path) -> None:
        self.bucket(url.bucket).rsync(url.prefix, into, MANIFESTS_ONLY_EXCLUDE)

    def put(self, path: Path, target: str, *, if_generation_match: int) -> None:
        url = BucketUrl.parse(target)
        try:
            self.bucket(url.bucket).put(url.prefix, path.read_bytes(), if_generation_match=if_generation_match)
        except GenerationMismatch as exc:
            raise PreconditionFailed(PRECONDITION, subject=target) from exc
        self.puts.append((target, if_generation_match))

    def delete(self, target: str) -> None:
        url = BucketUrl.parse(target)
        self.bucket(url.bucket).delete(url.prefix)
        self.deleted.append(target)


# -----------------------------------------------------------------------------
# The gcloud on PATH
# -----------------------------------------------------------------------------


def _fail(verb: str, text: str) -> int:
    sys.stderr.write(f"ERROR: (gcloud.storage.{verb}) {text}\n")
    return 1


def _split(url: str) -> tuple[str, str]:
    parsed = BucketUrl.parse(url)
    return parsed.bucket, parsed.prefix


def main(argv: list[str]) -> int:
    root = Path(os.environ["MHL_FAKE_GCS_ROOT"])
    if log := os.environ.get("MHL_FAKE_GCS_LOG"):
        with open(log, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(argv) + "\n")
    sys.stderr.write(NOISE + "\n")
    if os.environ.get("MHL_FAKE_GCS_NO_ACCOUNT"):
        return _fail(argv[1] if len(argv) > 1 else "ls", NO_ACCOUNT)
    if text := os.environ.get("MHL_FAKE_GCS_ERROR"):
        return _fail(argv[1] if len(argv) > 1 else "ls", text)
    args = [a for a in argv if a not in ("--quiet", "--verbosity=error")]
    if args[:1] != ["storage"]:
        sys.stderr.write("ERROR: (gcloud) Invalid choice.\n")
        return 2
    verb, rest = args[1], args[2:]
    if verb == "ls":
        url = next(a for a in rest if a.startswith("gs://"))
        bucket_name, prefix = _split(url)
        if not (root / bucket_name).is_dir():
            sys.stdout.write(f'[\n{{\n  "url": "{url}/",\n  "type": "unknown"\n}}')
            return _fail(verb, NOT_FOUND.format(url=url))
        fake = FakeBucket(root / bucket_name)
        items = fake.listing(prefix) if "-r" in rest else fake.children(prefix)
        if not items:
            return _fail(verb, NO_OBJECTS)
        sys.stdout.write(json.dumps(items, indent=2) + "\n")
        return 0
    if verb == "rsync":
        positional = [a for a in rest if not a.startswith("-")]
        exclude = next((a[len("--exclude=") :] for a in rest if a.startswith("--exclude=")), None)
        source, dest = positional
        bucket_name, prefix = _split(source)
        if not (root / bucket_name).is_dir():
            return _fail(verb, NOT_FOUND.format(url=source))
        for name in FakeBucket(root / bucket_name).rsync(prefix, Path(dest), exclude):
            sys.stdout.write(f"Copying gs://{bucket_name}/{name} to file://{dest}\n")
        return 0
    if verb == "cp":
        positional = [a for a in rest if not a.startswith("-")]
        match = next((a[len("--if-generation-match=") :] for a in rest if a.startswith("--if-generation-match=")), None)
        source, target = positional
        bucket_name, name = _split(target)
        try:
            FakeBucket(root / bucket_name).put(
                name, Path(source).read_bytes(), if_generation_match=None if match is None else int(match)
            )
        except GenerationMismatch:
            return _fail(verb, PRECONDITION)
        return 0
    if verb == "rm":
        bucket_name, name = _split(rest[-1])
        if not FakeBucket(root / bucket_name).delete(name):
            return _fail(verb, f"The following URLs matched no objects or files:\n-{rest[-1]}")
        return 0
    sys.stderr.write(f"ERROR: (gcloud.storage) Invalid choice: '{verb}'.\n")
    return 2


if __name__ == "__main__":  # pragma: no cover - the fixture's launcher imports main
    sys.exit(main(sys.argv[1:]))
