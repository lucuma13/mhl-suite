"""
Importable test helpers shared across the test suite.

Plain functions only - fixtures live in conftest.py. These are reusable builders
and filesystem models pulled out of the old monolithic CLI test files so the
test modules can share them without importing each other.
"""

import errno
import hashlib
import os
import re
import zlib
from datetime import datetime
from pathlib import Path

import pytest
import xxhash
from lxml import etree

from mhl_suite.algorithms import ALGORITHMS, asc_canonical_name
from mhl_suite.ascmhl_generate import GenerateOptions, generate_ascmhl
from mhl_suite.hashing import get_hashes


def get_hash(filepath, name, on_progress=None):
    """One digest of `filepath` by canonical algorithm name - the single-format reference over get_hashes."""
    return get_hashes(filepath, [ALGORITHMS[name].factory], on_progress=on_progress)[0]


def make_package(root, files, hash_format="xxh64", **options):
    """
    Create *files* (rel path -> bytes) under *root* and generate an ASC MHL
    History for it (appending a generation when one exists).

    Directory hashes are on, so the package carries both file and directory
    hash entries - the latter is what the `-dh` directory-hash verify path
    checks. `options` are further GenerateOptions fields.
    """
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        f = root / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(content)
    options.setdefault("directory_hashes", True)
    result = generate_ascmhl(root, GenerateOptions(algorithms=(hash_format,), **options))
    assert result.generate_code == 0, result.report.notices
    return root


def statuses(report):
    """{relative path: status} for a VerifyReport's per-file outcomes."""
    return {e.path: e.status for e in report.entries}


def terminal(line: str) -> str:
    """A line of local paths as the terminal shows it: with the platform's separator."""
    return line.replace("/", os.sep)


def make_tree(root: Path, spec: dict):
    """Create a directory tree from a {relpath: bytes_or_None_for_dir} spec."""
    root.mkdir(parents=True, exist_ok=True)
    for rel, content in spec.items():
        p = root / rel
        if content is None:
            p.mkdir(parents=True, exist_ok=True)
        else:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(content)


def odd_name(parent: Path, name: str, content: bytes | None = b"data") -> Path:
    """
    Create `parent/name` - a file holding `content`, a directory for None -
    under a name some filesystems refuse (a control character on NTFS, bytes
    that are not UTF-8 on APFS). The test is skipped where this one does.
    """
    if os.name == "nt" and any("\udc80" <= ch <= "\udcff" for ch in name):
        pytest.skip("a Windows name is UTF-16 text: it has no bytes that could fail to decode")
    path = parent / name
    try:
        if content is None:
            path.mkdir()
        else:
            path.write_bytes(content)
    except (OSError, ValueError) as exc:
        pytest.skip(f"the filesystem does not take this name ({getattr(exc, 'strerror', None) or exc})")
    return path


def unlistable(monkeypatch, *directories: Path) -> None:
    """
    Make listing each of `directories` fail as for a missing permission: chmod
    stops neither root nor Windows.
    """
    refused = {os.fspath(directory) for directory in directories}
    real = os.scandir

    def scandir(path="."):
        if os.fspath(path) in refused:
            raise PermissionError(errno.EACCES, "Permission denied", os.fspath(path))
        return real(path)

    monkeypatch.setattr(os, "scandir", scandir)


def sealed_tree(root: Path, spec: dict, *, algorithms=("md5",), **options) -> Path:
    """`spec` under `root` with a History the real generate engine wrote."""
    make_tree(root, spec)
    assert generate_ascmhl(root, GenerateOptions(algorithms=algorithms, **options)).generate_code == 0
    return root


def upload_tree(bucket, root: Path, prefix: str) -> None:
    """
    Every file of `root` as an object of the fake `bucket` under `prefix`, its
    mtime preserved as an upload does.
    """
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        bucket.put(f"{prefix}/{path.relative_to(root).as_posix()}", path.read_bytes(), mtime=path.stat().st_mtime)


def make_mhl_with_size(dest_dir: Path, filename: str, content: bytes, size_override: str | None = None) -> Path:
    """
    Write a file and a matching MHL, optionally overriding the <size> value.

    Uses xxhash64 (the tool's default algorithm) for the digest so tests
    exercise the primary production code path.
    """
    filepath = dest_dir / filename
    filepath.write_bytes(content)

    digest = xxhash.xxh64(content).hexdigest()
    actual_size = str(len(content))
    recorded_size = size_override if size_override is not None else actual_size

    root = etree.Element("hashlist", version="1.1")
    h = etree.SubElement(root, "hash")
    etree.SubElement(h, "file").text = filename
    etree.SubElement(h, "size").text = recorded_size
    etree.SubElement(h, "lastmodificationdate").text = "2026-01-01T00:00:00Z"
    etree.SubElement(h, "xxhash64be").text = digest
    etree.SubElement(h, "hashdate").text = "2026-01-01T00:00:00Z"

    mhl = dest_dir / "test.mhl"
    etree.ElementTree(root).write(str(mhl), xml_declaration=True, encoding="UTF-8")
    return mhl


def asc_hash_record(
    path: str,
    digest: str,
    action: str | None,
    size: int | None = None,
    previous_path: str | None = None,
    fmt: str = "xxh64",
    creation_date: str | None = None,
    last_modification_date: str | None = None,
) -> str:
    """One ASC MHL <hash> block as XML text; action=None omits the attribute, None dates omit theirs."""
    size_attr = f' size="{size}"' if size is not None else ""
    created_attr = f' creationdate="{creation_date}"' if creation_date is not None else ""
    modified_attr = f' lastmodificationdate="{last_modification_date}"' if last_modification_date is not None else ""
    action_attr = f' action="{action}"' if action is not None else ""
    previous = f"\n   <previousPath>{previous_path}</previousPath>" if previous_path is not None else ""
    return f"""  <hash>
   <path{size_attr}{created_attr}{modified_attr}>{path}</path>{previous}
   <{fmt}{action_attr}>{digest}</{fmt}>
  </hash>"""


def make_asc_package(root: Path, generations: list[list[str]], ignore_patterns: list[str] | None = None) -> Path:
    """
    Hand-write an ASC MHL history (oldest generation first, each a list of
    asc_hash_record blocks) with a valid chain file - for spec-conformance
    cases no sealer here can produce (e.g. rename records labeled `verified`
    per spec 5.6.4, or entries missing the action attribute). Data files must
    already exist under `root`.
    """
    ascmhl_dir = Path(root) / "ascmhl"
    ascmhl_dir.mkdir(parents=True, exist_ok=True)
    ignore = ""
    if ignore_patterns:
        patterns = "".join(f"<pattern>{p}</pattern>" for p in ignore_patterns)
        ignore = f"  <ignore>{patterns}</ignore>\n"
    chain_entries = []
    for number, records in enumerate(generations, start=1):
        name = f"{number:04d}_pkg_2026-01-01_00000{number}.mhl"
        body = "\n".join(records)
        data = (
            f'<?xml version="1.0" encoding="UTF-8"?>\n<hashlist version="2.0">\n'
            f" <hashes>\n{body}\n </hashes>\n{ignore}</hashlist>\n"
        ).encode()
        (ascmhl_dir / name).write_bytes(data)
        chain_entries.append(
            f' <hashlist sequencenr="{number}"><path>{name}</path>'
            f"<xxh64>{xxhash.xxh64(data).hexdigest()}</xxh64></hashlist>"
        )
    chain = '<?xml version="1.0" encoding="UTF-8"?>\n<ascmhlchain>\n' + "\n".join(chain_entries) + "\n</ascmhlchain>\n"
    (ascmhl_dir / "ascmhl_chain.xml").write_text(chain)
    return Path(root)


def make_multi_hash_mhl(dest_dir: Path, filename: str, content: bytes, hashes: dict[str, str]) -> Path:
    """
    Write a file and a manifest entry carrying the given {tag: value} hashes.

    Elements are emitted in dict order before a single <hashdate>, letting a
    test pin both which hashes are present and their document order.
    """
    target = dest_dir / filename
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content)

    root = etree.Element("hashlist", version="1.1")
    h = etree.SubElement(root, "hash")
    etree.SubElement(h, "file").text = filename
    etree.SubElement(h, "size").text = str(len(content))
    etree.SubElement(h, "lastmodificationdate").text = "2026-01-01T00:00:00Z"
    for tag, value in hashes.items():
        etree.SubElement(h, tag).text = value
    etree.SubElement(h, "hashdate").text = "2026-01-01T00:00:00Z"

    mhl = dest_dir / "multi.mhl"
    etree.ElementTree(root).write(str(mhl), xml_declaration=True, encoding="UTF-8")
    return mhl


class _FakeEntry:
    """Minimal stand-in for os.DirEntry - only .name is read by the resolver."""

    def __init__(self, name: str) -> None:
        self.name = name


def _sensitive_fs(existing: set[str]):
    """
    Build (lexists, scandir) callables modelling a normalization-sensitive,
    byte-exact filesystem (exFAT/ext4/NTFS) from a set of absolute paths.

    lexists is exact-string membership, so an NFC name and its NFD equivalent
    are distinct entries (the behaviour that cannot be reproduced on the APFS
    host). scandir returns the immediate children of a path and raises OSError
    when the path has none (modelling a file or a missing directory).
    """

    def lexists(p: str) -> bool:
        return p in existing

    def scandir(d: str):
        prefix = d.rstrip(os.sep) + os.sep
        names: list[str] = []
        for p in existing:
            if p.startswith(prefix):
                name = p[len(prefix) :].split(os.sep, 1)[0]
                if name and name not in names:
                    names.append(name)
        if not names:
            raise OSError(20, "Not a directory", d)
        return [_FakeEntry(n) for n in names]

    return lexists, scandir


# -----------------------------------------------------------------------------
# Transfer reports (ShotPut Pro, OffShoot)
# -----------------------------------------------------------------------------

# The digests MHL cannot record, for the unsupported-label cases; every
# representable label resolves through the suite's own mapping and registry.
_UNREPRESENTABLE_HASHERS = {
    "sha256": lambda data: hashlib.sha256(data).hexdigest(),
    "sha2256": lambda data: hashlib.sha256(data).hexdigest(),
    "sha512": lambda data: hashlib.sha512(data).hexdigest(),
    "sha2512": lambda data: hashlib.sha512(data).hexdigest(),
    "crc32": lambda data: f"{zlib.crc32(data):08x}",
}


def _digest(label: str, data: bytes) -> str:
    """The digest a tool would print under `label` (any spelling: "xxHash64", "XXH64BE", "SHA-2 256"...)."""
    name = asc_canonical_name(label)
    if name is None:
        return _UNREPRESENTABLE_HASHERS[re.sub(r"[^a-z0-9]", "", label.lower())](data)
    hasher = ALGORITHMS[name].factory()
    hasher.update(data)
    return hasher.hexdigest()


# The dates every rendered ShotPut report gives its files.
REPORT_CREATED = "2026-09-15T14:29:22+01:00"
REPORT_MODIFIED = "2026-09-15T19:33:34+01:00"


def _local_date(iso: str, day_first: bool) -> str:
    """An ISO-8601 instant as ShotPut's .txt prints it"""
    moment = datetime.fromisoformat(iso)
    if day_first:
        return moment.strftime("%d/%m/%Y, %H:%M")
    return f"{moment.month}/{moment.day}/{moment.year}, {moment.hour % 12 or 12}:{moment:%M} {moment:%p}"


def make_shotput_report(
    report_path: Path,
    source_root: Path,
    destination_roots: list[Path],
    rel_paths: list[str],
    labels: tuple[str, ...] = ("MD5",),
    digests: dict[str, dict[str, str]] | None = None,
    folder_rows: bool = True,
    day_first: bool = True,
    header_dates: bool = True,
) -> Path:
    """
    Render a ShotPut Pro report (.txt or .csv by `report_path`'s suffix) for a
    job that copied `source_root` to `destination_roots`, listing the root
    itself, every directory implied by `rel_paths`, and `rel_paths`. Digests
    are computed from the first root where the path exists on disk (a
    directory row gets the label's digest of nothing, as ShotPut's folder
    hash of an empty folder), unless `digests` overrides {rel: {label: value}}.
    `folder_rows=False` leaves out ShotPut's opt-in root and folder rows.

    Dates: the .csv gets ISO-8601 with an offset (REPORT_MODIFIED/CREATED);
    the .txt prints them in the reporting machine's locale - day-first
    (`15/09/2026, 19:33`) or, with `day_first=False`, US-style
    (`9/15/2026, 7:33 PM`). Its header's Replication Start/Finish Date is
    the transfer date, which for a report rendered now is today (omitted
    with `header_dates=False`); ShotPut writes the report as the transfer
    ends, so that date matching the report file's own is one of the ways
    the reader settles the day/month order.
    """
    layout = []  # (name, rel) in report order: root first, then a dir ahead of its subtree
    seen = set()
    for rel in rel_paths:
        parts = rel.split("/")
        for depth in range(1, len(parts) + 1):
            sub = "/".join(parts[:depth])
            if sub not in seen:
                seen.add(sub)
                layout.append(sub)
    layout = ["", *sorted(layout, key=lambda r: (r.count("/"), r))]
    if not folder_rows:
        layout = [rel for rel in rel_paths if any((root / rel).is_file() for root in (*destination_roots, source_root))]

    def digest_of(rel: str) -> dict[str, str]:
        if digests and rel in digests:
            return digests[rel]
        for root in (*destination_roots, source_root):
            candidate = root / rel if rel else root
            if candidate.is_file():
                return {label: _digest(label, candidate.read_bytes()) for label in labels}
        return {label: _digest(label, b"") for label in labels}

    def side_path(root: Path, rel: str) -> str:
        return str(root / rel) if rel else str(root)

    if report_path.suffix == ".csv":
        lines = [
            ",".join(
                ["Group", "Name", "Path", "Size", "Date Created", "Date Modified", "Status", *labels, "Reference File"]
            )
        ]
        for group, rel in enumerate(layout):
            name = rel.rsplit("/", 1)[-1] if rel else source_root.name
            values = digest_of(rel)
            for root, status in [(source_root, "Offloaded"), *((d, "Verified") for d in destination_roots)]:
                row = [
                    str(group),
                    name,
                    side_path(root, rel),
                    "2 MB",
                    REPORT_CREATED,
                    REPORT_MODIFIED,
                    status,
                    *(values[label] for label in labels),
                    "N/A",
                ]
                lines.append(",".join(f'"{v}"' if "," in v else v for v in row))
        report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return report_path

    created, modified = (_local_date(d, day_first) for d in (REPORT_CREATED, REPORT_MODIFIED))
    facts = f"\tSize: 2 MB\n\tCreated: {created}\n\tModified: {modified}\n"
    today = _local_date(datetime.now().astimezone().isoformat(), day_first).split(",")[0]
    dates = f"\tReplication Start Date: {today}\n\tReplication Finish Date: {today}\n" if header_dates else ""
    blocks = []
    for rel in layout:
        values = digest_of(rel)
        digest_lines = "".join(f"\t{label}: {values[label]}\n" for label in labels)
        block = f"{side_path(source_root, rel)}\n{facts}\tStatus: Offloaded\n{digest_lines}"
        for number, dest in enumerate(destination_roots, start=1):
            block += f"\tDestination {number}: {side_path(dest, rel)}\n"
            block += facts.replace("\t", "\t\t") + "\t\tStatus: Verified\n"
            block += "".join(f"\t\t{label}: {values[label]}\n" for label in labels)
        blocks.append(block)
    root_digests = "".join(f"\t\t{label}: {v}\n" for label, v in digest_of("").items()) if folder_rows else ""
    header = (
        "ShotPutPro by Imagine Products\nReplication Summary\n\nReplication Details\n"
        f"\tReplication: {source_root.name}\n\tFinal Status: Verified\n\tFull Checksum\n{dates}\n"
        "System Details:\n\tmacOS: 26.6.2\n\tApp Version: 2026.3.1\n\n"
        f"Details for root source: {source_root.name}\n\tSource path: {source_root}\n{root_digests}"
        + "".join(f"\t\tDestination {n}: {d}\n" for n, d in enumerate(destination_roots, start=1))
        + "\n"
    )
    report_path.write_text(header + "".join(blocks), encoding="utf-8")
    return report_path


def make_offshoot_report(
    report_path: Path,
    source_root: Path,
    destination_root: Path,
    rel_paths: list[str],
    hash_type: str = "XXH64BE",
    extra_labels: tuple[str, ...] = (),
) -> Path:
    """
    Render an OffShoot transfer log for a job that copied `source_root` to
    `destination_root`: files only, destination-relative paths, exact sizes,
    the primary digest labelled by the header's `Hash type` plus one line per
    extra label.
    """
    blocks = []
    for number, rel in enumerate(rel_paths, start=1):
        data = (destination_root / rel).read_bytes()
        block = (
            f"#{number}: {rel.rsplit('/', 1)[-1]}\nPath: {rel}\nSize: {len(data)} bytes\n"
            f"Hash: {_digest(hash_type, data)}\n"
        )
        block += "".join(f"{label.lower()}: {_digest(label, data)}\n" for label in extra_labels)
        blocks.append(block + "Status: verified\n")
    report_path.write_text(
        "OffShoot 26.2.2 (2045) - macOS 26.6.2\n\n\n"
        f"Source: {source_root}\nDestination: {destination_root}\n\nPreset: \n\n"
        "Started: 18/09/2026, 00:10:16\nFinished: 18/09/2026, 00:10:16\nDuration: 0.1 seconds\n\n"
        f"Total Files Transferred: {len(rel_paths)}\nHash type: {hash_type}\nVerification mode: Transfer\n\n\n"
        "Status: Success\n\n-- Transferred files --\n" + "\n".join(blocks),
        encoding="utf-8",
    )
    return report_path
