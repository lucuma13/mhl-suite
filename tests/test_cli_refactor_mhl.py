"""
`mhl refactor` with MHL sources: an MHL rewritten in the other dialect from its
recorded digests, no media read.

TestRefactorMhlContract runs what both directions share (the disk check, no
media read, the refusals) against both; the other classes pin what each writes.
"""

import errno
import hashlib
import re
import shutil
from types import SimpleNamespace

import pytest
import xxhash
from lxml import etree

from mhl_suite import hashing, refactor_mhl
from tests.helpers import make_tree, terminal

NS = "{urn:ASC:MHL:v2.0}"
FILES = {"Clips/a.mov": b"data of a", "b.txt": b"data of b"}


def _digests(data: bytes) -> dict:
    be = xxhash.xxh64(data).hexdigest()
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "xxhash64be": be,
        "xxhash64": bytes.fromhex(be)[::-1].hex(),
    }


def write_classic(path, root, rels, *, startdate="2026-01-01T10:00:00Z", tags=("md5", "xxhash64be"), digests=None):
    """
    A classic MHL at `path` listing `rels` under `root` as an offload tool
    writes one (paths relative to the MHL's folder). `digests` overrides a
    file's digests by tag.
    """
    folder = path.parent
    hashes = []
    for rel in rels:
        data = (root / rel).read_bytes()
        values = {**_digests(data), **(digests or {}).get(rel, {})}
        listed = (root / rel).relative_to(folder).as_posix()
        elements = "".join(f"<{tag}>{values[tag]}</{tag}>" for tag in tags)
        hashes.append(
            f"<hash><file>{listed}</file><size>{len(data)}</size>"
            f"<lastmodificationdate>2025-12-31T09:00:00Z</lastmodificationdate>"
            f"{elements}<hashdate>{startdate}</hashdate></hash>"
        )
    path.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n<hashlist version="1.1">'
        "<creatorinfo><username>u</username><hostname>h</hostname><tool>Offloader 1.0</tool>"
        f"<startdate>{startdate}</startdate><finishdate>{startdate}</finishdate></creatorinfo>"
        f"{''.join(hashes)}</hashlist>\n"
    )
    return path


def _generations(root):
    return sorted((root / "ascmhl").glob("*.mhl"))


def _hashes(manifest):
    """{path: {format: (digest, action)}} of an ASC MHL generation."""
    tree = etree.parse(str(manifest))
    return {
        h.findtext(f"{NS}path"): {
            etree.QName(e).localname: (e.text, e.get("action")) for e in h if etree.QName(e).localname != "path"
        }
        for h in tree.iter(f"{NS}hash")
    }


def _no_media_read(monkeypatch):
    real = hashing.get_hashes

    def guard(path, *args, **kwargs):
        if not str(path).endswith(".mhl"):  # a history hashes only its own manifests, for the chain
            pytest.fail(f"media was hashed: {path}")
        return real(path, *args, **kwargs)

    monkeypatch.setattr(hashing, "get_hashes", guard)


@pytest.fixture(params=["asc", "classic"])
def direction(request, mhl, tmp_path):
    """
    One direction of an MHL refactor over tmp_path/card: its source (a classic
    MHL for asc, an ASC MHL history for classic) and where the output lands.
    """
    card = tmp_path / "card"
    make_tree(card, FILES)
    if request.param == "asc":
        source = write_classic(card / "card.mhl", card, FILES)
        return SimpleNamespace(
            card=card,
            source=source,
            refactor=lambda *argv: mhl(["refactor", "asc", *argv]),
            outputs=lambda: _generations(card),
        )
    assert mhl(["generate", "-a", "md5", card])[0] == 0
    return SimpleNamespace(
        card=card,
        source=card,
        refactor=lambda *argv: mhl(["refactor", "classic", *argv]),
        outputs=lambda: sorted(card.glob("*.mhl")),
    )


class TestRefactorMhlContract:
    def test_no_media_is_read(self, direction, monkeypatch):
        _no_media_read(monkeypatch)
        rc, _, err = direction.refactor(direction.source)
        assert (rc, err) == (0, "")
        assert len(direction.outputs()) == 1

    def test_missing_file_writes_nothing_and_exits_10(self, direction):
        (direction.card / "b.txt").unlink()
        rc, out, err = direction.refactor(direction.source)
        assert (rc, out, err) == (10, "", "[ERROR] missing file: b.txt\n")
        assert direction.outputs() == []

    def test_size_differing_on_disk_writes_nothing_and_exits_13(self, direction):
        (direction.card / "b.txt").write_bytes(b"longer data of b")
        rc, _, err = direction.refactor(direction.source)
        assert rc == 13
        assert err == "[ERROR] size mismatch: b.txt  (calc size: 16 | stored size: 9)\n"
        assert direction.outputs() == []

    def test_verbose_lists_junk_then_files(self, direction):
        (direction.card / ".DS_Store").write_bytes(b"junk")
        if direction.source.suffix == ".mhl":
            write_classic(direction.source, direction.card, [*FILES, ".DS_Store"])
        rc, out, _ = direction.refactor("-v", direction.source)
        assert rc == 0
        lines = out.splitlines()
        if direction.source.suffix == ".mhl":  # a history never recorded it
            assert lines[0] == "[SKIP] .DS_Store (OS metadata)"
            lines = lines[1:]
        assert [line.split("  ")[0] for line in lines[:2]] in (
            [terminal("[OK] Clips/a.mov"), "[OK] b.txt"],
            [terminal("[NEW] Clips/a.mov"), "[NEW] b.txt"],
        )
        assert lines[2].startswith("Created ")

    def test_mixing_reports_and_mhls_is_refused(self, direction, tmp_path):
        report = tmp_path / "job.txt"
        report.write_text("ShotPutPro\n")
        rc, _, err = direction.refactor(direction.source, report)
        assert rc == 2
        assert "pass transfer reports or MHLs, not both" in err
        assert direction.outputs() == []

    @pytest.mark.parametrize(
        ("content", "code", "reason"),
        [
            (None, 1, "cannot be read: Input/output error\n"),
            (b"\0\0\0\0", 40, "is not well-formed XML: "),
            (b"<x/>", 1, "is not an MHL manifest\n"),
        ],
        ids=["unreadable", "not well-formed", "not an MHL"],
    )
    def test_an_mhl_file_that_is_no_mhl_is_refused_with_the_reason(
        self, direction, tmp_path, monkeypatch, content, code, reason
    ):
        source = tmp_path / "list.mhl"
        source.write_bytes(content or b"")

        def refused(_source):
            raise OSError(errno.EIO, "Input/output error")

        if content is None:
            monkeypatch.setattr(refactor_mhl, "root_element", refused)
        rc, out, err = direction.refactor(source)
        assert (rc, out) == (code, "")
        assert err.startswith(f"Error: '{source}' {reason}")
        assert direction.outputs() == []


class TestRefactorAscFromMhl:
    """`refactor asc` over classic MHLs and standalone ASC MHL manifests."""

    def test_classic_mhl_becomes_generation_0001(self, mhl, tmp_path):
        """Digests, size, dates and hashdate as the classic MHL recorded them."""
        card = tmp_path / "card"
        make_tree(card, FILES)
        source = write_classic(card / "card.mhl", card, FILES)
        rc, _, err = mhl(["refactor", "asc", source])
        assert (rc, err) == (0, "")
        (generation,) = _generations(card)
        tree = etree.parse(str(generation))
        assert tree.findtext(f".//{NS}process") == "in-place"
        assert tree.findtext(f".//{NS}comment") == "digests refactored from classic MHL card.mhl (Offloader 1.0)"
        path = tree.find(f".//{NS}hash/{NS}path")
        assert path is not None
        assert (path.text, path.get("size"), path.get("lastmodificationdate")) == (
            "Clips/a.mov",
            "9",
            "2025-12-31T09:00:00Z",
        )
        assert path.get("creationdate") is None  # not recorded, not made up
        xxh64 = tree.find(f".//{NS}hash/{NS}xxh64")
        assert xxh64 is not None
        assert (xxh64.text, xxh64.get("action"), xxh64.get("hashdate")) == (
            xxhash.xxh64(b"data of a").hexdigest(),
            "original",
            "2026-01-01T10:00:00Z",
        )
        assert tree.findall(f".//{NS}directoryhash") == []
        assert mhl(["xsd", generation])[0] == 0

    def test_generation_checks_out_by_real_hashing(self, mhl, tmp_path):
        """Classic MHLs kept outside the card, named with --root: nothing unknown is left on it."""
        card = tmp_path / "card"
        make_tree(card, FILES)
        source = write_classic(tmp_path / "card.mhl", tmp_path, [f"card/{rel}" for rel in FILES])
        source.write_text(source.read_text().replace("<file>card/", "<file>"))
        assert mhl(["refactor", "asc", "--root", card, source])[0] == 0
        assert mhl(["verify", "-a", "all", card / "ascmhl"])[0] == 0
        rc, out, _ = mhl(["generate", "-v", card])
        assert rc == 0, out

    def test_each_mhl_becomes_a_generation_oldest_first(self, mhl, tmp_path):
        """
        Named newest first; ordered by their own start dates. A file listed again
        with the same digest is `verified`, a new one `original`.
        """
        card = tmp_path / "card"
        make_tree(card, FILES)
        first = write_classic(card / "first.mhl", card, ["Clips/a.mov"], startdate="2026-01-01T10:00:00Z")
        second = write_classic(card / "second.mhl", card, FILES, startdate="2026-01-02T10:00:00+01:00")
        rc, out, err = mhl(["refactor", "asc", "-v", second, first])
        assert (rc, err) == (0, "")
        digests = _digests(b"data of a")
        assert out.splitlines()[:3] == [
            terminal("[NEW] Clips/a.mov"),
            terminal(f"[OK] Clips/a.mov  md5: {digests['md5']}  xxh64: {digests['xxhash64be']}"),
            "[NEW] b.txt",
        ]
        gen1, gen2 = _generations(card)
        assert "first.mhl" in (etree.parse(str(gen1)).findtext(f".//{NS}comment") or "")
        assert "second.mhl" in (etree.parse(str(gen2)).findtext(f".//{NS}comment") or "")
        assert {fmt: action for fmt, (_, action) in _hashes(gen2)["Clips/a.mov"].items()} == {
            "md5": "verified",
            "xxh64": "verified",
        }
        assert _hashes(gen2)["b.txt"]["md5"][1] == "original"

    def test_a_later_differing_digest_is_recorded_failed(self, mhl, tmp_path):
        """The file changed between the two MHLs: recorded as generate would have, and reported."""
        card = tmp_path / "card"
        make_tree(card, FILES)
        stale = {"b.txt": {"md5": hashlib.md5(b"data of B").hexdigest()}}
        write_classic(card / "first.mhl", card, FILES, startdate="2026-01-01T10:00:00Z", tags=("md5",), digests=stale)
        write_classic(card / "second.mhl", card, FILES, startdate="2026-01-02T10:00:00Z", tags=("md5",))
        rc, _, err = mhl(["refactor", "asc", card / "first.mhl", card / "second.mhl"])
        assert rc == 11
        assert err == "[ERROR] hash mismatch: b.txt\n"
        assert _hashes(_generations(card)[1])["b.txt"]["md5"][1] == "failed"

    def test_standalone_manifest_needs_its_root(self, mhl, tmp_path):
        """A flattened packing list becomes generation 0001 of a fresh history."""
        card = tmp_path / "card"
        make_tree(card, FILES)
        assert mhl(["generate", "-a", "xxh64", card])[0] == 0
        assert mhl(["flatten", card, tmp_path / "flat"])[0] == 0
        shutil.rmtree(card / "ascmhl")
        (packinglist,) = (tmp_path / "flat").glob("packinglist_*.mhl")
        rc, _, err = mhl(["refactor", "asc", packinglist])
        assert rc == 2
        assert err.endswith("is a standalone ASC MHL manifest\n  Pass --root with the directory it describes.\n")
        assert mhl(["refactor", "asc", "--root", card, packinglist])[0] == 0
        (generation,) = _generations(card)
        assert "digests refactored from ASC MHL manifest packinglist_" in (
            etree.parse(str(generation)).findtext(f".//{NS}comment") or ""
        )
        assert mhl(["verify", card / "ascmhl"])[0] == 0

    @pytest.mark.parametrize(("tags", "warned"), [(("md5", "xxhash64"), True), (("xxhash64be", "xxhash64"), False)])
    def test_xxhash64_of_uncertain_byte_order_is_not_recorded(self, mhl, tmp_path, tags, warned):
        """
        Without <xxhash64be> beside it, a classic <xxhash64> could be either byte
        order: warned and left out. OffShoot writes both: the BE one is used.
        """
        card = tmp_path / "card"
        make_tree(card, FILES)
        source = write_classic(card / "card.mhl", card, FILES, tags=tags)
        rc, _, err = mhl(["refactor", "asc", source])
        assert rc == 0
        warning = "[WARNING] xxhash64 digests cannot be recorded in an ASC MHL (byte order not certain); ignored\n"
        assert err == (warning if warned else "")
        formats = set(_hashes(_generations(card)[0])["b.txt"])
        assert formats == ({"md5"} if warned else {"xxh64"})

    def test_mhl_with_no_recordable_digest_is_refused(self, mhl, tmp_path):
        card = tmp_path / "card"
        make_tree(card, FILES)
        source = write_classic(card / "card.mhl", card, FILES, tags=("xxhash64",))
        rc, _, err = mhl(["refactor", "asc", source])
        assert rc == 2
        assert err.splitlines()[-1] == f"Error: '{source}' records no digest an ASC MHL can record"
        assert not (card / "ascmhl").exists()

    def test_mhls_of_different_directories_are_refused(self, mhl, tmp_path):
        card = tmp_path / "card"
        make_tree(card, FILES)
        top = write_classic(card / "card.mhl", card, FILES)
        clips = write_classic(card / "Clips" / "clips.mhl", card, ["Clips/a.mov"])
        rc, _, err = mhl(["refactor", "asc", top, clips])
        assert rc == 2
        assert "the MHLs describe different directories" in err
        assert not (card / "ascmhl").exists()

    def test_history_is_refused(self, mhl, tmp_path):
        card = tmp_path / "card"
        make_tree(card, FILES)
        assert mhl(["generate", card])[0] == 0
        rc, _, err = mhl(["refactor", "asc", card])
        assert rc == 2
        assert "is an ASC MHL history already" in err
        assert len(_generations(card)) == 1


class TestRefactorClassicFromMhl:
    """`refactor classic` over an ASC MHL history or a standalone ASC MHL manifest."""

    @pytest.mark.parametrize("named", ["directory", "ascmhl", "generation", "chain"])
    def test_history_becomes_a_classic_mhl(self, mhl, tmp_path, named):
        """
        Each file folded across generations (md5 from the first, xxh64 added by
        the second); ASC-only formats warned and left out.
        """
        card = tmp_path / "card"
        make_tree(card, FILES)
        assert mhl(["generate", "-a", "md5,xxh128", card])[0] == 0
        assert mhl(["generate", "-a", "xxh64", card])[0] == 0
        source = {
            "directory": card,
            "ascmhl": card / "ascmhl",
            "generation": _generations(card)[0],
            "chain": card / "ascmhl" / "ascmhl_chain.xml",
        }[named]
        rc, _, err = mhl(["refactor", "classic", source])
        assert rc == 0
        assert err == "[WARNING] xxh128 digests cannot be recorded in a classic MHL; ignored\n"
        (manifest,) = card.glob("*.mhl")
        tree = etree.parse(str(manifest))
        assert [e.text for e in tree.iter("file")] == ["Clips/a.mov", "b.txt"]
        assert tree.findtext(".//hash/md5") == hashlib.md5(b"data of a").hexdigest()
        assert tree.findtext(".//hash/xxhash64be") == xxhash.xxh64(b"data of a").hexdigest()
        assert (tree.findtext(".//log") or "").endswith("; digests refactored from ASC MHL history card/ascmhl")
        assert mhl(["verify", "-a", "all", manifest])[0] == 0
        assert mhl(["xsd", manifest])[0] == 0

    def test_fields_a_manifest_lacks_come_from_disk_and_are_disclosed(self, mhl, tmp_path):
        """A standalone manifest without size or hashdate: classic requires both."""
        card = tmp_path / "card"
        make_tree(card, FILES)
        assert mhl(["generate", "-a", "md5", card])[0] == 0
        assert mhl(["flatten", card, tmp_path / "flat"])[0] == 0
        (packinglist,) = (tmp_path / "flat").glob("packinglist_*.mhl")
        packinglist.write_text(re.sub(r' (size|hashdate)="[^"]*"', "", packinglist.read_text()))
        rc, _, err = mhl(["refactor", "classic", packinglist])
        assert rc == 2
        assert "Pass --root with the directory it describes." in err
        assert mhl(["refactor", "classic", "--root", card, packinglist])[0] == 0
        (manifest,) = card.glob("*.mhl")
        log = etree.parse(str(manifest)).findtext(".//log") or ""
        assert "; digests refactored from ASC MHL manifest packinglist_" in log
        assert log.endswith(
            "; size from disk at refactor time; hashdate is the generation's creation date where none was recorded"
        )
        assert mhl(["verify", manifest])[0] == 0
        assert mhl(["xsd", manifest])[0] == 0

    def test_empty_file_is_refused_until_excluded(self, mhl, tmp_path):
        card = tmp_path / "card"
        make_tree(card, {**FILES, "empty.txt": b""})
        assert mhl(["generate", "-a", "md5", card])[0] == 0
        rc, _, err = mhl(["refactor", "classic", card])
        assert rc == 2
        assert err.splitlines()[-1] == "  Exclude them with: -e /empty.txt"
        rc, _, err = mhl(["refactor", "classic", "-e", "/empty.txt", card])
        assert (rc, err) == (0, "")
        (manifest,) = card.glob("*.mhl")
        assert (etree.parse(str(manifest)).findtext(".//log") or "").endswith("; excluded: /empty.txt")

    def test_root_is_refused_for_a_history(self, mhl, tmp_path):
        card = tmp_path / "card"
        make_tree(card, FILES)
        assert mhl(["generate", card])[0] == 0
        rc, _, err = mhl(["refactor", "classic", "--root", card, card])
        assert rc == 2
        assert "is not a standalone ASC MHL manifest\n  --root pairs one with the directory it describes" in err
        assert list(card.glob("*.mhl")) == []

    def test_classic_mhl_is_refused(self, mhl, tmp_path):
        card = tmp_path / "card"
        make_tree(card, FILES)
        source = write_classic(card / "card.mhl", card, FILES)
        rc, _, err = mhl(["refactor", "classic", source])
        assert rc == 2
        assert "is a classic MHL already" in err
        assert list(card.glob("*.mhl")) == [source]

    def test_round_trip_keeps_the_digests(self, mhl, tmp_path):
        """classic → ASC MHL → classic: the same files and digests."""
        card = tmp_path / "card"
        make_tree(card, FILES)
        source = write_classic(tmp_path / "source.mhl", tmp_path, [f"card/{rel}" for rel in FILES])
        source.write_text(source.read_text().replace("<file>card/", "<file>"))
        assert mhl(["refactor", "asc", "--root", card, source])[0] == 0
        assert mhl(["refactor", "classic", card])[0] == 0
        (manifest,) = card.glob("*.mhl")

        def digests(path):
            tree = etree.parse(str(path))
            return {h.findtext("file"): (h.findtext("md5"), h.findtext("xxhash64be")) for h in tree.iter("hash")}

        assert digests(manifest) == digests(source)
