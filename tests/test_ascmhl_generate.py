"""
ASC MHL generating: the XML writers and the generate/verify-append engine.

Spec conformance is asserted structurally (XSD validation of every emitted
file, element order, action labels per 5.6.4, generation naming per 6.3,
nested propagation per 5.3.2) and interop by letting the reference `ascmhl`
library read and extend packages we generated.
"""

import os
import re
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
import xxhash
from lxml import etree

from mhl_suite import ascmhl_generate, ascmhl_history
from mhl_suite.ascmhl_dircheck import latest_dir_entries
from mhl_suite.ascmhl_generate import (
    AscmhlGenerateError,
    GenerateOptions,
    ManifestOut,
    append_generation,
    generate_ascmhl,
    manifest_filename,
    next_generation,
    write_directory_file,
    write_manifest,
)
from mhl_suite.ascmhl_history import Generation, History
from mhl_suite.record import HashEntry, MediaRecord, iso_timestamp
from mhl_suite.subset import Subset, SubsetError
from mhl_suite.verify import Status
from mhl_suite.xsd_check import ascmhl_schema_report
from tests.helpers import asc_hash_record, make_asc_package, make_package, make_tree, statuses

XXH64_X = "5c80c09683041123"  # xxh64 of b"x"


def generate(root, *, algorithms=("xxh64",), **kwargs):
    result = generate_ascmhl(root, GenerateOptions(algorithms=algorithms, **kwargs))
    check_package_files(Path(root))
    return result


def check_package_files(root: Path):
    """Every manifest and chain file in the package must be schema-valid."""
    for manifest in root.rglob("ascmhl/*.mhl"):
        code, lines = ascmhl_schema_report(str(manifest))
        assert code == 0, (manifest, lines)
    for chain in root.rglob("ascmhl/ascmhl_chain.xml"):
        code, lines = ascmhl_schema_report(str(chain), directory_file=True)
        assert code == 0, (chain, lines)


def manifest_of(result, root: Path) -> Path:
    """The manifest this operation wrote for the history rooted at `root`."""
    return next(p for p in result.manifests_written if p.parent.parent == root)


def generate_statuses(result):
    return {e.path: e.status for e in result.report.entries}


def find(parent, path) -> etree._Element:
    element = parent.find(path)
    assert element is not None, path
    return element


def block(pattern: str, text: str) -> str:
    match = re.search(pattern, text, re.DOTALL)
    assert match is not None, pattern
    return match.group(0)


class TestWriters:
    def test_manifest_validates_with_every_feature(self, tmp_path):
        manifest = ManifestOut(
            creation_date="2026-01-01T00:00:00Z",
            process="in-place",
            ignore_patterns=[".DS_Store", "ascmhl"],
            root_hash=(
                [HashEntry("xxh64", "7680e5f98f4a80fd")],
                [HashEntry("xxh64", "8f4a80fd7680e5f9")],
            ),
            references=[("A001/ascmhl/0001_A001_2026-01-01_000000Z.mhl", "c4" + "1" * 88)],
        )
        manifest.records.append(
            _file_entry("Clips/a.mov", [("md5", "0" * 32), ("c4", "c4" + "1" * 88)], previous_path="Clips/old.mov")
        )
        manifest.records.append(_dir_entry("Clips", [("md5", "0" * 32)], [("md5", "1" * 32)]))
        path = tmp_path / "0001_x_2026-01-01_000000Z.mhl"
        write_manifest(path, manifest)
        code, lines = ascmhl_schema_report(str(path))
        assert code == 0, lines

    def test_hash_format_children_follow_xsd_order(self, tmp_path):
        # c4 must precede md5 regardless of the order entries were provided in.
        manifest = ManifestOut(creation_date="2026-01-01T00:00:00Z", process="in-place")
        manifest.records.append(_file_entry("a", [("md5", "0" * 32), ("c4", "c4" + "1" * 88)]))
        path = tmp_path / "m.mhl"
        write_manifest(path, manifest)
        hash_element = find(etree.parse(str(path)), "{*}hashes/{*}hash")
        tags = [child.tag.rpartition("}")[2] for child in hash_element]
        assert tags == ["path", "c4", "md5", "previousPath"][: len(tags)]
        assert tags[1] == "c4"

    def test_hashes_interleave_directories_ahead_of_the_files_beside_them(self, tmp_path):
        """
        <directoryhash> records merge into the file order (mhl_suite.sorting): a
        directory sits immediately ahead of its own subtree and ahead of its
        siblings' files, which a plain path sort would not give - 'Alpha/a1.mov'
        sorts before 'Alpha/sub'.
        """
        manifest = ManifestOut(creation_date="2026-01-01T00:00:00Z", process="in-place")
        for path in ("notes.txt", "Alpha/a1.mov", "Alpha/sub/deep.mov", "Bravo/b1.mov"):
            manifest.records.append(_file_entry(path, [("md5", "0" * 32)]))
        for path in ("Bravo", "Alpha", "Alpha/sub"):
            manifest.records.append(_dir_entry(path, [("md5", "0" * 32)], [("md5", "1" * 32)]))
        path = tmp_path / "m.mhl"
        write_manifest(path, manifest)

        hashes = find(etree.parse(str(path)), "{*}hashes")
        recorded = [(child.tag.rpartition("}")[2], find(child, "{*}path").text) for child in hashes]
        assert recorded == [
            ("directoryhash", "Alpha"),
            ("directoryhash", "Alpha/sub"),
            ("hash", "Alpha/sub/deep.mov"),
            ("hash", "Alpha/a1.mov"),
            ("directoryhash", "Bravo"),
            ("hash", "Bravo/b1.mov"),
            ("hash", "notes.txt"),
        ]

    def test_manifest_never_overwrites(self, tmp_path):
        path = tmp_path / "m.mhl"
        manifest = ManifestOut(creation_date="2026-01-01T00:00:00Z", process="in-place")
        write_manifest(path, manifest)
        first = path.read_bytes()
        with pytest.raises(FileExistsError):
            write_manifest(path, manifest)
        assert path.read_bytes() == first

    def test_directory_file_validates_and_numbers_from_one(self, tmp_path):
        path = tmp_path / "ascmhl_chain.xml"
        write_directory_file(path, [("0001_a.mhl", "c4", "c4" + "1" * 88), ("0002_a.mhl", "c4", "c4" + "2" * 88)])
        code, lines = ascmhl_schema_report(str(path), directory_file=True)
        assert code == 0, lines
        numbers = [el.get("sequencenr") for el in etree.parse(str(path)).iter("{*}hashlist")]
        assert numbers == ["1", "2"]

    def test_manifest_filename_follows_spec_naming(self):
        moment = datetime(2026, 1, 7, 8, 2, 28, tzinfo=UTC)
        assert manifest_filename(1, "A002R2EC", moment) == "0001_A002R2EC_2026-01-07_080228Z.mhl"


class TestNextGeneration:
    """
    next_generation assembles what append_generation writes, byte for byte,
    without writing.
    """

    def test_matches_append_generation(self, tmp_path):
        root = tmp_path / "pkg"
        make_package(root, {"a.txt": b"a\n"})
        history = ascmhl_history.load_history(root)
        now = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
        manifest = ManifestOut(creation_date=iso_timestamp(now), process="transfer", comment="bytes")
        assembled = next_generation(history, manifest, now)
        written, c4 = append_generation(history, manifest, now)
        assert assembled.filename == written.name == manifest_filename(2, "pkg", now)
        assert assembled.manifest == written.read_bytes()
        assert assembled.c4 == c4
        assert assembled.chain == (root / "ascmhl" / "ascmhl_chain.xml").read_bytes()
        reloaded = ascmhl_history.load_history(root)
        assert [g.number for g in reloaded.generations] == [1, 2]
        assert reloaded.chain[-1] == (assembled.filename, "c4", assembled.c4)

    def test_folder_name_for_a_history_without_one(self, tmp_path):
        root = tmp_path / "pkg"
        make_package(root, {"a.txt": b"a\n"})
        files = {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}
        history = ascmhl_history.load_history_from(files, "gs://bkt/pkg")
        now = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
        manifest = ManifestOut(creation_date=iso_timestamp(now), process="transfer")
        assembled = next_generation(history, manifest, now, folder_name="pkg")
        assert assembled.filename.startswith("0002_pkg_")
        files[f"ascmhl/{assembled.filename}"] = assembled.manifest
        files["ascmhl/ascmhl_chain.xml"] = assembled.chain
        assert len(ascmhl_history.load_history_from(files, "gs://bkt/pkg").generations) == 2


class TestSealInitiate:
    def test_fresh_seal_creates_a_valid_history(self, tmp_path):
        root = tmp_path / "card"
        make_tree(root, {"Clips/a.mov": b"aa", "Sidecar.txt": b"s"})
        result = generate(root)

        assert result.generate_code == 0
        assert result.report.code == 21  # verify semantics: every file is unknown to the history it initiates
        assert set(generate_statuses(result).values()) == {Status.NEW}
        manifest = manifest_of(result, root)
        assert re.fullmatch(r"0001_card_\d{4}-\d{2}-\d{2}_\d{6}Z\.mhl", manifest.name)
        assert (root / "ascmhl" / "ascmhl_chain.xml").exists()
        assert ascmhl_history.verify_ascmhl(root).code == 0

    def test_first_generation_records_original_actions(self, tmp_path):
        root = tmp_path / "card"
        make_tree(root, {"a.txt": b"x"})
        result = generate(root)
        text = manifest_of(result, root).read_text()
        assert 'action="original"' in text
        assert "<process>in-place</process>" in text

    def test_creatorinfo_is_lean_and_complete(self, tmp_path):
        # Symmetric with the classic seal: creationdate/hostname/tool + username
        # author; no location/comment.
        root = tmp_path / "card"
        make_tree(root, {"a.txt": b"x"})
        result = generate(root)
        info = find(etree.parse(str(manifest_of(result, root))), "{*}creatorinfo")
        tags = [child.tag.rpartition("}")[2] for child in info]
        assert tags == ["creationdate", "hostname", "tool", "author"]
        tool = find(info, "{*}tool")
        assert tool.text == "mhl-suite"
        assert tool.get("version")

    def test_free_text_xml_cannot_carry_is_written_escaped(self, tmp_path, monkeypatch):
        """
        Host, author, comment and seal context name things for a reader; nothing
        matches them against the disk.
        """
        monkeypatch.setattr(ascmhl_generate, "friendly_hostname", lambda: "ca\udce9rt")
        monkeypatch.setattr(ascmhl_generate, "current_username", lambda: "di\x01t")
        root = tmp_path / "card"
        make_tree(root, {"a.txt": b"x"})
        result = generate(root, comment="digests from ros\udce9.mhl", seal_context={"os": "Lin\x02ux"})
        text = manifest_of(result, root).read_text(encoding="utf-8")
        assert "<hostname>ca\\xe9rt</hostname>" in text
        assert "<author>di\\x01t</author>" in text
        assert "<comment>digests from ros\\xe9.mhl</comment>" in text
        assert '<mhls:sealcontext xmlns:mhls="urn:mhl-suite:sealcontext:1" os="Lin\\x02ux"/>' in text

    def test_zero_byte_files_and_empty_directories_are_recorded(self, tmp_path):
        root = tmp_path / "card"
        make_tree(root, {"empty.bin": b"", "emptydir": None})
        result = generate(root, directory_hashes=True)
        text = manifest_of(result, root).read_text()
        assert '<path size="0"' in text
        assert "<directoryhash>" in text  # the empty directory still gets hashes
        assert ascmhl_history.verify_ascmhl(root).code == 0

    def test_a_generation_needs_something_to_record(self, tmp_path):
        """
        Spec HashListType: a manifest carries hashes or references. An empty
        scope is refused before anything is written, even with an exclude
        pattern to record. Directory hashes of a subdirectory and a nested
        history's reference do count.
        """
        empty = tmp_path / "empty"
        empty.mkdir()
        refused = (
            GenerateOptions(),
            GenerateOptions(ignore_patterns=("*.tmp",)),
            GenerateOptions(directory_hashes=True),
        )
        for options in refused:
            with pytest.raises(AscmhlGenerateError, match="nothing to record"):
                generate_ascmhl(empty, options)
            assert not (empty / "ascmhl").exists()

        (empty / "sub").mkdir()
        with pytest.raises(AscmhlGenerateError, match="nothing to record"):
            generate_ascmhl(empty, GenerateOptions())
        result = generate(empty, directory_hashes=True)
        assert result.generate_code == 0
        assert "<directoryhash>" in manifest_of(result, empty).read_text()

        wrapper = tmp_path / "day"
        make_tree(wrapper, {"A001/c1.mov": b"c1"})
        generate(wrapper / "A001")
        result = generate(wrapper)
        assert "<hashlistreference>" in manifest_of(result, wrapper).read_text()

    def test_rejects_a_root_that_is_not_a_directory(self, tmp_path):
        with pytest.raises(AscmhlGenerateError, match="not found"):
            generate_ascmhl(tmp_path / "absent", GenerateOptions())
        (tmp_path / "file.bin").write_bytes(b"x")
        with pytest.raises(AscmhlGenerateError, match="is not a directory"):
            generate_ascmhl(tmp_path / "file.bin", GenerateOptions())


class TestSealAppend:
    def test_second_seal_verifies_and_appends_a_generation(self, tmp_path):
        root = tmp_path / "card"
        make_tree(root, {"Clips/a.mov": b"aa", "Sidecar.txt": b"s"})
        generate(root)
        result = generate(root)

        assert result.generate_code == 0
        assert result.report.code == 0
        assert set(generate_statuses(result).values()) == {Status.OK}
        manifest = manifest_of(result, root)
        assert manifest.name.startswith("0002_")
        assert 'action="verified"' in manifest.read_text()
        chain = (root / "ascmhl" / "ascmhl_chain.xml").read_text()
        assert 'sequencenr="2"' in chain

    def test_tampered_file_records_failed_and_exits_11(self, tmp_path):
        root = tmp_path / "card"
        make_tree(root, {"a.txt": b"good"})
        generate(root)
        (root / "a.txt").write_bytes(b"evil")
        result = generate(root)

        assert result.generate_code == 11
        assert result.report.code == 11
        assert generate_statuses(result)["a.txt"] == Status.MISMATCH
        assert 'action="failed"' in manifest_of(result, root).read_text()

    def test_added_file_gets_original_next_to_verified_records(self, tmp_path):
        root = tmp_path / "card"
        make_tree(root, {"a.txt": b"x"})
        generate(root)
        (root / "b.txt").write_bytes(b"y")
        result = generate(root)

        assert result.generate_code == 0  # recording additions is what generate is for
        assert result.report.code == 21  # verify semantics: drift
        assert generate_statuses(result) == {"a.txt": Status.OK, "b.txt": Status.NEW}
        text = manifest_of(result, root).read_text()
        assert 'action="original"' in text
        assert 'action="verified"' in text

    def test_unqualified_generate_continues_in_the_recorded_format(self, tmp_path):
        # A xxh64 history appended to without naming a format: the recorded
        # file is verified in xxh64 and a new file is recorded in xxh64 too -
        # the default xxh128 is for fresh histories only, so a bare generate
        # never forks the lineage by format.
        root = tmp_path / "card"
        make_tree(root, {"a.txt": b"x"})
        generate(root, algorithms=("xxh64",))
        (root / "b.txt").write_bytes(b"y")
        result = generate(root, algorithms=())

        assert result.generate_code == 0
        records = etree.parse(str(manifest_of(result, root))).iterfind(".//{*}hashes/{*}hash")
        formats = {find(r, "{*}path").text: [c.tag.rpartition("}")[2] for c in r if c.get("action")] for r in records}
        assert formats == {"a.txt": ["xxh64"], "b.txt": ["xxh64"]}

    def test_unqualified_generate_converges_a_mixed_history_on_its_top_ranked_format(self, tmp_path):
        # Files recorded in different formats: the new file gets the single
        # best-ranked of them (xxh64 over md5), and the md5-only file is
        # verified in md5 while gaining xxh64 - the history converges rather
        # than forking further.
        root = tmp_path / "card"
        make_tree(root, {"a.txt": b"x"})
        generate(root, algorithms=("xxh64",))
        (root / "b.txt").write_bytes(b"y")
        generate(root, algorithms=("md5",))  # a.txt gains md5; b.txt is md5-only
        (root / "c.txt").write_bytes(b"z")
        result = generate(root, algorithms=())

        records = etree.parse(str(manifest_of(result, root))).iterfind(".//{*}hashes/{*}hash")
        formats = {
            find(r, "{*}path").text: sorted(c.tag.rpartition("}")[2] for c in r if c.get("action")) for r in records
        }
        assert formats == {"a.txt": ["xxh64"], "b.txt": ["md5", "xxh64"], "c.txt": ["xxh64"]}

    def test_fresh_history_starts_in_the_default_format(self, tmp_path):
        root = tmp_path / "card"
        make_tree(root, {"a.txt": b"x"})
        result = generate(root, algorithms=())
        assert "<xxh128" in manifest_of(result, root).read_text()

    def test_append_reports_true_byte_total_including_new_files(self, tmp_path):
        # The append path hashes unknown files too, so on_total must report the
        # real hashed volume (recorded + new) - the number a bar needs to pace
        # to 100%, not past.
        root = tmp_path / "card"
        make_tree(root, {"a.bin": b"x" * 1000})
        generate(root)
        (root / "new.bin").write_bytes(b"z" * 5000)

        totals: list[int] = []
        hashed = [0]
        generate_ascmhl(
            root,
            GenerateOptions(algorithms=("xxh64",)),
            on_progress=lambda n: hashed.__setitem__(0, hashed[0] + n),
            on_total=totals.append,
        )

        assert totals == [6000]  # 1000 recorded + 5000 new
        assert hashed[0] == 6000  # reported total matches what was actually read

    def test_missing_file_reports_10_and_writes_no_record_for_it(self, tmp_path):
        root = tmp_path / "card"
        make_tree(root, {"a.txt": b"x", "b.txt": b"y"})
        generate(root)
        (root / "b.txt").unlink()
        result = generate(root)

        assert result.generate_code == 10
        assert generate_statuses(result)["b.txt"] == Status.MISSING
        assert "b.txt" not in manifest_of(result, root).read_text()

    def test_a_data_set_with_nothing_left_writes_no_generation(self, tmp_path):
        """
        Recorded files all gone: the missing files are the verdict, and no empty
        generation is appended for it. Excluding them is the one ignore update a
        record-less generation may carry; from then on a routine generate is a
        clean verdict with nothing to append.
        """
        root = tmp_path / "card"
        make_tree(root, {"a.mov": b"a", "b.mov": b"b"})
        generate(root)
        (root / "a.mov").unlink()
        (root / "b.mov").unlink()

        result = generate(root)
        assert (result.generate_code, result.report.code) == (10, 20)
        assert set(generate_statuses(result).values()) == {Status.MISSING}
        assert result.manifests_written == []
        assert any("nothing to record, no generation written" in n for n in result.report.notices)
        assert len(ascmhl_history.load_history(root).generations) == 1

        result = generate(root, ignore_patterns=("/a.mov", "/b.mov"))
        assert (result.generate_code, result.report.entries) == (0, [])
        assert len(result.manifests_written) == 1
        assert {"/a.mov", "/b.mov"} <= set(ascmhl_history.load_history(root).latest_ignore_patterns())
        assert ascmhl_history.verify_ascmhl(root).code == 0

        result = generate(root)
        assert (result.generate_code, result.report.entries, result.manifests_written) == (0, [], [])
        assert any("nothing to record, no generation written" in n for n in result.report.notices)
        assert len(ascmhl_history.load_history(root).generations) == 2

    def test_verification_format_is_computed_alongside_requested_ones(self, tmp_path):
        # gen 1 in xxh64; a md5 generate must verify via xxh64 (the recorded
        # format, spec 5.6.4) and record BOTH digests as verified - the
        # single-read multi-format flow of Implementation Guidelines 2.3.
        root = tmp_path / "card"
        make_tree(root, {"a.txt": b"x"})
        generate(root, algorithms=("xxh64",))
        result = generate(root, algorithms=("md5",))

        assert result.report.code == 0
        record = find(etree.parse(str(manifest_of(result, root))), "{*}hashes/{*}hash")
        labelled = {c.tag.rpartition("}")[2]: c.get("action") for c in record if c.get("action")}
        assert labelled == {"md5": "verified", "xxh64": "verified"}

    def test_recorded_requested_format_verifies_alone(self, tmp_path):
        # gen 1 xxh64, gen 2 adds md5. A third md5 generate has a recorded md5
        # to compare against, so xxh64 is neither computed nor recorded: the
        # comparison is md5's and gen 3 carries md5 only.
        root = tmp_path / "card"
        make_tree(root, {"a.txt": b"x"})
        generate(root, algorithms=("xxh64",))
        generate(root, algorithms=("md5",))
        result = generate(root, algorithms=("md5",))

        assert result.report.code == 0
        (entry,) = result.report.entries
        assert [c.tag for c in entry.hashes] == ["md5"]
        record = find(etree.parse(str(manifest_of(result, root))), "{*}hashes/{*}hash")
        labelled = {c.tag.rpartition("}")[2]: c.get("action") for c in record if c.get("action")}
        assert labelled == {"md5": "verified"}

    def test_every_recorded_format_is_compared_and_labeled_on_its_own(self, tmp_path):
        # A history whose recorded md5 is wrong while its xxh64 is right (the
        # file is intact). Requesting both compares both: xxh64 verifies, md5
        # fails, and the file fails - a wrong record is never papered over by a
        # verdict borrowed from another format.
        root = tmp_path / "card"
        make_tree(root, {"a.txt": b"x"})
        make_asc_package(
            root,
            [
                [
                    "  <hash>\n"
                    '   <path size="1">a.txt</path>\n'
                    f'   <md5 action="original">{"0" * 32}</md5>\n'
                    '   <xxh64 action="original">5c80c09683041123</xxh64>\n'
                    "  </hash>"
                ]
            ],
        )
        # the hand-written gen 1 is not schema-valid, so only our manifest is checked
        result = generate_ascmhl(root, GenerateOptions(algorithms=("md5", "xxh64")))

        assert result.report.code == 11
        (entry,) = result.report.entries
        assert entry.status == Status.MISMATCH
        assert {c.tag: c.ok for c in entry.hashes} == {"md5": False, "xxh64": True}
        manifest = manifest_of(result, root)
        assert ascmhl_schema_report(str(manifest))[0] == 0
        record = find(etree.parse(str(manifest)), "{*}hashes/{*}hash")
        labelled = {c.tag.rpartition("}")[2]: c.get("action") for c in record if c.get("action")}
        assert labelled == {"md5": "failed", "xxh64": "verified"}

    def test_ignore_patterns_grow_and_apply_from_the_record(self, tmp_path):
        root = tmp_path / "card"
        make_tree(root, {"a.txt": b"x"})
        generate(root, ignore_patterns=("*.tmp",))
        (root / "junk.tmp").write_bytes(b"j")
        result = generate(root)  # no CLI patterns this time

        assert "junk.tmp" not in generate_statuses(result)  # recorded pattern still governs
        text = manifest_of(result, root).read_text()
        assert "<pattern>*.tmp</pattern>" in text  # the list only grows

    def test_seed_is_never_imposed_on_an_existing_history(self, tmp_path):
        # Another tool's recorded list is that history's contract: a fork it
        # would record stays recorded, and nothing beyond the mandatory defaults
        # is appended.
        root = tmp_path / "card"
        make_tree(root, {"a.txt": b"x", "._a.txt": b"fork"})
        make_asc_package(root, [[asc_hash_record("a.txt", xxhash.xxh64(b"x").hexdigest(), "original", size=1)]])
        # the hand-written gen 1 is not schema-valid, so the package check is skipped
        result = generate_ascmhl(root, GenerateOptions(algorithms=("xxh64",)))

        assert generate_statuses(result) == {"a.txt": Status.OK, "._a.txt": Status.NEW}
        assert ascmhl_history.load_history(root).latest_ignore_patterns() == [".DS_Store", "ascmhl", "ascmhl/"]

    def test_directory_hash_mismatch_warns_and_records_the_new_pair(self, tmp_path):
        """
        A directory's pair is a function of the files beneath it, so it moves
        whenever a file is added. The mismatch only warns.
        """
        root = tmp_path / "card"
        make_tree(root, {"Clips/a.mov": b"aa"})
        first = manifest_of(generate(root, directory_hashes=True), root).read_text()
        (root / "Clips" / "c.mov").write_bytes(b"cc")
        result = generate(root, directory_hashes=True)

        assert result.generate_code == 0
        assert result.report.code == 12
        assert result.report.notices == []
        warned = {e.path for e in result.report.entries if e.warning}
        assert warned == {"Clips", "."}
        assert ascmhl_history.verify_ascmhl(root, directory_hashes=True).code == 0
        text = manifest_of(result, root).read_text()
        for manifest in (first, text):
            directoryhash = block(r"<directoryhash>.*?</directoryhash>", manifest)
            assert "action=" not in directoryhash
            assert "action=" not in block(r"<roothash>.*?</roothash>", manifest)
        assert block(r"<structure>.*?</structure>", directoryhash) != block(
            r"<structure>.*?</structure>", block(r"<directoryhash>.*?</directoryhash>", first)
        )

    def test_broken_chain_still_gates_the_operation(self, tmp_path):
        root = tmp_path / "card"
        make_tree(root, {"a.txt": b"x"})
        generate(root)
        (root / "ascmhl" / "ascmhl_chain.xml").unlink()
        with pytest.raises(ascmhl_history.NoChainError):
            generate_ascmhl(root, GenerateOptions())

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
    def test_read_only_history_reports_write_failure_not_crash(self, tmp_path):
        root = tmp_path / "card"
        make_tree(root, {"a.txt": b"x"})
        generate(root)
        ascmhl_dir = root / "ascmhl"
        ascmhl_dir.chmod(0o555)
        try:
            result = generate_ascmhl(root, GenerateOptions(algorithms=("xxh64",)))
        finally:
            ascmhl_dir.chmod(0o755)
        assert result.report.code == 0  # the verification itself succeeded
        assert result.manifests_written == []
        assert result.write_failures
        assert any("cannot write new generation" in n for n in result.report.notices)

    def test_unicode_paths_round_trip_nfc(self, tmp_path):
        root = tmp_path / "card"
        make_tree(root, {"Clips/café.mov": b"aa"})  # NFC on write; APFS may store NFD
        generate(root)
        result = generate(root)
        assert generate_statuses(result) == {"Clips/café.mov": Status.OK}


class TestNestedHistories:
    def test_root_seal_propagates_into_nested_histories(self, tmp_path):
        base = tmp_path / "day"
        make_tree(base, {"A001/Clips/c1.mov": b"c1", "loose.txt": b"l"})
        generate(base / "A001", directory_hashes=True)
        result = generate(base, directory_hashes=True)

        # Bottom-up: the child got generation 2, the root generation 1, both
        # stamped with the operation's shared start time (spec 6.3).
        child_manifest = manifest_of(result, base / "A001")
        root_manifest = manifest_of(result, base)
        assert child_manifest.name.startswith("0002_")
        assert root_manifest.name.startswith("0001_")
        assert child_manifest.name.split("_", 2)[2] == root_manifest.name.split("_", 2)[2]

        # The parent references the child's NEW manifest (spec 5.6.2 Note 3)
        # and takes the child root's directory hashes from its roothash
        # (spec 6.5.2 Note 1); child files are recorded only in the child.
        root_text = root_manifest.read_text()
        assert f"<path>A001/ascmhl/{child_manifest.name}</path>" in root_text
        assert "c1.mov" not in root_text
        child_roothash = block(r"<roothash>.*?</roothash>", child_manifest.read_text())
        parent_a001 = block(r"<directoryhash>.*?</directoryhash>", root_text)
        for digest in re.findall(r">([0-9a-f]{16})<", child_roothash):
            assert digest in parent_a001

        assert ascmhl_history.verify_ascmhl(base).code == 0

    def test_ignore_patterns_propagate_into_nested_histories_in_their_scope(self, tmp_path):
        """
        Spec 5.3.2: data-set-wide updates (ignore patterns included) propagate
        into nested histories - re-expressed for the child's scope, so the child
        standing alone excludes exactly what the root excludes beneath it. This
        is also the route for a deliberate deletion: the file's record stays in
        the earlier generations, and from here on its path is out of scope at
        every level.
        """
        base = tmp_path / "day"
        make_tree(
            base,
            {
                "A001/c1.mov": b"c1",
                "A001/c2.mov": b"c2",
                "A001/sub/d.mov": b"d",
                "A001/loose.txt": b"a-loose",
                "loose.txt": b"loose",
            },
        )
        generate(base / "A001")
        generate(base)
        (base / "A001" / "c2.mov").unlink()  # deliberate deletion
        (base / "loose.txt").unlink()

        result = generate(
            base, ignore_patterns=("*.tmp", "A001/c2.mov", "A0*/sub/*.mov", "/loose.txt", "B002/x", "!A001/keep.mov")
        )

        assert result.generate_code == 0
        assert generate_statuses(result) == {"A001/c1.mov": Status.OK, "A001/loose.txt": Status.OK}
        root_patterns = ascmhl_history.load_history(base).latest_ignore_patterns()
        child_patterns = ascmhl_history.load_history(base / "A001").latest_ignore_patterns()
        assert {"*.tmp", "/A0*/sub/*.mov", "/loose.txt", "/B002/x"} <= set(root_patterns)
        assert not {"A0*/sub/*.mov", "B002/x", "A001/c2.mov", "/A001/c2.mov", "!A001/keep.mov"} & set(root_patterns)
        assert "*.tmp" in child_patterns  # unanchored: the same words at any depth
        assert {"/c2.mov", "/sub/*.mov", "!/keep.mov"} <= set(child_patterns)  # anchored: re-expressed for A001
        assert not {"A001/c2.mov", "/A0*/sub/*.mov", "/loose.txt", "/B002/x"} & set(child_patterns)
        assert ascmhl_history.verify_ascmhl(base).code == 0
        child_report = ascmhl_history.verify_ascmhl(base / "A001")
        assert child_report.code == 0
        assert set(statuses(child_report)) == {"c1.mov", "loose.txt"}
        assert generate(base).generate_code == 0  # and the next generate stays clean

    def test_a_levels_earlier_patterns_stay_recorded_there(self, tmp_path):
        base = tmp_path / "day"
        make_tree(base, {"A001/c1.mov": b"c1", "loose.txt": b"l"})
        generate(base / "A001")
        make_asc_package(
            base,
            [[asc_hash_record("loose.txt", xxhash.xxh64(b"l").hexdigest(), "original", size=1)]],
            ignore_patterns=["A001/c2.mov", ".DS_Store", "ascmhl"],
        )
        # the hand-written root generation is not schema-valid, so the package check is skipped
        result = generate_ascmhl(base, GenerateOptions(algorithms=("xxh64",)))

        assert result.generate_code == 0
        assert "A001/c2.mov" in ascmhl_history.load_history(base).latest_ignore_patterns()
        assert "/c2.mov" in ascmhl_history.load_history(base / "A001").latest_ignore_patterns()

    def test_nested_history_patterns_never_reach_the_parent(self, tmp_path):
        base = tmp_path / "day"
        make_tree(base, {"A001/c1.mov": b"c1", "A001/x.tmp": b"x", "root.tmp": b"r", "loose.txt": b"l"})
        generate(base / "A001")
        generate(base)
        root_chain = (base / "ascmhl" / "ascmhl_chain.xml").read_bytes()

        generate(base / "A001", ignore_patterns=("*.tmp",))

        assert (base / "ascmhl" / "ascmhl_chain.xml").read_bytes() == root_chain
        assert len(ascmhl_history.load_history(base).generations) == 1
        result = generate(base)
        assert generate_statuses(result) == {"A001/c1.mov": Status.OK, "root.tmp": Status.OK, "loose.txt": Status.OK}
        assert "*.tmp" not in ascmhl_history.load_history(base).latest_ignore_patterns()
        assert "*.tmp" in ascmhl_history.load_history(base / "A001").latest_ignore_patterns()

    def test_ignored_nested_history_is_left_out_of_the_parent(self, tmp_path):
        base = tmp_path / "day"
        make_tree(base, {"A001/c1.mov": b"c1", "B002/c2.mov": b"c2", "loose.txt": b"l"})
        generate(base / "A001")
        generate(base / "B002")
        generate(base)
        b002_generations = len(ascmhl_history.load_history(base / "B002").generations)

        result = generate(base, ignore_patterns=("/B002/",))

        assert result.generate_code == 0
        assert generate_statuses(result) == {"A001/c1.mov": Status.OK, "loose.txt": Status.OK}
        assert ("B002", "ignored, nested history left as is") in result.report.skipped
        assert len(ascmhl_history.load_history(base / "B002").generations) == b002_generations
        assert {p.parent.parent for p in result.manifests_written} == {base, base / "A001"}
        # The wholesale exclusion is the parent's own pattern.
        assert "/B002/" in ascmhl_history.load_history(base).latest_ignore_patterns()
        assert not any("B002" in p for p in ascmhl_history.load_history(base / "A001").latest_ignore_patterns())
        assert "B002/ascmhl" not in manifest_of(result, base).read_text()
        assert ascmhl_history.verify_ascmhl(base).code == 0
        assert ascmhl_history.verify_ascmhl(base / "B002").code == 0


class TestHistoryInterop:
    def test_generate_extends_a_history_of_another_format(self, tmp_path):
        root = tmp_path / "card"
        make_tree(root, {"Clips/a.mov": b"aa", "Sidecar.txt": b"s"})
        generate(root, algorithms=("xxh128",))
        make_package(root, {}, hash_format="md5")
        assert ascmhl_history.verify_ascmhl(root).code == 0

    def test_generate_extends_a_package_with_directory_hashes(self, package):
        result = generate(package)
        assert result.report.code == 0
        assert set(generate_statuses(result).values()) == {Status.OK}

    @pytest.mark.parametrize(
        ("fmt", "content", "structure"),
        [
            ("xxh64", "70d5c1c066c8f19c", "0c30dab805b17117"),
            (
                "c4",
                "c43RjoHuZ4LHMPA8huFvM58Gc2MvtwuhZFNp1dGKcykhDo5Fb8PT4PgbfdcSb2dYC1pEqtMwUpQCsJoNee4cdToaxy",
                "c45H3kVorWt8wYy6PkZq34KtE197JUya7Fse1Mhwqiq5TvfiZ9peDCNL2BkSVCTpUiT7Mrj3NdQs4M67fge1xwqf9D",
            ),
        ],
    )
    def test_roothash_digests_match_the_reference_implementation(self, tmp_path, fmt, content, structure):
        """
        The spec's directory hash construction (6.5.2), pinned to the digests
        the reference `ascmhl` implementation (1.2) writes for the same tree -
        in two formats so the base-58 C4 case is covered as well.
        """
        root = tmp_path / "ours"
        make_tree(root, {"Clips/x.bin": b"xxdata", "top.txt": b"top"})
        generate(root, algorithms=(fmt,), directory_hashes=True)
        text = next((root / "ascmhl").glob("0001_*.mhl")).read_text()
        assert re.findall(r">([^<\s]+)</", block(r"<roothash>.*?</roothash>", text)) == [content, structure]


class TestLatestDirEntries:
    """
    A directory's recorded pair comes from one generation - spec 6.5.2 requires
    both halves to carry the same formats, and a pair describes one moment.
    """

    @staticmethod
    def _gen(number, content, structure):
        rec = MediaRecord(
            path="Clips",
            is_directory=True,
            dir_content=[HashEntry(f, d) for f, d in content],
            dir_structure=[HashEntry(f, d) for f, d in structure],
        )
        return Generation(number=number, file_path=Path(f"/x/{number}.mhl"), records=[rec], ignore_patterns=[])

    def _history(self, *generations):
        return History(root=Path("/x"), generations=list(generations))

    def test_a_format_recorded_on_one_side_only_is_dropped(self):
        """A manifest that already breaks 6.5.2 must not push the breakage into ours."""
        gen = self._gen(1, [("md5", "c" * 32), ("xxh64", "3" * 16)], [("xxh64", "4" * 16)])
        content, structure = latest_dir_entries(self._history(gen), "Clips")
        assert (content, structure) == ({"xxh64": "3" * 16}, {"xxh64": "4" * 16})

    def test_halves_are_never_assembled_across_generations(self):
        """
        The older generation carries md5 for both halves, the newer only xxh64.
        Filling md5 in from the older one would pair hashes of two different
        states, so the newer generation's pair stands alone.
        """
        old = self._gen(1, [("md5", "a" * 32), ("xxh64", "1" * 16)], [("md5", "b" * 32), ("xxh64", "2" * 16)])
        new = self._gen(2, [("xxh64", "3" * 16)], [("xxh64", "4" * 16)])
        content, structure = latest_dir_entries(self._history(old, new), "Clips")
        assert (content, structure) == ({"xxh64": "3" * 16}, {"xxh64": "4" * 16})

    def test_a_generation_without_usable_hashes_falls_through_to_an_older_one(self):
        """An empty pair (`create -n`, or our own rename guard) records nothing to carry."""
        old = self._gen(1, [("xxh64", "1" * 16)], [("xxh64", "2" * 16)])
        empty = self._gen(2, [], [])
        assert latest_dir_entries(self._history(old, empty), "Clips") == ({"xxh64": "1" * 16}, {"xxh64": "2" * 16})
        assert latest_dir_entries(self._history(empty), "Clips") == ({}, {})

    def test_failed_entries_never_count(self):
        gen = self._gen(1, [("xxh64", "1" * 16)], [("xxh64", "2" * 16)])
        gen.records[0].dir_content[0] = HashEntry("xxh64", "9" * 16, "failed")
        assert latest_dir_entries(self._history(gen), "Clips") == ({}, {})


def _file_entry(path, hashes, previous_path=None):
    return MediaRecord(
        path=path,
        size=2,
        previous_path=previous_path,
        creation_date="2026-01-01T00:00:00Z",
        last_modification_date="2026-01-01T00:00:00Z",
        entries=[HashEntry(fmt, digest, "original", "2026-01-01T00:00:00Z") for fmt, digest in hashes],
    )


def _dir_entry(path, content, structure):
    return MediaRecord(
        path=path,
        is_directory=True,
        dir_content=[HashEntry(fmt, digest, "original") for fmt, digest in content],
        dir_structure=[HashEntry(fmt, digest, "original") for fmt, digest in structure],
    )


class TestGenerateSubset:
    """
    generate narrowed to a select subset of an existing history: the generation
    it appends records the files the subset covers and nothing else, and what
    lies outside is neither read nor reported.
    """

    @staticmethod
    def _day(tmp_path):
        root = tmp_path / "Day01"
        make_tree(root, {"A001/C1.mov": b"a1", "A001/C2.mov": b"a2", "B002/C3.mov": b"b3"})
        generate(root)
        return root

    @staticmethod
    def _run(root, *paths, ignore_patterns=(), **kwargs):
        options = GenerateOptions(algorithms=("xxh64",), ignore_patterns=ignore_patterns)
        result = generate_ascmhl(root, options, subset=Subset.parse([Path(root) / p for p in paths], root), **kwargs)
        check_package_files(Path(root))
        return result

    @staticmethod
    def _actions(manifest):
        """{path: actions} of the <hash> records a written generation holds."""
        generation = ascmhl_history.parse_generation_manifest(manifest, 0)
        return {rec.path: {e.action for e in rec.entries} for rec in generation.records}

    def test_subset_generation_records_only_the_selected_files(self, tmp_path):
        root = self._day(tmp_path)
        (root / "B002" / "C3.mov").write_bytes(b"XX")  # outside the subset: not read,
        (root / "B002" / "late.mov").write_bytes(b"late")  # not recorded
        totals: list[int] = []
        result = self._run(root, "A001", on_total=totals.append)
        assert (result.generate_code, totals) == (0, [4])
        assert generate_statuses(result) == {"A001/C1.mov": Status.OK, "A001/C2.mov": Status.OK}
        assert self._actions(manifest_of(result, root)) == {"A001/C1.mov": {"verified"}, "A001/C2.mov": {"verified"}}
        assert result.report.notices[0] == "[NOTICE] subset: 2 files hashed, nothing else read"
        assert len(ascmhl_history.load_history(root).generations) == 2

    def test_subset_records_new_files_as_original(self, tmp_path):
        """A file added to a managed data set is recorded without checking the
        rest (Guidelines 2.1.3)."""
        root = self._day(tmp_path)
        (root / "B002" / "C3.mov").write_bytes(b"XX")
        make_tree(root, {"Reports/report.pdf": b"pdf"})
        result = self._run(root, "Reports/report.pdf")
        assert (result.generate_code, generate_statuses(result)) == (0, {"Reports/report.pdf": Status.NEW})
        assert self._actions(manifest_of(result, root)) == {"Reports/report.pdf": {"original"}}

    def test_failures_inside_the_subset_keep_their_codes(self, tmp_path):
        root = self._day(tmp_path)
        (root / "A001" / "C1.mov").write_bytes(b"XX")
        (root / "A001" / "C2.mov").unlink()
        result = self._run(root, "A001")
        assert result.generate_code == 11
        assert generate_statuses(result) == {"A001/C1.mov": Status.MISMATCH, "A001/C2.mov": Status.MISSING}
        assert self._actions(manifest_of(result, root)) == {"A001/C1.mov": {"failed"}}

    def test_a_nested_history_is_appended_and_referenced_and_the_rest_left_alone(self, tmp_path):
        root = tmp_path / "Day01"
        make_tree(root, {"A001/C1.mov": b"a1", "B002/C3.mov": b"b3", "notes.txt": b"n"})
        for history_root in (root / "A001", root / "B002", root):
            generate(history_root)
        b002_before = len(ascmhl_history.load_history(root / "B002").generations)
        result = self._run(root, "A001/C1.mov")
        assert result.generate_code == 0
        a001 = manifest_of(result, root / "A001")
        assert self._actions(a001) == {"C1.mov": {"verified"}}
        top = manifest_of(result, root)
        assert self._actions(top) == {}  # a reference to A001's new generation only
        assert f"A001/ascmhl/{a001.name}" in top.read_text()
        assert len(result.manifests_written) == 2  # B002 untouched
        assert len(ascmhl_history.load_history(root / "B002").generations) == b002_before
        assert ascmhl_history.verify_ascmhl(root).code == 0

    def test_what_a_subset_cannot_honour_is_refused_before_any_byte_is_read(self, tmp_path):
        root = self._day(tmp_path)
        with pytest.raises(
            SubsetError, match=re.escape(f"'{root / 'ghost.mov'}' is neither recorded in the history nor on disk")
        ):
            self._run(root, "A001", "ghost.mov")

        fresh = tmp_path / "fresh"
        make_tree(fresh, {"a.mov": b"a"})
        with pytest.raises(SubsetError, match="has no ASC MHL history") as exc:
            generate_ascmhl(fresh, subset=Subset.parse([fresh / "a.mov"], fresh))
        assert "spec 5.6.2" in str(exc.value)
        assert not (fresh / "ascmhl").exists()
        assert len(ascmhl_history.load_history(root).generations) == 1  # nothing appended above either

    def test_ignore_patterns_go_where_a_full_run_records_them_in_the_histories_the_subset_reaches(self, tmp_path):
        """
        `-e` with a subset heals a deliberate deletion while hashing only its
        folder ([[ignore-patterns-deletions-and-nested-scope]]): the pattern is
        recorded, the record stays, and the next verify is clean. A path the new
        pattern excludes is refused with that reason, not "neither recorded nor
        on disk".
        """
        root = self._day(tmp_path)
        (root / "A001" / "C2.mov").unlink()
        totals: list[int] = []
        result = self._run(root, "A001", ignore_patterns=("/A001/C2.mov",), on_total=totals.append)
        assert (result.generate_code, totals) == (0, [2])  # C1.mov alone was hashed
        assert generate_statuses(result) == {"A001/C1.mov": Status.OK}
        assert "/A001/C2.mov" in ascmhl_history.load_history(root).latest_ignore_patterns()
        assert ascmhl_history.verify_ascmhl(root).code == 0
        with pytest.raises(SubsetError, match="is excluded by the history's ignore patterns"):
            self._run(root, "A001/C1.mov", ignore_patterns=("/A001/C1.mov",))

    def test_a_pattern_reaching_a_nested_history_the_subset_leaves_alone_is_refused(self, tmp_path):
        """
        Spec 5.3.2: an ignore update affects the entire data set and is
        propagated into nested histories with new generations. One that names
        the unreached root itself stays the parent's wholesale exclusion, and
        one anchored elsewhere never gets there.
        """
        root = tmp_path / "Day01"
        make_tree(root, {"A001/C1.mov": b"a1", "B002/x.mov": b"b", "B002/junk.tmp": b"j", "notes.txt": b"n"})
        generate(root / "B002")
        generate(root)
        with pytest.raises(SubsetError) as exc:
            self._run(root, "A001", ignore_patterns=("*.tmp",))
        assert exc.value.code == 2
        assert "-e '*.tmp' also applies to the nested history at 'B002', which the subset does not reach" in str(
            exc.value
        )
        assert "Add 'B002' to the subset" in str(exc.value)
        assert len(ascmhl_history.load_history(root).generations) == 1  # refused before anything was written

        result = self._run(root, "B002/x.mov", ignore_patterns=("*.tmp",))  # B002 reached: it records the pattern
        assert result.generate_code == 0
        assert "*.tmp" in ascmhl_history.load_history(root / "B002").latest_ignore_patterns()
        assert "*.tmp" in ascmhl_history.load_history(root).latest_ignore_patterns()
        assert ascmhl_history.verify_ascmhl(root).code == 0

        b002_before = len(ascmhl_history.load_history(root / "B002").generations)
        result = self._run(root, "A001", ignore_patterns=("/B002/", "/A001/sub/*.tmp", "/Other/*.tmp"))
        assert result.generate_code == 0
        recorded = set(ascmhl_history.load_history(root).latest_ignore_patterns())
        assert {"/B002/", "/A001/sub/*.tmp", "/Other/*.tmp"} <= recorded
        assert len(ascmhl_history.load_history(root / "B002").generations) == b002_before

    def test_directory_hashes_are_recorded_for_covered_directories_only_and_no_roothash(self, tmp_path):
        """
        A directory hash folds over everything beneath its directory, so a
        subset generation records one for a directory it wholly covers, none for
        the partly covered ancestors, and no <roothash> at all: that "represents
        the entire managed data set" (spec 6.4.3). A mismatch in a covered
        directory warns (12); the partial ones never raise one.
        """
        root = tmp_path / "Day01"
        make_tree(root, {"A001/sub/C1.mov": b"a1", "A001/C2.mov": b"a2", "B002/C3.mov": b"b3", "notes.txt": b"n"})
        generate(root, directory_hashes=True)
        options = GenerateOptions(algorithms=("xxh64",), directory_hashes=True)
        sub = Subset.parse([root / "A001" / "sub"], root)
        result = generate_ascmhl(root, options, subset=sub)
        check_package_files(root)
        assert (result.generate_code, result.report.code) == (0, 0)
        manifest = manifest_of(result, root)
        assert "<roothash>" not in manifest.read_text()
        generation = ascmhl_history.parse_generation_manifest(manifest, 0)
        assert [r.path for r in generation.records if r.is_directory] == ["A001/sub"]
        (root / "B002" / "late.mov").write_bytes(b"late")  # B002's and the root's pairs have moved
        (root / "A001" / "sub" / "D1.mov").write_bytes(b"d1")  # and sub's, inside the subset
        result = generate_ascmhl(root, options, subset=sub)
        check_package_files(root)
        assert (result.generate_code, result.report.code) == (0, 12)
        assert [e.path for e in result.report.entries if e.warning] == ["A001/sub"]
        assert ascmhl_history.verify_ascmhl(root, directory_hashes=True).code == 12  # B002 and the root, as before

        result = generate_ascmhl(root, options, subset=Subset.parse([root / "notes.txt"], root))
        assert result.report.notices[-1] == "[NOTICE] directory hashes: no directory lies wholly inside the subset"
        records = ascmhl_history.parse_generation_manifest(manifest_of(result, root), 0).records
        assert not any(r.is_directory for r in records)

    def test_a_nested_history_inside_a_covered_directory_takes_the_child_roothash(self, tmp_path):
        """Spec 6.5.2 Note 1: the nested root's pair is the child's fresh
        roothash, and the child does get one."""
        root = tmp_path / "Day01"
        make_tree(root, {"Cards/A001/C1.mov": b"a1", "Cards/A001/C2.mov": b"a2", "notes.txt": b"n"})
        generate(root / "Cards" / "A001", directory_hashes=True)
        generate(root, directory_hashes=True)
        options = GenerateOptions(algorithms=("xxh64",), directory_hashes=True)
        result = generate_ascmhl(root, options, subset=Subset.parse([root / "Cards"], root))
        check_package_files(root)
        assert result.generate_code == 0
        child = manifest_of(result, root / "Cards" / "A001").read_text()
        child_roothash = block(r"<roothash>.*?</roothash>", child)
        top = manifest_of(result, root).read_text()
        assert "<roothash>" not in top
        parent_a001 = block(r"<path[^>]*>Cards/A001</path>.*?</directoryhash>", block(r"<hashes>.*?</hashes>", top))
        for digest in re.findall(r">([0-9a-f]{16})<", child_roothash):
            assert digest in parent_a001

        # Only a file of the nested History: its root is partial, so the parent records nothing for it.
        result = generate_ascmhl(root, options, subset=Subset.parse([root / "Cards" / "A001" / "C1.mov"], root))
        check_package_files(root)
        assert "<roothash>" not in manifest_of(result, root / "Cards" / "A001").read_text()
        assert "<directoryhash>" not in manifest_of(result, root).read_text()


class TestSuppliedDigests:
    """
    `precomputed` only supplies digests: nothing is read, and what gets recorded
    is the whole scope - or the subset's choice alone.
    """

    @staticmethod
    def _no_hashing(monkeypatch):
        def refuse(*_args, **_kwargs):
            raise AssertionError("a run with supplied digests must read nothing")

        monkeypatch.setattr("mhl_suite.record.compute_entries", refuse)
        monkeypatch.setattr("mhl_suite.ascmhl_generate.compute_entries", refuse)

    def test_a_subset_with_supplied_digests_records_it_alone_and_reads_nothing(self, tmp_path, monkeypatch):
        root = tmp_path / "Day01"
        make_tree(root, {"A001/C1.mov": b"a1", "B002/C3.mov": b"b3", "notes.txt": b"n"})
        for history_root in (root / "A001", root / "B002", root):
            generate(history_root)
        b002_before = len(ascmhl_history.load_history(root / "B002").generations)
        (root / "A001" / "C2.mov").write_bytes(b"a2")
        self._no_hashing(monkeypatch)
        digests = {
            "A001/C1.mov": [HashEntry("xxh64", xxhash.xxh64(b"a1").hexdigest())],
            "A001/C2.mov": [HashEntry("xxh64", xxhash.xxh64(b"a2").hexdigest())],
        }
        result = generate_ascmhl(
            root, GenerateOptions(process="transfer"), precomputed=digests, subset=Subset(tuple(digests))
        )
        check_package_files(root)
        assert result.generate_code == 0
        assert generate_statuses(result) == {"A001/C1.mov": Status.OK, "A001/C2.mov": Status.NEW}
        assert result.report.notices[0] == "[NOTICE] subset: 2 files recorded from supplied digests, nothing read"
        a001 = manifest_of(result, root / "A001")
        assert {
            r.path: {e.action for e in r.entries} for r in ascmhl_history.parse_generation_manifest(a001, 0).records
        } == {
            "C1.mov": {"verified"},
            "C2.mov": {"original"},
        }
        top = ascmhl_history.parse_generation_manifest(manifest_of(result, root), 0)
        assert top.records == []  # a reference to A001's new generation only
        assert len(ascmhl_history.load_history(root / "B002").generations) == b002_before  # left alone
        assert ascmhl_history.verify_ascmhl(root).code == 0

    def test_every_walked_file_needs_a_digest_matched_by_bytes_or_identity(self, tmp_path, monkeypatch):
        root = tmp_path / "card"
        make_tree(root, {"a.txt": b"x", "b.txt": b"y"})
        generate(root)
        self._no_hashing(monkeypatch)
        with pytest.raises(AscmhlGenerateError, match=re.escape("no digest was supplied for 1 file in scope: b.txt")):
            generate_ascmhl(root, precomputed={"a.txt": [HashEntry("xxh64", XXH64_X)]})
        assert len(ascmhl_history.load_history(root).generations) == 1  # nothing written

        nfc, nfd = "ros\u00e9.txt", "rose\u0301.txt"
        (root / nfd).write_bytes(b"r")
        walked = next(n for n in os.listdir(root) if n.startswith("ros"))
        other = nfc if walked == nfd else nfd  # the key in the other form still finds the file
        digests = {
            "a.txt": [HashEntry("xxh64", XXH64_X)],
            "b.txt": [HashEntry("xxh64", xxhash.xxh64(b"y").hexdigest())],
            other: [HashEntry("xxh64", xxhash.xxh64(b"r").hexdigest())],
        }
        result = generate_ascmhl(root, precomputed=digests)
        assert result.generate_code == 0
        assert {e.path for e in result.report.entries} == {"a.txt", "b.txt", walked}
        assert walked.encode() in manifest_of(result, root).read_bytes()
