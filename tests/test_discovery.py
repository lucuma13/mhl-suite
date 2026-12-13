"""
Discovery and the cross-dialect orchestrator (mhl_suite.discovery).

This is where "both dialects verify in-process" actually happens: discover
every manifest under a tree once into typed items (ASC MHL generations
deduplicated to one package item) and route each to the right dialect engine.
"""

import io
import tempfile
import unicodedata
from collections import Counter
from pathlib import Path

import pytest
from hypothesis import HealthCheck, assume, given, settings, strategies

from mhl_suite import discovery
from mhl_suite.ascmhl_ops import flatten_ascmhl
from mhl_suite.discovery import (
    AscmhlHistory,
    ClassicManifest,
    StandaloneManifest,
    UnreadableDirectory,
    hashlist_dialect,
)
from mhl_suite.errors import MhlError
from mhl_suite.verify import RenderedLine, VerifyReport
from tests.helpers import make_mhl_with_size, make_package, make_tree, unlistable

# Minimal ASC MHL v2 manifest body - enough for is_ascmhl_v2()'s header check
# (namespace + version) to classify a file as ASC MHL during selection. Dedup
# groups generations by their `ascmhl/` package only when the header says v2.
_V2_MHL = b'<hashlist version="2.0" xmlns="urn:ASC:MHL:v2.0"/>'

# Windows reserved device names: creating a directory/file with one of these
# stems (any case) fails with WinError 3, regardless of extension.
_WINDOWS_RESERVED_NAMES = (
    {"CON", "PRN", "AUX", "NUL"} | {f"COM{i}" for i in range(1, 10)} | {f"LPT{i}" for i in range(1, 10)}
)

# Hypothesis strategy for valid filename stems: Unicode letters, digits and
# symbols (including emoji), plus "_-". We keep only NFC-normalised stems so two
# "distinct" names can't collapse onto the same file on a
# normalisation-insensitive filesystem (APFS/HFS+), and skip leading "._" (the
# resource-fork filter), blanks, and Windows-reserved device names.
_filename_stem = strategies.text(
    alphabet=strategies.characters(
        whitelist_categories=("Ll", "Lu", "Nd", "So"),
        whitelist_characters="_-",
    ),
    min_size=1,
    max_size=20,
).filter(
    lambda s: (
        not s.startswith("._")
        and s.strip()
        and unicodedata.is_normalized("NFC", s)
        and s.upper() not in _WINDOWS_RESERVED_NAMES
    )
)

_generations_per_pkg = strategies.integers(min_value=1, max_value=4)


def _fs_name_key(name: str) -> str:
    """
    Key under which two stems become the *same* file on a case-insensitive,
    normalisation-insensitive filesystem (macOS APFS/HFS+): case-folded and
    NFC-normalised. Package-name lists are made unique by this key, not by plain
    string equality, so generated names like "Ŭ"/"ŭ" can't map to one on-disk
    directory and break the one-package-per-name assumption these tests rely on.
    """
    return unicodedata.normalize("NFC", name.casefold())


def _selected_paths(root: Path, *, recursive: bool = True) -> list[Path]:
    """Each discovered item's representative manifest file."""
    return [
        item.latest if isinstance(item, AscmhlHistory) else item.path
        for item in discovery.discover(root, recursive=recursive)
    ]


class TestFindMhlFiles:
    """Discovery walks case-insensitively and skips macOS resource forks."""

    def test_case_insensitive_recursive(self, tmp_path):
        make_tree(tmp_path, {"a.mhl": b"", "sub/B.MHL": b"", "sub/deep/c.MhL": b""})
        found = {p.name for p in discovery._walk(tmp_path, recursive=True)[0]}
        assert found == {"a.mhl", "B.MHL", "c.MhL"}

    def test_skips_resource_forks(self, tmp_path):
        make_tree(tmp_path, {"real.mhl": b"", "._real.mhl": b""})
        found = [p.name for p in discovery._walk(tmp_path, recursive=True)[0]]
        assert found == ["real.mhl"]

    def test_ignores_non_mhl(self, tmp_path):
        make_tree(tmp_path, {"keep.mhl": b"", "notes.txt": b"", "data.xml": b""})
        found = {p.name for p in discovery._walk(tmp_path, recursive=True)[0]}
        assert found == {"keep.mhl"}


class TestDiscover:
    """
    discover() keeps one item per ASC package and passes classic manifests
    through as their own items.
    """

    def test_ascmhl_package_dedups_to_latest_generation(self, tmp_path):
        make_tree(
            tmp_path,
            {
                "pkg/ascmhl/0001.mhl": _V2_MHL,
                "pkg/ascmhl/0002.mhl": _V2_MHL,
                "pkg/ascmhl/0003.mhl": _V2_MHL,
            },
        )
        (item,) = discovery.discover(tmp_path, recursive=True)
        assert isinstance(item, AscmhlHistory)
        assert item.latest.name == "0003.mhl"
        assert [p.name for p in item.manifests] == ["0001.mhl", "0002.mhl", "0003.mhl"]

    def test_classic_files_pass_through(self, tmp_path):
        make_tree(tmp_path, {"one.mhl": b"", "sub/two.mhl": b""})
        items = discovery.discover(tmp_path, recursive=True)
        assert all(isinstance(i, ClassicManifest) for i in items)
        assert {p.name for p in _selected_paths(tmp_path)} == {"one.mhl", "two.mhl"}

    def test_mixed_tree_keeps_classic_and_latest_asc(self, tmp_path):
        make_tree(
            tmp_path,
            {
                "data.mhl": b"",
                "pkg/ascmhl/0001.mhl": _V2_MHL,
                "pkg/ascmhl/0002.mhl": _V2_MHL,
                "._fork.mhl": b"",
            },
        )
        assert {p.name for p in _selected_paths(tmp_path)} == {"data.mhl", "0002.mhl"}

    def test_ascmhl_folder_directly_under_scan_root_yields_latest(self, tmp_path):
        """
        An ascmhl/ immediately under the scan root (no package dir) still dedups
        to exactly one item - represented by the latest generation.
        """
        make_tree(
            tmp_path,
            {
                "ascmhl/0001.mhl": _V2_MHL,
                "ascmhl/0002.mhl": _V2_MHL,
                "ascmhl/0003.mhl": _V2_MHL,
            },
        )
        selected = _selected_paths(tmp_path)
        assert len(selected) == 1
        assert selected[0].name == "0003.mhl"

    def test_nested_history_folds_into_enclosing_item(self, tmp_path):
        """
        A History nested inside another discovered History's media directory
        contributes no item of its own: hash records live in the History
        closest to the file and the loader assembles the full record set
        across nested Histories (spec 5.3.2/5.3.3), so the outer item already
        covers it - a second item would verify its files twice (and append a
        second, unreferenced generation when recording).
        """
        make_tree(
            tmp_path,
            {
                "ascmhl/0001.mhl": _V2_MHL,
                "pkg/ascmhl/0001.mhl": _V2_MHL,
                "pkg/ascmhl/0002.mhl": _V2_MHL,
            },
        )
        (item,) = discovery.discover(tmp_path, recursive=True)
        assert isinstance(item, AscmhlHistory)
        assert item.root == tmp_path

    def test_sibling_histories_stay_separate_items(self, tmp_path):
        """Histories that don't enclose one another each keep their own item."""
        make_tree(
            tmp_path,
            {
                "a/ascmhl/0001.mhl": _V2_MHL,
                "b/ascmhl/0001.mhl": _V2_MHL,
                "b/ascmhl/0002.mhl": _V2_MHL,
            },
        )
        items = discovery.discover(tmp_path, recursive=True)
        roots = [item.root for item in items if isinstance(item, AscmhlHistory)]
        assert len(items) == 2
        assert roots == [tmp_path / "a", tmp_path / "b"]

    def test_classic_v1_inside_ascmhl_folder_is_not_grouped_as_package(self, tmp_path):
        """
        Dialect is decided by the header, not the folder name: a classic v1
        manifest that happens to sit inside an `ascmhl/` folder passes through
        as its own classic item instead of being folded into - and distorting -
        the real v2 package's generation dedup.
        """
        make_tree(
            tmp_path,
            {
                "pkg/ascmhl/0001.mhl": _V2_MHL,
                "pkg/ascmhl/0002.mhl": _V2_MHL,
                "pkg/ascmhl/copy.mhl": _V2_MHL,
                "pkg/ascmhl/legacy.mhl": b'<hashlist version="1.1"/>',
            },
        )
        # The v2 package dedups to its latest generation (0002); the v1 file
        # stands on its own key.
        assert {p.name for p in _selected_paths(tmp_path)} == {"0002.mhl", "legacy.mhl"}

    @pytest.mark.parametrize("header", ["unreadable", "not well-formed", "classic"])
    def test_file_named_as_a_generation_belongs_to_its_history(self, tmp_path, monkeypatch, header):
        """
        The loader takes it for a generation whatever its header: its History
        reports it, and it is no item of its own.
        """
        content = {"not well-formed": b"\0\0\0\0", "classic": b'<hashlist version="1.1"/>'}.get(header, _V2_MHL)
        folder = tmp_path / "pkg" / "ascmhl"
        make_tree(folder, {"0001.mhl": _V2_MHL, "0002.mhl": content, "legacy.mhl": content})
        real = discovery.xmlutil.root_element

        def refused(source):
            if Path(source).name != "0001.mhl":
                raise PermissionError(13, "Permission denied")
            return real(source)

        if header == "unreadable":
            monkeypatch.setattr(discovery.xmlutil, "root_element", refused)
        history, other = discovery.discover(tmp_path, recursive=True)
        assert isinstance(history, AscmhlHistory)
        assert (history.root, history.manifests) == (tmp_path / "pkg", [folder / "0001.mhl"])
        assert isinstance(other, ClassicManifest)
        assert other.path == folder / "legacy.mhl"
        assert discovery.item_root(discovery.classify(folder / "0002.mhl")) == tmp_path / "pkg"

    def test_directory_that_cannot_be_listed_is_an_item_in_its_place(self, tmp_path, monkeypatch):
        """
        What it holds was not found, so the search says so - unless it lies in a
        discovered History's media directory, whose History reports it.
        """
        make_tree(
            tmp_path,
            {
                "A001/ascmhl/0001.mhl": _V2_MHL,
                "A001/Clips/sub": None,
                "A002": None,
                "loose/sub": None,
                "loose/x.mhl": b'<hashlist version="1.1"/>',
            },
        )
        in_history, card, beside = tmp_path / "A001" / "Clips" / "sub", tmp_path / "A002", tmp_path / "loose" / "sub"
        unlistable(monkeypatch, in_history, card, beside)

        found = discovery.discover(tmp_path, recursive=True)
        kinds = [AscmhlHistory, UnreadableDirectory, UnreadableDirectory, ClassicManifest]
        assert [type(item) for item in found] == kinds
        assert [item.label for item in found] == [str(tmp_path / "A001"), str(card), str(beside), "x.mhl"]
        targets = discovery.schema_targets(tmp_path, recursive=True)
        assert [t.path for t in targets if isinstance(t, UnreadableDirectory)] == [in_history, card, beside]
        assert [item.label for item in discovery.discover(card)] == [str(card)]
        with pytest.raises(MhlError, match="cannot be read: Permission denied") as excinfo:
            discovery.all_readable(found)
        assert (excinfo.value.subject, excinfo.value.code) == (str(card), 1)

    def test_a_named_manifest_or_history_folder_classifies_directly(self, tmp_path):
        make_tree(tmp_path, {"pkg/ascmhl/0001.mhl": _V2_MHL, "loose.mhl": b""})
        for src in (tmp_path / "pkg" / "ascmhl" / "0001.mhl", tmp_path / "pkg" / "ascmhl"):
            (pkg_item,) = discovery.discover(src)
            assert isinstance(pkg_item, AscmhlHistory)
            assert pkg_item.root == tmp_path / "pkg"
        (classic_item,) = discovery.discover(tmp_path / "loose.mhl")
        assert isinstance(classic_item, ClassicManifest)

    def test_a_history_folder_left_with_its_chain_is_still_an_item(self, tmp_path):
        """
        The chain lists a History's generations, so an ascmhl/ folder holding
        one stands for its History with no generation left - verify then reports
        the loss. A folder holding neither records nothing.
        """
        make_tree(tmp_path, {"pkg/ascmhl/ascmhl_chain.xml": b"<x/>", "loose/ascmhl/notes.txt": b""})
        (item,) = discovery.discover(tmp_path, recursive=True)
        assert isinstance(item, AscmhlHistory)
        assert (item.root, item.manifests, item.latest) == (tmp_path / "pkg", [], tmp_path / "pkg" / "ascmhl")


class TestDiscoverScope:
    """
    Without -r a directory stands for the manifests whose scope it is: its own
    ascmhl/ History and the .mhl files directly in it. -r widens discovery to
    the whole tree.
    """

    def test_a_directory_takes_its_own_history_and_mhl_files_only(self, tmp_path):
        make_tree(
            tmp_path,
            {
                "card.mhl": b"",
                "ascmhl/0001.mhl": _V2_MHL,
                "sub/deeper.mhl": b"",
                "sub/ascmhl/0001.mhl": _V2_MHL,
                "other/ascmhl/0001.mhl": _V2_MHL,
            },
        )
        assert {p.name for p in _selected_paths(tmp_path, recursive=False)} == {"card.mhl", "0001.mhl"}
        (history,) = [i for i in discovery.discover(tmp_path) if isinstance(i, AscmhlHistory)]
        assert history.root == tmp_path

    def test_recursive_reaches_every_manifest_below(self, tmp_path):
        make_tree(tmp_path, {"day/a/card.mhl": b"", "day/b/ascmhl/0001.mhl": _V2_MHL})
        assert discovery.discover(tmp_path) == []
        assert [type(i) for i in discovery.discover(tmp_path, recursive=True)] == [ClassicManifest, AscmhlHistory]

    def test_schema_targets_follow_the_same_scope(self, tmp_path):
        make_tree(
            tmp_path,
            {
                "card.mhl": b"",
                "ascmhl_collection.xml": b"",
                "ascmhl/0001.mhl": _V2_MHL,
                "ascmhl/ascmhl_chain.xml": b"",
                "sub/deeper.mhl": b"",
            },
        )
        names = {p.name for p in discovery.all_readable(discovery.schema_targets(tmp_path))}
        assert names == {"card.mhl", "ascmhl_collection.xml", "0001.mhl", "ascmhl_chain.xml"}
        below = discovery.all_readable(discovery.schema_targets(tmp_path, recursive=True))
        assert "deeper.mhl" in {p.name for p in below}


class TestDiscoverInvariants:
    """
    Property-based invariants over generated layouts, complementing the unit
    cases above. @given tests manage their own TemporaryDirectory rather than
    the function-scoped tmp_path, which is not reset between generated examples.
    """

    @given(
        pkg_names=strategies.lists(_filename_stem, min_size=1, max_size=5, unique_by=_fs_name_key),
        gen_counts=strategies.lists(_generations_per_pkg, min_size=1, max_size=5),
    )
    @settings(max_examples=80, suppress_health_check=[HealthCheck.too_slow])
    def test_each_ascmhl_package_selected_at_most_once(self, pkg_names, gen_counts):
        """No matter how many generation files a package has, discover() must
        return at most one item per ascmhl/ directory."""
        counts = (gen_counts + [1] * len(pkg_names))[: len(pkg_names)]

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            package_dirs = set()
            for name, n_gens in zip(pkg_names, counts, strict=True):
                ascdir = root / name / "ascmhl"
                ascdir.mkdir(parents=True, exist_ok=True)
                package_dirs.add(ascdir)
                for i in range(1, n_gens + 1):
                    (ascdir / f"{i:04d}.mhl").write_bytes(_V2_MHL)

            selected = _selected_paths(root)

            dir_counts = Counter(f.parent for f in selected if f.parent in package_dirs)
            for ascdir, count in dir_counts.items():
                assert count == 1, f"{ascdir} appears {count} times in selection; expected exactly 1"

    @given(
        pkg_names=strategies.lists(_filename_stem, min_size=1, max_size=4, unique_by=_fs_name_key),
        gen_counts=strategies.lists(_generations_per_pkg, min_size=1, max_size=4),
    )
    @settings(max_examples=80, suppress_health_check=[HealthCheck.too_slow])
    def test_latest_generation_is_always_selected(self, pkg_names, gen_counts):
        """discover() must represent each ASC MHL package by its
        lexicographically largest filename (i.e. the latest generation)."""
        counts = (gen_counts + [1] * len(pkg_names))[: len(pkg_names)]

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            expected: dict[Path, Path] = {}
            for name, n_gens in zip(pkg_names, counts, strict=True):
                ascdir = root / name / "ascmhl"
                ascdir.mkdir(parents=True, exist_ok=True)
                for i in range(1, n_gens + 1):
                    (ascdir / f"{i:04d}.mhl").write_bytes(_V2_MHL)
                expected[ascdir] = ascdir / f"{n_gens:04d}.mhl"

            selected_set = set(_selected_paths(root))

            for ascdir, latest in expected.items():
                assert latest in selected_set, (
                    f"Expected latest generation {latest.name} to be selected for package {ascdir.parent.name}"
                )

    @given(mhl_names=strategies.lists(_filename_stem, min_size=1, max_size=6, unique=True))
    @settings(max_examples=60, suppress_health_check=[HealthCheck.too_slow])
    def test_loose_mhl_files_are_never_deduplicated_against_each_other(self, mhl_names):
        """Each distinct loose .mhl file (not inside an ascmhl/ folder) uses its own
        path as its dedup key, so N distinct loose files must yield N results."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in mhl_names:
                (root / f"{name}.mhl").write_text("")

            # Distinct names can still collide on a case-insensitive filesystem
            # (e.g. APFS), so compare against the files on disk.
            on_disk = list(root.glob("*.mhl"))
            selected = _selected_paths(root)
            assert len(selected) == len(on_disk), (
                f"Expected {len(on_disk)} loose files, got {len(selected)}: {[p.name for p in selected]}"
            )

    @given(
        pkg_names=strategies.lists(_filename_stem, min_size=1, max_size=3, unique=True),
        mhl_names=strategies.lists(_filename_stem, min_size=1, max_size=3, unique=True),
        gen_counts=strategies.lists(_generations_per_pkg, min_size=1, max_size=3),
    )
    @settings(max_examples=60, suppress_health_check=[HealthCheck.too_slow])
    def test_output_count_never_exceeds_input_count(self, pkg_names, mhl_names, gen_counts):
        """Total discovered items ≤ total .mhl files on disk: dedup can only
        reduce the count, never invent or duplicate items."""
        assume(not (set(pkg_names) & set(mhl_names)))
        counts = (gen_counts + [1] * len(pkg_names))[: len(pkg_names)]

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            total_files = 0

            for name, n_gens in zip(pkg_names, counts, strict=True):
                ascdir = root / name / "ascmhl"
                ascdir.mkdir(parents=True, exist_ok=True)
                for i in range(1, n_gens + 1):
                    (ascdir / f"{i:04d}.mhl").write_bytes(_V2_MHL)
                    total_files += 1

            for name in mhl_names:
                (root / f"{name}.mhl").write_text("")
                total_files += 1

            selected = _selected_paths(root)
            assert len(selected) <= total_files

    @given(
        n_pkgs=strategies.integers(min_value=0, max_value=3),
        n_loose=strategies.integers(min_value=0, max_value=3),
    )
    @settings(max_examples=60, suppress_health_check=[HealthCheck.too_slow])
    def test_output_is_always_sorted(self, n_pkgs, n_loose):
        """discover() must return items in sorted key order regardless of how
        many packages or loose files are present."""
        assume(n_pkgs + n_loose > 0)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            for i in range(n_pkgs):
                ascdir = root / f"pkg{i}" / "ascmhl"
                ascdir.mkdir(parents=True, exist_ok=True)
                (ascdir / "0001.mhl").write_bytes(_V2_MHL)

            for i in range(n_loose):
                (root / f"loose{i}.mhl").write_text("")

            keys = [
                i.root if isinstance(i, AscmhlHistory) else i.path for i in discovery.discover(root, recursive=True)
            ]
            assert keys == sorted(keys)


class TestVerifyItemDispatch:
    """verify_item routes by item type, both dialects in-process."""

    def test_classic_manifest_routes_to_classic_engine(self, tmp_path):
        manifest = make_mhl_with_size(tmp_path, "clip.mov", b"hello world")
        code, _mr = discovery.verify_item(discovery.classify(manifest), verbose=False)
        assert code == 0

    def test_classic_mismatch_surfaces_nonzero(self, tmp_path):
        manifest = make_mhl_with_size(tmp_path, "clip.mov", b"hello world")
        (tmp_path / "clip.mov").write_bytes(b"tampered")
        code, _mr = discovery.verify_item(discovery.classify(manifest), verbose=False)
        assert code != 0

    def test_ascmhl_manifest_routes_to_asc_engine(self, tmp_path):
        pkg = make_package(tmp_path / "pkg", {"top.txt": b"hello\n"})
        manifest = next((pkg / "ascmhl").glob("*.mhl"))
        code, _mr = discovery.verify_item(discovery.classify(manifest), verbose=False)
        assert code == 0

    def test_ascmhl_tamper_surfaces_mismatch(self, tmp_path):
        pkg = make_package(tmp_path / "pkg", {"top.txt": b"hello\n"})
        (pkg / "top.txt").write_bytes(b"CORRUPT\n")
        manifest = next((pkg / "ascmhl").glob("*.mhl"))
        code, _mr = discovery.verify_item(discovery.classify(manifest), verbose=False)
        assert code == 11

    def test_classic_nonzero_with_no_file_results_is_manifest_error(self, tmp_path, monkeypatch):
        """A non-zero report carrying no per-file entries (and not the malformed-XML
        case) is classified as a manifest-level 'error', not 'failed'."""
        manifest = make_mhl_with_size(tmp_path, "clip.mov", b"hello world")
        monkeypatch.setattr(discovery, "verify_classic", lambda *a, **kw: VerifyReport(entries=[], code=11))
        code, mr = discovery.verify_item(discovery.classify(manifest), verbose=False)
        assert code == 11
        assert mr is not None
        assert mr.manifest_status == "error"


class TestStandaloneManifestItem:
    """
    A standalone manifest paired with its root: never discovered, verified
    read-only.
    """

    def _item(self, tmp_path):
        pkg = make_package(tmp_path / "pkg", {"a.bin": b"x" * 30, "sub/b.bin": b"y" * 20})
        flatten_ascmhl(pkg, tmp_path / "out")
        return StandaloneManifest(path=next((tmp_path / "out").glob("packinglist__*.mhl")), root=pkg)

    def test_verifies_the_root_against_the_manifest(self, tmp_path):
        item = self._item(tmp_path)
        code, mr = discovery.verify_item(item, verbose=False)
        assert code == 0
        assert mr is not None
        assert mr.manifest_path == item.path
        assert sorted(e.path for e in mr.file_results) == ["a.bin", "sub/b.bin"]

    def test_loads_once(self, tmp_path):
        item = self._item(tmp_path)
        assert item.try_history() is item.load()

    def test_weight_is_the_recorded_bytes(self, tmp_path):
        item = self._item(tmp_path)
        assert item.weight() == 50

    def test_unloadable_manifest_weighs_nothing_and_is_the_verify_verdict(self, tmp_path):
        bad = tmp_path / "list.mhl"
        bad.write_text("<x/>")
        item = StandaloneManifest(path=bad, root=tmp_path)
        assert item.weight() == 0
        assert item.try_history() is None
        code, mr = discovery.verify_item(item, verbose=False)
        assert code == 1
        assert mr is not None
        assert mr.manifest_status == "error"

    def test_unreadable_manifest_is_an_error_with_the_reason(self, tmp_path, monkeypatch):
        item = self._item(tmp_path)
        emitted = []

        def _boom(*_a, **_k):
            raise PermissionError(13, "Permission denied")

        monkeypatch.setattr(discovery.ascmhl_history, "root_element", _boom)
        code, _mr = discovery.verify_item(item, verbose=False, emit=emitted.append)
        assert code == 1
        (line,) = emitted
        assert line.lines == [
            RenderedLine(f"'{item.path}' cannot be read: Permission denied", finding=True, verbatim=True)
        ]


class TestItemWeights:
    """Items weight themselves by recorded byte volume."""

    def test_byte_weight_counts_recomputable_entry_size(self, tmp_path):
        content = b"x" * 50
        item = discovery.classify(make_mhl_with_size(tmp_path, "clip.mov", content))
        assert item.weight() == len(content)

    def test_ascmhl_weight_counts_recorded_original_sizes(self, tmp_path):
        pkg = make_package(tmp_path / "pkg", {"a.bin": b"x" * 30, "sub/b.bin": b"y" * 20})
        item = discovery.classify(next((pkg / "ascmhl").glob("*.mhl")))
        assert item.weight() == 50


def test_hashlist_dialect_sniffs_a_stream_as_it_sniffs_a_file(tmp_path):
    """A manifest fetched into memory is classified by the same root-tag peek."""
    classic = b'<?xml version="1.0"?><hashlist version="1.1"><hash><file>a</file></hash></hashlist>'
    asc = b'<?xml version="1.0"?><hashlist version="2.0" xmlns="urn:ASC:MHL:v2.0"></hashlist>'
    (tmp_path / "c.mhl").write_bytes(classic)
    assert hashlist_dialect(tmp_path / "c.mhl") == hashlist_dialect(io.BytesIO(classic)) == "classic"
    assert hashlist_dialect(io.BytesIO(asc)) == "asc"
    assert hashlist_dialect(io.BytesIO(b"<x/>")) is None
    assert hashlist_dialect(io.BytesIO(b"<hashlist")) is None
