"""
The select subset: an ordinary path parsed against a data set's root, the
coverage and walk-pruning rules the engines narrow by, the check that refuses a
path matching nothing, and the inference of each path's MHL.
"""

import re
import unicodedata

import pytest

from mhl_suite.ascmhl_generate import GenerateOptions, generate_ascmhl
from mhl_suite.classic_seal import seal_classic
from mhl_suite.discovery import infer_subset_targets, item_root
from mhl_suite.subset import Subset, SubsetError
from tests.helpers import make_tree


def case_insensitive(directory):
    probe = directory / "CaseProbe"
    probe.write_bytes(b"")
    try:
        return (directory / "caseprobe").exists()
    finally:
        probe.unlink()


def targets(*paths, **kwargs):
    return infer_subset_targets([str(p) for p in paths], **kwargs)


class TestParse:
    def test_paths_are_ordinary_absolute_or_relative_to_the_current_directory(self, tmp_path, monkeypatch):
        root = tmp_path / "Day01"
        make_tree(root, {"A001/C2.mov": b"x"})
        monkeypatch.chdir(tmp_path)
        absolute = str(root / "A001" / "C2.mov")
        subset = Subset.parse(["Day01/A001/", "./Day01//B002/C1.mov", absolute, root / "A001"], root)
        assert subset is not None
        assert subset.paths == ("A001", "B002/C1.mov", "A001/C2.mov")  # root-relative, duplicates once
        assert subset.given == ("Day01/A001/", "./Day01//B002/C1.mov", absolute)

    def test_naming_the_root_itself_is_the_whole_data_set(self, tmp_path, monkeypatch):
        root = tmp_path / "Day01"
        make_tree(root, {"A001/C2.mov": b"x"})
        monkeypatch.chdir(root)
        assert Subset.parse(["."], root) is None
        assert Subset.parse(["A001", str(root)], root) is None

    def test_a_path_outside_the_root_is_refused(self, tmp_path, monkeypatch):
        root = tmp_path / "Day01"
        make_tree(root, {"notes.txt": b"n"})
        monkeypatch.chdir(root)
        for value in ("..", "../Day02/x.mov", "A001/../../x.mov", str(tmp_path / "Day02"), "/notes.txt"):
            with pytest.raises(SubsetError, match="is outside") as exc:
                Subset.parse([value], root)
            assert exc.value.code == 2

    def test_an_empty_path_is_refused(self, tmp_path):
        with pytest.raises(SubsetError, match="cannot be empty"):
            Subset.parse([""], tmp_path)

    def test_a_path_on_disk_is_spelled_as_its_entries_are(self, tmp_path):
        """
        On a case-insensitive volume `a001/c1.mov` opens `A001/C1.mov`, as `ls`
        would: the subset takes the entries' spelling, which the walk and the
        records share.
        """
        root = tmp_path / "Day01"
        make_tree(root, {"A001/C1.mov": b"x"})
        if not case_insensitive(root):
            pytest.skip("the volume tells cases apart")
        subset = Subset.parse([root / "a001" / "c1.MOV"], root)
        assert subset is not None
        assert subset.paths == ("A001/C1.mov",)


class TestCoverage:
    def test_a_directory_covers_its_subtree_and_a_file_only_itself(self):
        subset = Subset(("A001", "B002/C3.mov"))
        assert all(subset.covers(p) for p in ("A001", "A001/C1.mov", "A001/sub/x.mov", "B002/C3.mov"))
        assert not any(subset.covers(p) for p in ("A0011/x.mov", "B002", "B002/C4.mov", ""))

    def test_the_walk_enters_only_directories_leading_into_the_subset(self):
        subset = Subset(("A001/sub/C1.mov",))
        assert all(subset.reaches(d) for d in ("", "A001", "A001/sub"))
        assert not any(subset.reaches(d) for d in ("A001/other", "B002", "A0011"))
        assert subset.prunes("A001/C9.mov", is_dir=False)
        assert subset.prunes("B002", is_dir=True)
        assert not subset.prunes("A001/sub/C1.mov", is_dir=False)
        assert not subset.prunes("A001", is_dir=True)

    def test_matching_is_on_nfc_identity(self):
        nfc, nfd = (unicodedata.normalize(form, "rosé") for form in ("NFC", "NFD"))
        subset = Subset((f"{nfc}/clip.mov",))
        assert subset.covers(f"{nfd}/clip.mov")
        assert subset.reaches(nfd)
        assert subset.unmatched([f"{nfd}/clip.mov"]) == []

    def test_unmatched_lists_the_paths_nothing_falls_under_in_order(self):
        subset = Subset(("B002", "A001/C1.mov", "ghost.mov"))
        assert subset.unmatched(["A001/C1.mov", "B002/sub/C3.mov", "C003/x.mov"]) == ["ghost.mov"]
        assert subset.unmatched([]) == ["B002", "A001/C1.mov", "ghost.mov"]


class TestCheck:
    def test_every_unmatched_path_is_named_with_its_reason(self, tmp_path):
        root = tmp_path / "Day01"
        make_tree(root, {"A001/C1.mov": b"x", "empty": None, "proxies/p.mov": b"p"})
        subset = Subset(("A001/C1.mov", "ghost.mov", "empty", "proxies/p.mov"))
        with pytest.raises(SubsetError) as exc:
            subset.check(root, ["A001/C1.mov"], ignored=lambda rel: rel == "proxies/")
        assert exc.value.code == 2
        text = str(exc.value)
        assert "'ghost.mov' is neither recorded in the history nor on disk" in text
        assert "'empty' holds no file to verify" in text
        assert "'proxies/p.mov' is excluded by the history's ignore patterns" in text
        assert "C1.mov" not in text
        subset.check(root, ["A001/C1.mov", "ghost.mov", "empty/x", "proxies/p.mov"])  # all matched: no error

    def test_a_records_only_run_refuses_an_unrecorded_file_on_disk(self, tmp_path):
        make_tree(tmp_path, {"notes.txt": b"n"})
        with pytest.raises(SubsetError, match=re.escape("'notes.txt' is not recorded in 'day.mhl'")):
            Subset(("notes.txt",)).check(tmp_path, [], recorded_in="'day.mhl'", walks_disk=False)

    def test_a_selected_symlink_is_no_regular_file(self, tmp_path):
        """The walk never follows a symlink, so selecting one selects nothing to verify."""
        make_tree(tmp_path, {"a.mov": b"a"})
        try:
            (tmp_path / "link.mov").symlink_to(tmp_path / "a.mov")
        except OSError:  # pragma: no cover - a user without symlink rights (Windows)
            pytest.skip("symlinks cannot be created here")
        with pytest.raises(SubsetError, match=re.escape("'link.mov' is not a regular file")):
            Subset(("link.mov",)).check(tmp_path, ["a.mov"])

    def test_an_unmatched_path_is_quoted_as_typed_with_a_case_hint(self, tmp_path, monkeypatch):
        root = tmp_path / "Day01"
        make_tree(root, {"A001/C1.mov": b"x"})
        monkeypatch.chdir(tmp_path)
        typed = Subset.parse(["Day01/A001/ghost.mov"], root)
        assert typed is not None
        with pytest.raises(SubsetError) as exc:
            typed.check(root, [])
        assert "'Day01/A001/ghost.mov' is neither recorded in the history nor on disk" in str(exc.value)

        # A recorded file gone from disk, typed in another case.
        with pytest.raises(SubsetError) as exc:
            Subset(("a001/c2.mov",)).check(root, [], known=lambda: ["A001/C1.mov", "A001/C2.mov"])
        assert "'a001/c2.mov' is neither recorded in the history nor on disk" in str(exc.value)
        assert "The history records 'A001/C2.mov' - did you mean that?" in str(exc.value)


class TestInference:
    """
    `--subset` names ordinary paths and no MHL: each path's MHL is the closest
    one above it that records it (discovery.infer_subset_targets), every
    recording MHL at that level taken; a generate's is the closest History
    holding it.
    """

    @staticmethod
    def _targets(*paths, **kwargs):
        return [
            (type(t.item).__name__, item_root(t.item), t.subset.paths if t.subset else None)
            for t in targets(*paths, **kwargs)
        ]

    def test_a_history_a_classic_mhl_or_both_at_one_level(self, tmp_path):
        day = tmp_path / "Day01"
        make_tree(day, {"A001/C1.mov": b"a1", "B002/C3.mov": b"b3"})
        generate_ascmhl(day, GenerateOptions(algorithms=("xxh64",)))
        assert self._targets(day / "A001" / "C1.mov") == [("AscmhlHistory", day, ("A001/C1.mov",))]

        card = tmp_path / "card"
        make_tree(card, {"A/a.mov": b"aa"})
        seal_classic(str(card), ["md5"])
        assert self._targets(card / "A") == [("ClassicManifest", card, ("A",))]

        seal_classic(str(day), ["md5"])  # a classic MHL beside the History: both record the file, both run
        assert [kind for kind, _, _ in self._targets(day / "A001" / "C1.mov")] == ["AscmhlHistory", "ClassicManifest"]
        seal_classic(str(day), ["xxh64"])  # two classic MHLs at one level
        kinds = [kind for kind, _, _ in self._targets(day / "A001" / "C1.mov")]
        assert kinds == ["AscmhlHistory", "ClassicManifest", "ClassicManifest"]

    def test_nested_histories_resolve_to_the_closest_and_merge_into_the_outermost_named(self, tmp_path):
        day = tmp_path / "Day01"
        make_tree(day, {"A001/C1.mov": b"a1", "B002/C3.mov": b"b3", "notes.txt": b"n"})
        for root in (day / "A001", day / "B002", day):
            generate_ascmhl(root, GenerateOptions(algorithms=("xxh64",)))
        assert self._targets(day / "A001" / "C1.mov") == [("AscmhlHistory", day / "A001", ("C1.mov",))]
        # One path in A001's own History and one in Day01's scope: one run from Day01.
        assert self._targets(day / "A001" / "C1.mov", day / "notes.txt") == [
            ("AscmhlHistory", day, ("notes.txt", "A001/C1.mov"))
        ]
        # Unrelated Histories get one run each, B002 untouched by a path in A001.
        assert [root for _, root, _ in self._targets(day / "B002" / "C3.mov", day / "A001")] == [
            day / "A001",
            day / "B002",
        ]
        # A nested History the outer one ignores is not folded into it.
        generate_ascmhl(day, GenerateOptions(algorithms=("xxh64",), ignore_patterns=("/B002/",)))
        assert [root for _, root, _ in self._targets(day / "B002" / "C3.mov", day / "notes.txt")] == [
            day,
            day / "B002",
        ]

    def test_a_deleted_file_a_directory_and_a_path_nothing_records(self, tmp_path):
        day = tmp_path / "Day01"
        make_tree(day, {"A001/C1.mov": b"a1", "A001/C2.mov": b"a2"})
        generate_ascmhl(day, GenerateOptions(algorithms=("xxh64",)))
        (day / "A001" / "C2.mov").unlink()
        assert self._targets(day / "A001" / "C2.mov") == [("AscmhlHistory", day, ("A001/C2.mov",))]
        assert self._targets(day / "A001") == [("AscmhlHistory", day, ("A001",))]
        assert self._targets(day) == [("AscmhlHistory", day, None)]  # the root itself: the whole data set
        # Recorded nowhere: the closest History holding it reports it (unknown, or refused).
        (day / "A001" / "late.mov").write_bytes(b"late")
        assert self._targets(day / "A001" / "late.mov") == [("AscmhlHistory", day, ("A001/late.mov",))]
        with pytest.raises(SubsetError, match="is recorded in no MHL above it") as exc:
            targets(tmp_path / "elsewhere" / "x.mov")
        assert exc.value.code == 2
        with pytest.raises(SubsetError, match="has no ASC MHL history above it") as exc:
            targets(tmp_path / "elsewhere" / "x.mov", histories_only=True)
        assert "spec 5.6.2" in str(exc.value)

    def test_paths_are_relative_to_the_current_directory_or_absolute(self, tmp_path, monkeypatch):
        day = tmp_path / "Day01"
        make_tree(day, {"A001/C1.mov": b"a1"})
        generate_ascmhl(day, GenerateOptions(algorithms=("xxh64",)))
        monkeypatch.chdir(tmp_path)
        assert self._targets("Day01/A001/C1.mov", str(day / "A001")) == [
            ("AscmhlHistory", day, ("A001/C1.mov", "A001"))
        ]
        if case_insensitive(day):
            ((kind, root, paths),) = self._targets("day01/a001/c1.mov")
            assert (kind, root.name, paths) == ("AscmhlHistory", "day01", ("A001/C1.mov",))  # entries' spelling

    def test_a_generate_takes_the_closest_history_whatever_records_the_path(self, tmp_path):
        day = tmp_path / "Day01"
        make_tree(day, {"A001/C1.mov": b"a1"})
        generate_ascmhl(day, GenerateOptions(algorithms=("xxh64",)))
        seal_classic(str(day / "A001"), ["md5"])  # the classic MHL records it, but a generate appends to a History
        assert self._targets(day / "A001" / "C1.mov", histories_only=True) == [("AscmhlHistory", day, ("A001/C1.mov",))]
        assert self._targets(day / "A001" / "C1.mov")[0][0] == "ClassicManifest"  # verify: the closest recording MHL
