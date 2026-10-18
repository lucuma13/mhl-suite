"""
A select subset of a managed data set: the files and directories a run is
narrowed to.

A subset is a set of scope-relative posix paths - relative to the media
directory a History, a standalone manifest or a classic MHL describes - each a
file or a directory standing for everything beneath it. Matching is on NFC
identity both ways: a subset only picks which names take part, while each file's
facts still come from the engines' own record-to-disk reconciliation, so an
equivalent spelling never makes a file pass that its literal one would fail.
Names are literal, never patterns: media filenames carry `[`, `*` and `?`.

`parse` turns ordinary paths - absolute, or relative to the current directory -
into the subset of one data set; which data set a path belongs to is the CLI's
inference. A data set's names are read through the `Names` seam so one
implementation spells the paths as the entries do and explains a path that
matched nothing. The engines narrow their record set with `covers`, prune their
walk with `prunes`, and call `check` before any byte is read.
"""

import os
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

from mhl_suite._exit_codes import ExitCode
from mhl_suite.errors import MhlError

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Iterator


class SubsetError(MhlError):
    """
    A subset path that cannot narrow the run: empty, outside the root, or
    matching nothing.
    """

    code = ExitCode.USAGE


# A directory hash folds over every file beneath its directory, so a subset
# run compares and records them for the directories lying wholly inside it
# only (the root never); this is the notice when it holds none.
NO_WHOLE_DIRECTORY_NOTICE = "[NOTICE] directory hashes: no directory lies wholly inside the subset"


class Names(Protocol):
    """
    The directory entries a subset is resolved against - the data set as its
    medium lists it, by scope-relative posix path ('' the root): the disk, or a
    bucket's listing. `where` places a name there in a message ("on disk", "in
    the bucket"); `entries` is None for a directory that cannot be listed.
    """

    where: str

    def exists(self, rel: str) -> bool: ...

    def is_dir(self, rel: str) -> bool: ...

    def entries(self, rel: str) -> "list[str] | None": ...


class _Disk:
    """The directory entries under `root`, as the OS answers for them."""

    where = "on disk"

    def __init__(self, root: str) -> None:
        self._root = root

    def _path(self, rel: str) -> str:
        return os.path.join(self._root, *rel.split("/")) if rel else self._root

    def exists(self, rel: str) -> bool:
        return os.path.lexists(self._path(rel))

    def is_dir(self, rel: str) -> bool:
        path = self._path(rel)
        return os.path.isdir(path) and not os.path.islink(path)

    def entries(self, rel: str) -> "list[str] | None":
        try:
            return os.listdir(self._path(rel))
        except OSError:
            return None


def _identity(rel: str) -> str:
    return unicodedata.normalize("NFC", rel)


def _ancestors(rel: str) -> "Iterator[str]":
    """The directories above `rel`, nearest first, down to '' (the root)."""
    while rel:
        rel = rel.rpartition("/")[0]
        yield rel


@dataclass(frozen=True)
class Subset:
    """
    The scope-relative posix paths a run is narrowed to, in the order given.
    `given` keeps each as it was typed, for the messages that quote it back;
    `names` is what they were resolved against.
    """

    paths: "tuple[str, ...]"
    given: "tuple[str, ...]" = ()
    names: "Names | None" = field(default=None, repr=False, compare=False)
    _keys: "frozenset[str]" = field(init=False, repr=False, compare=False)
    _leads: "frozenset[str]" = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        keys = frozenset(_identity(p) for p in self.paths)
        object.__setattr__(self, "_keys", keys)
        object.__setattr__(self, "_leads", frozenset(a for key in keys for a in _ancestors(key)))

    @classmethod
    def parse(cls, values: "Iterable[str | os.PathLike[str]]", root: "str | os.PathLike[str]") -> "Subset | None":
        """
        The subset the ordinary paths `values` - absolute, or relative to the
        current directory - name under the directory `root`. A path that is on
        disk is taken as the directory entries spell it, so a case-insensitive
        volume selects `A001/` for `a001/` as `ls` would open it. None when a
        value names `root` itself - the whole data set, no subset at all.
        SubsetError for an empty value or one outside `root`.
        """
        root = os.fspath(root)
        scoped = [(_scope_relative(os.fspath(value), root), os.fspath(value)) for value in values]
        return cls.resolve(scoped, _Disk(root))

    @classmethod
    def resolve(cls, scoped: "Iterable[tuple[str, str]]", names: Names) -> "Subset | None":
        """
        The subset of the scope-relative posix paths `scoped`, each with the
        value it was typed as, resolved against `names`.


        """
        paths: dict[str, str] = {}
        for rel, typed in scoped:
            paths.setdefault(_spelling(rel, names) if rel else rel, typed)
        if not paths or "" in paths:
            return None
        return cls(tuple(paths), tuple(paths.values()), names)

    def covers(self, rel: str) -> bool:
        """`rel` is a selected path or lies beneath one."""
        key = _identity(rel)
        return key in self._keys or any(a in self._keys for a in _ancestors(key))

    def reaches(self, rel: str) -> bool:
        """
        The directory `rel` is covered or leads to a selected path: a walk
        enters it.
        """
        return _identity(rel) in self._leads or self.covers(rel)

    def prunes(self, rel: str, is_dir: bool) -> bool:
        """
        The walk_tree skip rule of the subset: whatever lies outside it is left
        out.
        """
        return not (self.reaches(rel) if is_dir else self.covers(rel))

    def unmatched(self, matched: "Iterable[str]") -> "list[str]":
        """
        The selected paths that none of `matched` falls under, in the order
        given.
        """
        hit: set[str] = set()
        for rel in matched:
            key = _identity(rel)
            hit.update(k for k in (key, *_ancestors(key)) if k in self._keys)
            if len(hit) == len(self._keys):
                return []
        return [p for p in self.paths if _identity(p) not in hit]

    def check(
        self,
        root: "str | os.PathLike[str]",
        matched: "Iterable[str]",
        *,
        ignored: "Callable[[str], bool] | None" = None,
        recorded_in: str = "the history",
        walks_disk: bool = True,
        known: "Callable[[], Iterable[str]] | None" = None,
    ) -> None:
        """
        Raise SubsetError naming every selected path that none of `matched` -
        the scope-relative files the run acts on - falls under, each as it was
        typed, with its reason - read from `names`, or the disk under `root`.
        `ignored` is the run's ignore rule (a directory is asked with its
        trailing slash); `walks_disk` is False for a run that reads its records
        only (a classic MHL, a flatten), so a file present but unrecorded
        matches nothing there. `known`, if given, lists every recorded file for
        a hint when the case of a selected path is off.
        """
        missing = self.unmatched(matched)
        if not missing:
            return
        names = self.names or _Disk(os.fspath(root))
        given = dict(zip(self.paths, self.given or self.paths, strict=True))
        reasons = [(given[rel], _reason(rel, names, ignored, recorded_in, walks_disk)) for rel in missing]
        hints = [hint for rel in missing if (hint := _hint(rel, known)) is not None]
        if len(reasons) == 1:
            typed, reason = reasons[0]
            raise SubsetError(reason, subject=typed, hint=hints[0] if hints else None)
        raise SubsetError(
            "\n".join(f"'{typed}' {reason}" for typed, reason in reasons),
            hint="\n  ".join(hints) or None,
        )


# -----------------------------------------------------------------------------
# Parsing a typed path
# -----------------------------------------------------------------------------


def _scope_relative(value: str, root: str) -> str:
    """
    The ordinary path `value` as a root-relative posix path, '' for `root`
    itself; SubsetError when it is empty or lies outside `root`.
    """
    if not value:
        raise SubsetError("a subset path cannot be empty")
    rel = _relative_to(os.path.abspath(value), root)
    if rel is None:
        raise SubsetError(f"is outside '{root}'", subject=value)
    return rel


def _relative_to(path: str, root: str) -> "str | None":
    """
    The absolute `path` relative to `root` - lexically first, then with both
    resolved through symlinks - or None when it lies outside.
    """
    candidates = (
        (Path(os.path.abspath(root)), Path(os.path.normpath(path))),
        (Path(os.path.realpath(root)), Path(os.path.realpath(path))),
    )
    for base, target in candidates:
        try:
            rel = target.relative_to(base)
        except ValueError:
            continue
        return rel.as_posix() if rel.parts else ""
    return None


def _spelling(rel: str, names: Names) -> str:
    """
    `rel` spelled as the entries of `names` spell it, when it is there: per
    component the literal name, else the one entry equal in NFC, else the one
    equal ignoring case. Unchanged when it is not there.
    """
    if not names.exists(rel):
        return rel
    current, spelled = "", []
    for part in rel.split("/"):
        listed = names.entries(current)
        if listed is None:
            return rel
        real = part
        if part not in listed:
            nfc = [n for n in listed if _identity(n) == _identity(part)]
            folded = [n for n in listed if _identity(n).casefold() == _identity(part).casefold()]
            real = nfc[0] if len(nfc) == 1 else folded[0] if len(folded) == 1 else part
        spelled.append(real)
        current = f"{current}/{real}" if current else real
    return "/".join(spelled)


# -----------------------------------------------------------------------------
# Explaining a path that matched nothing
# -----------------------------------------------------------------------------


def _reason(rel: str, names: Names, ignored: "Callable[[str], bool] | None", recorded_in: str, walks_disk: bool) -> str:
    """Why a selected path matched no file the run acts on."""
    if ignored is not None and (
        ignored(rel) or ignored(rel + "/") or any(ignored(a + "/") for a in _ancestors(rel) if a)
    ):
        return "is excluded by the history's ignore patterns"
    if not names.exists(rel):
        return f"is neither recorded in {recorded_in} nor {names.where}"
    if not walks_disk:
        return f"is not recorded in {recorded_in}"
    if names.is_dir(rel):
        return "holds no file to verify"
    return "is not a regular file"


def _hint(rel: str, known: "Callable[[], Iterable[str]] | None") -> "str | None":
    """
    A hint at what was probably meant: a recorded path that differs only in
    case.
    """
    if known is not None:
        key = _identity(rel)
        for path in known():
            for candidate in (path, *_ancestors(path)):
                if candidate and _identity(candidate) != key and _identity(candidate).casefold() == key.casefold():
                    return f"The history records '{candidate}' - did you mean that?"
    return None
