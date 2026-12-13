"""
`mhl verify`, `diff`, `xsd`, `flatten` and `generate` on a bucket prefix: the
manifests under `gs://bucket/prefix` verified or diffed against the objects
beneath them from their metadata alone, validated against the schemas,
consolidated into a local packing list, (generate asc) a generation appended to
the History recording what was compared, and (generate classic) a classic MHL
of the objects written at the prefix. No media byte is ever moved.

How it maps onto the engines - two seams, no second verify:

  1. Mirror. The store fetches every `ascmhl/` folder and `.mhl` object under
     the prefix into a temp directory at its relative place; discovery and
     load_history() then see the manifests as on disk, nested Histories
     included, and the chain gate (spec 5.4) runs first exactly as it does for a
     drive. xsd and flatten read nothing else.
  2. The walk seam. BucketTree builds, from the listing, the same DirNode tree
     osutils.walk_tree builds from a directory - files with synthesised stats
     (size, mtime), listing prefixes as directories - rooted at the mirror, so
     the resolver, the ignore rules and the completeness pass run untouched.
     diff needs nothing beyond it.
  3. The hash seam. BucketTree.digests answers each resolved path with the
     object's md5 (the only MHL algorithm GCS computes); an object with no
     md5Hash raises OSError there.
  4. generate_ascmhl(precomputed=…) over the same tree labels each object's md5
     against the History (verified / failed; `original` for an object no record
     covers, or that no record holds an md5 for), writes the new generation and
     chain into the mirror, and the store pushes them: the manifest must not
     exist yet, the chain must still be the one read (`--if-generation-match`);
     a refused chain takes the manifest back and reports that the History
     changed under the run. An object with no md5Hash aborts a generate.
  5. seal_classic_records over the same tree writes a classic MHL from the
     objects' md5 - every object but OS junk and the exclude patterns' matches,
     nothing verified first, as `generate classic` does on a directory - and the
     store puts the one manifest at the prefix (it must not exist yet). The same
     md5-only and no-md5Hash rules apply.
  6. A subset (`--subset gs://bucket/…`) infers each URL's MHL by walking up its
     prefixes with discovery's own rule, the manifests met mirrored once, and
     runs verify, generate or flatten per MHL over the listing narrowed to the
     URLs - the tree doubling as the subset's names, so a URL that matches
     nothing is refused before any comparison.
"""

import contextlib
import os
import re
import stat
import tempfile
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple

from mhl_suite._exit_codes import ExitCode
from mhl_suite.algorithms import ALGORITHMS
from mhl_suite.ascmhl_generate import AscmhlGenerateError, GenerateOptions, GenerateResult, generate_ascmhl
from mhl_suite.ascmhl_history import ASCMHL_FOLDER, CHAIN_FILENAME, verify_ascmhl
from mhl_suite.ascmhl_ops import FlattenResult, diff_ascmhl, flatten_ascmhl
from mhl_suite.classic_seal import SealError, SealResult, exclusion_note, seal_classic_records, sealable_files
from mhl_suite.classic_verify import (
    AscManifestError,
    MalformedManifestError,
    NotManifestError,
    UnreadableManifestError,
    diff_classic,
    verify_classic,
)
from mhl_suite.discovery import (
    AscmhlHistory,
    DiskLevels,
    all_readable,
    discover,
    infer_subset_groups,
    item_root,
    schema_check_file,
    schema_targets,
    subset_groups_at,
)
from mhl_suite.errors import MhlError
from mhl_suite.gcloud import BucketEntry, BucketUrl, PreconditionFailed
from mhl_suite.osutils import DirNode, relative_posix, seal_context
from mhl_suite.record import HashEntry, MediaRecord, file_dates, iso_timestamp
from mhl_suite.subset import Subset, SubsetError
from mhl_suite.verify import DiskIndex, VerifyReport

if TYPE_CHECKING:
    from collections.abc import Callable, Container, Generator, Iterator, Sequence

    from mhl_suite.discovery import DiscoveredItem, StatusLine, VerifiedKind
    from mhl_suite.gcloud import Store
    from mhl_suite.hashing import Hasher
    from mhl_suite.osutils import OnSkip
    from mhl_suite.verify import OnLine

MD5 = "md5"
_MD5_FACTORY = ALGORITHMS[MD5].factory


def _phase(on_phase: "Callable[[str], None] | None", text: str) -> None:
    """
    Tell the operator which phase the run is in: a short label, no byte pacing -
    a bucket run is seconds.
    """
    if on_phase is not None:
        on_phase(text)


def _n(count: int, noun: str) -> str:
    return f"{count} {noun}{'' if count == 1 else 's'}"


# -----------------------------------------------------------------------------
# The listing as a tree
# -----------------------------------------------------------------------------


def _irregular(rel: str) -> bool:
    """
    An object name no local tree could hold at a relative path: an empty, `.` or
    `..` component, a NUL, the platform's own separator inside a component.
    """
    return any(part in ("", ".", "..") or "\0" in part or (os.sep != "/" and os.sep in part) for part in rel.split("/"))


class _Nodes:
    """
    The DirNodes of one walk, built on demand from the top down: a directory is
    created the first time something beneath it is placed, and once `skip` rules
    it out or `stop_at` names it, nothing beneath it is built - exactly what
    walk_tree does by not entering it.
    """

    def __init__(self, top: DirNode, skip: "Callable[[str, str, bool], bool]", stop_at: "Container[str]") -> None:
        self.top = top
        self._skip = skip
        self._stop_at = stop_at
        self._nodes: dict[str, DirNode] = {"": top}
        self._dead: set[str] = set()

    def node_for(self, rel_dir: str) -> "DirNode | None":
        """
        The node of `rel_dir` ('' for the root), or None when the walk does not
        enter it.
        """
        node = self._nodes.get(rel_dir)
        if node is not None:
            return node
        parent = self.top
        current = ""
        for part in rel_dir.split("/"):
            current = f"{current}/{part}" if current else part
            child = self._nodes.get(current)
            if child is None:
                child = self._enter(parent, current)
                if child is None:
                    return None
            parent = child
        return parent

    def _enter(self, parent: DirNode, rel_dir: str) -> "DirNode | None":
        if rel_dir in self._dead:
            return None
        abs_path = os.path.join(self.top.abs_path, *rel_dir.split("/"))
        if self._skip(abs_path, rel_dir, True):
            self._dead.add(rel_dir)
            return None
        child = DirNode(abs_path, rel_dir, None)
        parent.subdirs.append(child)
        if abs_path in self._stop_at:
            child.stopped = True
            self._dead.add(rel_dir)
            return None
        self._nodes[rel_dir] = child
        return child


class BucketTree:
    """
    The objects under a prefix as the tree the engines walk, rooted at the
    mirror directory `root` as if they were on disk there: `walk` is an
    osutils.TreeWalk over them, `digests` a verify.Digests answering with their
    md5 metadata, `precomputed` the same for generate.

    `require_md5` is generate's contract: the walk raises for an object in scope
    that carries no md5Hash.
    """

    def __init__(
        self, root: "str | Path", url: BucketUrl, entries: "Sequence[BucketEntry]", *, require_md5: bool = False
    ) -> None:
        self.root = os.path.abspath(os.fspath(root))
        self.url = url
        self.require_md5 = require_md5
        self._files: dict[str, BucketEntry] = {}  # rel under the prefix → object
        self._folders: set[str] = set()  # rel of every listed folder
        self._irregular: list[str] = []
        self._chains: dict[str, int] = {}  # 'ascmhl' / 'A/ascmhl' → the chain object's generation
        self._index = DiskIndex()  # record-path resolution: literal bytes, then an unambiguous NFC match
        self.history_folders: set[str] = set()
        self.manifests: set[str] = set()  # rel of every `.mhl` object outside an ascmhl/ folder
        for entry in entries:
            rel = url.relative(entry.name)
            if rel is None:
                continue
            if entry.is_folder:
                rel = rel.rstrip("/")
                if rel and not _irregular(rel):
                    self._folders.add(rel)
                continue
            if not rel or _irregular(rel):  # the prefix itself as an object, or a name no tree can hold
                self._irregular.append(rel or entry.name.rpartition("/")[2])
                continue
            self._files[rel] = entry
            self._index.add(rel, os.path.join(self.root, *rel.split("/")), entry.size)
            folder, _, name = rel.rpartition("/")
            if folder.rpartition("/")[2] == ASCMHL_FOLDER:
                self.history_folders.add(folder)
                if name == CHAIN_FILENAME:
                    self._chains[folder] = entry.generation
            elif name.lower().endswith(".mhl"):
                self.manifests.add(rel)
        self._dirs: set[str] = set(self._folders)
        for rel in self._files:
            while (rel := rel.rpartition("/")[0]) and rel not in self._dirs:
                self._dirs.add(rel)

    @property
    def manifest_count(self) -> int:
        """
        How many manifests the fetch brings: History folders and loose `.mhl`
        objects.
        """
        return len(self.history_folders) + len(self.manifests)

    # -- the walk seam -----------------------------------------------------------

    def walk(
        self,
        root: str,
        *,
        skip: "Callable[[str, str, bool], bool]",
        stop_at: "Container[str]" = frozenset(),
        on_skip: "OnSkip | None" = None,
    ) -> DirNode:
        """
        osutils.walk_tree over the objects: `root` is the mirror root or a
        directory under it (a nested History's root), paths relative to it.
        """
        root_abs = os.path.abspath(root)
        base = relative_posix(root_abs, self.root)
        base = "" if base == "." else base
        top = DirNode(root_abs, "", None)
        if base.startswith(".."):
            return top  # not under the mirror: nothing there
        nodes = _Nodes(top, skip, stop_at)
        for rel in sorted(self._folders):
            local = self._under(base, rel)
            if local:
                nodes.node_for(local)
        for rel, entry in self._files.items():
            local = self._under(base, rel)
            if local is None:
                continue
            node = nodes.node_for(local.rpartition("/")[0])
            if node is None:
                continue
            abs_path = os.path.join(root_abs, *local.split("/"))
            if skip(abs_path, local, False):
                continue
            if self.require_md5 and entry.md5 is None:
                raise _no_md5(self.url.object_url(rel))
            node.files.append((abs_path, local, self._stat(entry)))
        if on_skip is not None:
            for name in self._irregular:
                on_skip(name, "irregular object name", False)
        return top

    @staticmethod
    def _under(base: str, rel: str) -> "str | None":
        if not base:
            return rel
        return rel[len(base) + 1 :] if rel.startswith(base + "/") else None

    @staticmethod
    def _stat(entry: BucketEntry) -> os.stat_result:
        """
        A regular file's stat as the engines read it: size and mtime; no birth
        time.
        """
        mtime = entry.mtime
        return os.stat_result((stat.S_IFREG | 0o444, 0, 0, 1, 0, 0, entry.size, mtime, mtime, mtime))

    # -- the resolve seam ---------------------------------------------------------

    def resolver(self, base: "str | Path") -> "Callable[[str, bool], tuple[str, int] | None]":
        """
        verify_records' `resolved` for records relative to `base`: the object's
        mirror path and size, by literal bytes first, then an unambiguous NFC
        match (verify.DiskIndex) - None for a path no object answers to, which
        the engine reports missing.
        """
        base_abs = os.path.abspath(os.fspath(base))

        def resolve(rel: str, allow_fallback: bool) -> "tuple[str, int] | None":
            key = relative_posix(os.path.normpath(os.path.join(base_abs, *rel.split("/"))), self.root)
            if key.startswith(".."):
                return None
            return self._index.resolve(key, allow_fallback)

        return resolve

    # -- the hash seam -----------------------------------------------------------

    def _entry_at(self, path: str) -> BucketEntry:
        entry = self._files.get(relative_posix(os.path.abspath(path), self.root))
        if entry is None:
            raise OSError("no such object")
        return entry

    def digests(self, path: str, factories: "list[Callable[[], Hasher]]") -> list[str]:
        """
        verify.Digests over the objects: the md5 metadata of the object at the
        mirror path `path`. OSError for an object that carries none, ValueError
        for any format but md5.
        """
        if any(factory is not _MD5_FACTORY for factory in factories):
            raise ValueError("a bucket can only be verified by md5")
        entry = self._entry_at(path)
        if entry.md5 is None:
            raise OSError("object carries no md5Hash")
        return [entry.md5] * len(factories)

    def precomputed(self) -> "dict[str, list[HashEntry]]":
        """
        generate_ascmhl's `precomputed`: every object's md5, by path relative to
        the prefix, stamped with the object's `timeCreated` as hashdate.
        """
        return {
            rel: [HashEntry(MD5, entry.md5, hashdate=_hashdate(entry.time_created))]
            for rel, entry in self._files.items()
            if entry.md5 is not None
        }

    def chain_generation(self, folder: str) -> int:
        """
        The generation of `folder`'s chain object as listed; 0 when the History
        had none.
        """
        return self._chains.get(folder, 0)

    # -- the names seam (mhl_suite.subset.Names) ----------------------------------
    # A subset of a bucket is resolved against the listing: GCS names are
    # case-sensitive, so a name is there byte-exact or - as the resolver reads
    # records - by an unambiguous NFC identity, never ignoring case.

    where = "in the bucket"

    def exists(self, rel: str) -> bool:
        return rel in self._dirs or self._index.resolve(rel) is not None

    def is_dir(self, rel: str) -> bool:
        return rel in self._dirs

    def entries(self, rel: str) -> "list[str] | None":
        """The names directly under the prefix `rel` ('' the prefix itself); None when it is no prefix."""
        if rel and rel not in self._dirs:
            return None
        head = len(rel) + 1 if rel else 0
        names = (n for n in (*self._files, *self._dirs) if not rel or n.startswith(rel + "/"))
        return sorted({n[head:] for n in names if n[head:] and "/" not in n[head:]})


def _hashdate(time_created: "str | None") -> "str | None":
    if not time_created:
        return None
    try:
        return iso_timestamp(datetime.fromisoformat(time_created))
    except ValueError:
        return None


def _no_md5(object_url: str) -> MhlError:
    return MhlError(
        "carries no md5Hash",
        subject=object_url,
        hint="GCS stores no md5 for a composite upload. Re-upload the object in one piece, or exclude it with -e.",
        code=ExitCode.ERROR,
    )


# -----------------------------------------------------------------------------
# The mirror
# -----------------------------------------------------------------------------


@contextlib.contextmanager
def _mirror(
    store: "Store",
    url: BucketUrl,
    on_phase: "Callable[[str], None] | None",
    *,
    require_md5: bool = False,
    below: str = "",
) -> "Generator[tuple[Path, BucketTree]]":
    """
    The prefix listed and its manifests fetched: a temp directory named after
    the prefix holding every `ascmhl/` folder and `.mhl` object under it at its
    relative place, and the BucketTree over the listing. Gone when the block
    ends. `below` sets the mirror's path under the temp directory - a seal
    writing to a parent prefix needs that parent's place to exist above the
    mirror.
    """
    _phase(on_phase, f"listing {url}…")
    entries = store.list(url)
    with tempfile.TemporaryDirectory(prefix="mhl-bucket-") as tmp:
        root = Path(tmp).joinpath(*(below or url.name).split("/"))
        root.mkdir(parents=True)
        tree = BucketTree(root, url, entries, require_md5=require_md5)
        _phase(on_phase, f"reading bucket manifests ({_n(tree.manifest_count, 'item')})…")
        store.fetch(url, root)
        yield root, tree


def _rebase(text: str, root: Path, url: BucketUrl) -> str:
    """`text` with every mirror path spelt as the bucket URL it stands for."""
    pattern = re.compile(re.escape(os.fspath(root)) + r"([^'\"\s]*)")
    return pattern.sub(lambda m: str(url.join(m.group(1).replace(os.sep, "/"))), text)


def _rebase_error(err: MhlError, root: Path, url: BucketUrl) -> None:
    """An engine error about the mirror, re-addressed to the bucket."""
    err.message = _rebase(err.message, root, url)
    if err.subject is not None:
        err.subject = _rebase(err.subject, root, url)
    if err.hint is not None:
        err.hint = _rebase(err.hint, root, url)


# -----------------------------------------------------------------------------
# A subset of a bucket: the MHLs inferred over the prefixes
# -----------------------------------------------------------------------------
# `--subset gs://bucket/…` names objects and prefixes, no MHL: each URL's MHL is
# found as on a drive (discovery.infer_subset_groups), the levels being the
# URL's ancestor prefixes. The manifests met on the way up are mirrored once,
# into one temp directory laid out as the bucket, and the run then works on
# that mirror as verify_bucket and generate_bucket work on theirs.


def _parent(url: BucketUrl) -> BucketUrl:
    return BucketUrl(url.bucket, url.prefix.rpartition("/")[0])


class _BucketLevels:
    """
    discovery.SubsetLevels over a bucket. A typed `gs://` URL's levels are its
    ancestor prefixes, closest first, down to the bucket itself - its own prefix
    first when the listing shows it as one. The MHLs at a level are what one
    listing of its direct children shows fetched with every manifest beneath
    them into the mirror at their place, where discovery's own rule then reads
    them as it reads a directory. One listing per level looked at, one fetch per
    level holding manifests, nothing fetched twice: a level under a fetched one
    is there.
    """

    def __init__(self, store: "Store", mirror: Path, on_phase: "Callable[[str], None] | None") -> None:
        self._store = store
        self._mirror = mirror  # bucket `b` mirrors at mirror/b, its prefixes beneath
        self._on_phase = on_phase
        self._children: dict[BucketUrl, list[BucketEntry]] = {}
        self._fetched: list[BucketUrl] = []
        self._trees: dict[BucketUrl, BucketTree] = {}

    def path_of(self, url: BucketUrl) -> Path:
        """The mirror directory of `url`."""
        return self._mirror.joinpath(url.bucket, *url.prefix.split("/")) if url.prefix else self._mirror / url.bucket

    def url_of(self, path: "str | Path") -> BucketUrl:
        """The URL the mirror directory `path` stands for."""
        bucket, _, prefix = relative_posix(os.fspath(path), os.fspath(self._mirror)).partition("/")
        return BucketUrl(bucket, prefix)

    def locate(self, typed: str) -> str:
        try:
            return os.fspath(self.path_of(BucketUrl.parse(typed)))
        except ValueError as exc:
            raise SubsetError(str(exc)) from exc

    def levels(self, absolute: str) -> "Iterator[str]":
        url = self.url_of(absolute)
        current = url if not url.prefix or self._is_prefix(url) else _parent(url)
        while True:
            yield os.fspath(self.path_of(current))
            if not current.prefix:
                return
            current = _parent(current)

    def mhls_at(self, level: str) -> "list[DiscoveredItem]":
        url = self.url_of(level)
        if not self._covered(url) and any(self._is_manifest(url, entry) for entry in self._children_of(url)):
            _phase(self._on_phase, f"reading bucket manifests under {url}…")
            Path(level).mkdir(parents=True, exist_ok=True)
            self._store.fetch(url, Path(level))
            self._fetched.append(url)
        return DiskLevels().mhls_at(level)

    def tree_for(self, item: "DiscoveredItem", *, require_md5: bool = False) -> "tuple[BucketUrl, BucketTree]":
        """
        The data set of one inferred MHL as its URL and the BucketTree over its
        listing, rooted at its mirror directory; one listing per data set.
        """
        root = item_root(item)
        url = self.url_of(root)
        if url not in self._trees:
            _phase(self._on_phase, f"listing {url}…")
            self._trees[url] = BucketTree(root, url, self._store.list(url), require_md5=require_md5)
        return url, self._trees[url]

    def _is_prefix(self, url: BucketUrl) -> bool:
        """Whether the bucket lists `url` as a prefix."""
        return any(e.is_folder and e.name.rstrip("/") == url.prefix for e in self._children_of(_parent(url)))

    def _children_of(self, url: BucketUrl) -> "list[BucketEntry]":
        if url not in self._children:
            _phase(self._on_phase, f"listing {url}…")
            self._children[url] = self._store.children(url)
        return self._children[url]

    def _covered(self, url: BucketUrl) -> bool:
        """Whether a fetch already brought the manifests under `url`."""
        return any(
            f.bucket == url.bucket and (not f.prefix or url.prefix == f.prefix or url.prefix.startswith(f.prefix + "/"))
            for f in self._fetched
        )

    @staticmethod
    def _is_manifest(url: BucketUrl, entry: BucketEntry) -> bool:
        """
        A direct child of `url` that is a History folder or a `.mhl` object.
        """
        rel = url.relative(entry.name)
        if rel is None:
            return False
        if entry.is_folder:
            return rel.rstrip("/") == ASCMHL_FOLDER
        return "/" not in rel and rel.lower().endswith(".mhl")


@contextlib.contextmanager
def _subset_mirror(
    store: "Store", urls: "Sequence[str]", on_phase: "Callable[[str], None] | None", *, histories_only: bool = False
) -> "Generator[tuple[_BucketLevels, list[tuple[DiscoveredItem, list[str]]]]]":
    """
    The MHLs the bucket URLs select, each with the URLs that selected it, their
    manifests mirrored into one temp directory laid out as the bucket.
    """
    with tempfile.TemporaryDirectory(prefix="mhl-bucket-") as tmp:
        levels = _BucketLevels(store, Path(tmp), on_phase)
        yield levels, infer_subset_groups(urls, histories_only=histories_only, levels=levels)


def _bucket_subset(url: BucketUrl, tree: BucketTree, typed: "list[str]") -> "Subset | None":
    """
    The subset the typed URLs make of the data set at `url`, resolved against
    the listing's names; SubsetError for one outside it.
    """
    scoped = []
    for value in typed:
        rel = url.relative(BucketUrl.parse(value).prefix)
        if rel is None:
            raise SubsetError(f"is outside '{url}'", subject=value)
        scoped.append((rel, value))
    return Subset.resolve(scoped, tree)


def _located_in(url: BucketUrl, root: Path, typed: "Sequence[str]") -> "list[tuple[str, str]]":
    """
    The typed URLs as (mirror path, typed) pairs under the mirror `root` of
    `url`; SubsetError for one outside it.
    """
    located = []
    for value in typed:
        rel = url.relative(BucketUrl.parse(value).prefix)
        if rel is None:
            raise SubsetError(f"is outside '{url}'", subject=value)
        located.append((os.fspath(root.joinpath(*rel.split("/"))) if rel else os.fspath(root), value))
    return located


# -----------------------------------------------------------------------------
# verify
# -----------------------------------------------------------------------------


class BucketVerification(NamedTuple):
    """
    One manifest of a bucket verified or diffed: what it is called, what kind
    it is, and the report.
    """

    label: str  # the bucket URL of the History's root, or of the classic manifest object
    kind: "VerifiedKind"
    report: VerifyReport


def _manifests_at(
    store: "Store",
    url: BucketUrl,
    *,
    recursive: bool,
    on_phase: "Callable[[str], None] | None",
    on_nothing_found: "Callable[[int], None] | None",
) -> "Generator[tuple[Path, BucketTree, DiscoveredItem]]":
    """
    The manifests at `url` - discovery's rule over the mirror: the History
    rooted at the prefix and the classic manifests directly under it, and with
    `recursive` every one beneath it (nested Histories folded into their
    parent) - each with the mirror root and the tree over the listing, in path
    order. The mirror lives while the generator does.

    A prefix holding no manifest where it was looked yields nothing, as
    discovery finds nothing in such a directory, and `on_nothing_found` is told
    how many a recursive search finds (0 with `recursive`) - what -r would
    reach, counted in the mirror, which holds every manifest beneath the prefix.
    """
    with _mirror(store, url, on_phase) as (root, tree):
        items = all_readable(discover(root, recursive=recursive))
        if not items:
            if on_nothing_found is not None:
                on_nothing_found(0 if recursive else len(all_readable(discover(root, recursive=True))))
            return
        _phase(on_phase, "comparing…")
        for item in items:
            yield root, tree, item


def _label(url: BucketUrl, root: Path, item: "DiscoveredItem") -> str:
    """
    What an item of the mirror at `root` is called: the URL of a History's root,
    or of a classic manifest object.
    """
    if isinstance(item, AscmhlHistory):
        return str(url.join(relative_posix(os.fspath(item.root), os.fspath(root))))
    return url.object_url(relative_posix(os.fspath(item.path), os.fspath(root)))


def _rebased(report: VerifyReport, root: Path, url: BucketUrl) -> VerifyReport:
    """
    `report` with its notices naming the bucket instead of the mirror at `root`.
    """
    report.notices = [_rebase(notice, root, url) for notice in report.notices]
    return report


def verify_bucket(
    store: "Store",
    url: BucketUrl,
    *,
    recursive: bool = False,
    on_phase: "Callable[[str], None] | None" = None,
    on_nothing_found: "Callable[[int], None] | None" = None,
) -> "Generator[BucketVerification]":
    """
    Verify the manifests at `url` against the objects under it, yielding one
    BucketVerification per manifest, in path order. Reports read as a drive's:
    paths relative to the manifest, notices naming the bucket.
    """
    passes = _manifests_at(store, url, recursive=recursive, on_phase=on_phase, on_nothing_found=on_nothing_found)
    for root, tree, item in passes:
        if isinstance(item, AscmhlHistory):
            report, kind = verify_ascmhl(item.root, selection=[MD5], walk=tree.walk, digests=tree.digests), "asc"
        else:
            report, kind = _verify_classic_object(tree, item.path)
        yield BucketVerification(_label(url, root, item), kind, _rebased(report, root, url))


def diff_bucket(
    store: "Store",
    url: BucketUrl,
    *,
    recursive: bool = False,
    exclude_patterns: "Sequence[str]" = (),
    on_phase: "Callable[[str], None] | None" = None,
    on_nothing_found: "Callable[[int], None] | None" = None,
) -> "Generator[BucketVerification]":
    """
    Diff the manifests at `url` against the objects under it - the manifests
    verify_bucket takes, each diffed alone: unknown objects, missing ones and
    recorded sizes that differ, judged from the listing alone. No digest is
    read, so an object with no md5Hash is diffed like any other.
    `exclude_patterns` apply to classic manifests, as `diff -e` does on a drive;
    a History keeps its recorded ignore patterns.
    """
    passes = _manifests_at(store, url, recursive=recursive, on_phase=on_phase, on_nothing_found=on_nothing_found)
    for root, tree, item in passes:
        if isinstance(item, AscmhlHistory):
            report, kind = diff_ascmhl(item.root, walk=tree.walk), "asc"
        else:
            report, kind = _diff_classic_object(tree, item.path, exclude_patterns)
        yield BucketVerification(_label(url, root, item), kind, _rebased(report, root, url))


def verify_bucket_subset(
    store: "Store",
    urls: "Sequence[str]",
    *,
    at: "BucketUrl | None" = None,
    on_phase: "Callable[[str], None] | None" = None,
) -> "Generator[BucketVerification]":
    """
    verify --subset on a bucket: each bucket URL's MHL is inferred by walking up
    its prefixes: the closest level holding an MHL that records it, every
    recording MHL there, else the closest History holding it, nested Histories
    folded into the outermost named - the manifests met on the way mirrored
    once, and each MHL verified over its URLs from the objects' md5 metadata
    (spec 5.6.4's select subset). With `at` there is no walk: the manifests at
    that prefix are taken, those recording each URL as the inference takes them
    at a level, and every URL must lie under it.
    """
    if at is not None:
        with _mirror(store, at, on_phase) as (root, tree):
            items = all_readable(discover(root))
            if not items:
                raise SubsetError(f"no MHL files found under '{at}' to verify the subset against")
            groups = subset_groups_at(_located_in(at, root, urls), os.fspath(root), items, str(at))
            for item, typed in groups:
                yield _verify_subset_item(item, at, root, tree, _bucket_subset(at, tree, typed), on_phase)
        return
    with _subset_mirror(store, urls, on_phase) as (levels, groups):
        for item, typed in groups:
            url, tree = levels.tree_for(item)
            yield _verify_subset_item(item, url, item_root(item), tree, _bucket_subset(url, tree, typed), on_phase)


def _verify_subset_item(
    item: "DiscoveredItem",
    url: BucketUrl,
    root: Path,
    tree: BucketTree,
    subset: "Subset | None",
    on_phase: "Callable[[str], None] | None",
) -> BucketVerification:
    """One MHL of the mirror at `root` verified over `subset`."""
    _phase(on_phase, "comparing…")
    if isinstance(item, AscmhlHistory):
        report = verify_ascmhl(item.root, selection=[MD5], walk=tree.walk, digests=tree.digests, subset=subset)
        kind: VerifiedKind = "asc"
    else:
        report, kind = _verify_classic_object(tree, item.path, subset)
    return BucketVerification(_label(url, root, item), kind, _rebased(report, root, url))


def _classic_report(run: "Callable[[], VerifyReport]") -> "tuple[VerifyReport, VerifiedKind]":
    """
    The report `run` makes of one classic manifest of the mirror, or the one
    that says why it could not be read as one: not a manifest / unreadable (1),
    malformed XML (40), a standalone ASC MHL manifest (1, with the --root hint
    a drive gets - not available for a bucket, so the kind says what it is).
    """
    try:
        return run(), "classic"
    except AscManifestError:
        return VerifyReport(code=ExitCode.ERROR), "standalone"
    except MalformedManifestError as exc:
        return VerifyReport(code=ExitCode.MALFORMED_XML, notices=[exc.reason], load_error=True), "classic"
    except NotManifestError:
        return VerifyReport(code=ExitCode.ERROR), "classic"
    except UnreadableManifestError as exc:
        return VerifyReport(code=ExitCode.ERROR, notices=[str(exc)], load_error=True), "classic"


def _verify_classic_object(
    tree: BucketTree, manifest: Path, subset: "Subset | None" = None
) -> "tuple[VerifyReport, VerifiedKind]":
    """
    One classic manifest of the mirror verified against the objects through the
    resolve and digest seams.
    """
    return _classic_report(
        lambda: verify_classic(
            os.fspath(manifest),
            algorithm=[MD5],
            resolved=tree.resolver(manifest.parent),
            digests=tree.digests,
            subset=subset,
        )
    )


def _diff_classic_object(
    tree: BucketTree, manifest: Path, exclude_patterns: "Sequence[str]"
) -> "tuple[VerifyReport, VerifiedKind]":
    """
    One classic manifest of the mirror diffed against the objects through the
    walk seam.
    """
    return _classic_report(lambda: diff_classic(os.fspath(manifest), exclude_patterns=exclude_patterns, walk=tree.walk))


# -----------------------------------------------------------------------------
# xsd
# -----------------------------------------------------------------------------


def schema_check_bucket(
    store: "Store",
    url: BucketUrl,
    *,
    recursive: bool = False,
    emit: "Callable[[StatusLine], None] | None" = None,
    on_phase: "Callable[[str], None] | None" = None,
    on_nothing_found: "Callable[[int], None] | None" = None,
) -> list[int]:
    """
    Validate the MHL files at `url` against the XSD each one's kind calls for -
    discovery's schema rule over the mirror: the manifests directly at the
    prefix and in its History folder, with `recursive` every one beneath it,
    each on its own - emitting one StatusLine per file naming the object, and
    returning their codes in path order. A prefix holding none where it was
    looked returns nothing and tells `on_nothing_found` what -r would reach, as
    verify_bucket does.
    """
    with _mirror(store, url, on_phase) as (root, _tree):
        targets = all_readable(schema_targets(root, recursive=recursive))
        if not targets:
            if on_nothing_found is not None:
                on_nothing_found(0 if recursive else len(all_readable(schema_targets(root, recursive=True))))
            return []
        _phase(on_phase, "validating…")
        return [
            schema_check_file(path, emit, label=url.object_url(relative_posix(os.fspath(path), os.fspath(root))))
            for path in targets
        ]


# -----------------------------------------------------------------------------
# flatten
# -----------------------------------------------------------------------------


def flatten_bucket(
    store: "Store",
    url: BucketUrl,
    destination: "str | Path",
    *,
    subset_urls: "Sequence[str] | None" = None,
    on_phase: "Callable[[str], None] | None" = None,
) -> FlattenResult:
    """
    Consolidate the History rooted at `url` into a packing list in the local
    directory `destination`, recorded in its ascmhl_collection.xml, as
    flatten_ascmhl does from a directory. `subset_urls` narrow the packing list
    to the records they select; each must lie under `url`. The bucket is not
    written to. Raises ascmhl_history.HistoryError for a prefix with no History
    or a broken one, re-addressed to the bucket, and whatever the store cannot
    do.
    """
    with _mirror(store, url, on_phase) as (root, tree):
        subset = _bucket_subset(url, tree, list(subset_urls)) if subset_urls else None
        return _flatten_in_mirror(url, root, destination, on_phase, subset)


def flatten_bucket_subset(
    store: "Store",
    urls: "Sequence[str]",
    destination: "str | Path",
    *,
    on_phase: "Callable[[str], None] | None" = None,
) -> FlattenResult:
    """
    flatten --subset on a bucket: the History is the closest one above the URLs
    - one History, as on a drive (SubsetError when they span several) - and the
    packing list covers the records the URLs select.
    """
    with _subset_mirror(store, urls, on_phase, histories_only=True) as (levels, groups):
        if len(groups) > 1:
            roots = ", ".join(f"'{levels.url_of(item_root(item))}'" for item, _ in groups)
            raise SubsetError(f"a packing list consolidates one ASC MHL history; the subset spans several: {roots}")
        ((item, typed),) = groups
        url, tree = levels.tree_for(item)
        return _flatten_in_mirror(url, item_root(item), destination, on_phase, _bucket_subset(url, tree, typed))


def _flatten_in_mirror(
    url: BucketUrl,
    root: Path,
    destination: "str | Path",
    on_phase: "Callable[[str], None] | None",
    subset: "Subset | None" = None,
) -> FlattenResult:
    """One flatten of the mirrored History at `root` (the data set at `url`) into `destination`."""
    _phase(on_phase, "consolidating…")
    try:
        return flatten_ascmhl(root, destination, subset=subset, seal_context=_bucket_context(root))
    except MhlError as err:
        _rebase_error(err, root, url)
        raise


# -----------------------------------------------------------------------------
# generate
# -----------------------------------------------------------------------------


@dataclass
class BucketGeneration:
    """
    The outcome of one generate on a bucket: the engine's result (its
    `manifests_written` name the mirror, gone by now) and the `gs://` URLs of
    the generations appended, children first.
    """

    result: GenerateResult
    generations: "list[str]"


def _bucket_context(root: Path) -> dict[str, str]:
    """The sealcontext of a bucket generation: this machine's OS and kernel, the medium named as gcs."""
    context = {key: value for key, value in seal_context(os.fspath(root)).items() if key in ("os", "kernel")}
    context["filesystem"] = "gcs"
    return context


def generate_bucket(
    store: "Store",
    url: BucketUrl,
    options: "GenerateOptions | None" = None,
    *,
    subset_urls: "Sequence[str] | None" = None,
    on_phase: "Callable[[str], None] | None" = None,
    on_line: "OnLine | None" = None,
) -> BucketGeneration:
    """
    Verify the History rooted at `url` from the objects' md5 metadata and
    append a generation per History folder recording the comparison (spec
    5.6.4/5.6.5) - initiating one when the prefix has no History. Only md5 is
    ever recorded; `options.algorithms` may name it or nothing. Directory
    hashes are not computed for a bucket. `subset_urls` narrow the run to the
    objects they select (PATH named with --subset, spec 5.6.5): each must lie
    under `url`, and an object with no md5Hash outside them is out of scope.
    Raises MhlError for an object with no md5Hash in scope, a History that
    changed between reading and writing, and whatever the store cannot do;
    ascmhl_history.HistoryError for a broken History, as on a drive.
    """
    options = _generate_options(options)
    with _mirror(store, url, on_phase, require_md5=True) as (root, tree):
        subset = _bucket_subset(url, tree, list(subset_urls)) if subset_urls else None
        return _generate_in_mirror(store, url, root, tree, options, on_phase, on_line, subset)


def generate_bucket_subset(
    store: "Store",
    urls: "Sequence[str]",
    options: "GenerateOptions | None" = None,
    *,
    on_phase: "Callable[[str], None] | None" = None,
    on_line: "OnLine | None" = None,
) -> "list[BucketGeneration]":
    """
    generate --subset on a bucket: each bucket URL's History is the closest one
    above it, the manifests met on the way mirrored once, and each History gets
    what generate_bucket does, narrowed to the objects selected (spec 5.6.5):
    those alone are compared and recorded, and an object with no md5Hash outside
    them is out of scope. One BucketGeneration per History, in path order.
    """
    options = _generate_options(options)
    outcomes: list[BucketGeneration] = []
    with _subset_mirror(store, urls, on_phase, histories_only=True) as (levels, groups):
        for item, typed in groups:
            url, tree = levels.tree_for(item, require_md5=True)
            subset = _bucket_subset(url, tree, typed)
            outcomes.append(_generate_in_mirror(store, url, item_root(item), tree, options, on_phase, on_line, subset))
    return outcomes


def _generate_options(options: "GenerateOptions | None") -> GenerateOptions:
    """A bucket generate's options vetted: md5 or nothing, no directory hashes."""
    options = options or GenerateOptions()
    if options.directory_hashes:
        raise AscmhlGenerateError("directory hashes are not computed for a bucket")
    if options.algorithms not in ((), (MD5,)):
        raise AscmhlGenerateError("a bucket can only be verified by md5")
    return options


def _generate_in_mirror(
    store: "Store",
    url: BucketUrl,
    root: Path,
    tree: BucketTree,
    options: GenerateOptions,
    on_phase: "Callable[[str], None] | None",
    on_line: "OnLine | None",
    subset: "Subset | None" = None,
) -> BucketGeneration:
    """One generate over the mirror at `root` (the data set at `url`), its generations pushed."""
    options = replace(
        options,
        algorithms=(MD5,),
        comment=options.comment or f"md5 from the object metadata of {url}",
        seal_context=_bucket_context(root),
    )
    _phase(on_phase, "comparing…")
    try:
        result = generate_ascmhl(
            root, options, precomputed=tree.precomputed(), walk=tree.walk, on_line=on_line, subset=subset
        )
    except MhlError as err:
        _rebase_error(err, root, url)
        raise
    _rebased(result.report, root, url)
    generations = _push(store, url, root, tree, result.manifests_written, on_phase)
    return BucketGeneration(result, generations)


def _push(
    store: "Store",
    url: BucketUrl,
    root: Path,
    tree: BucketTree,
    written: "list[Path]",
    on_phase: "Callable[[str], None] | None",
) -> list[str]:
    """
    Push each generation the engine wrote into the mirror - the manifest, which
    must not exist yet, then the chain, which must still be the one listed. A
    refused chain takes the manifest back: a generation its chain does not list
    would fail the gate (unchained, 34).
    """
    pushed: list[str] = []
    for number, manifest_path in enumerate(written, start=1):
        _phase(on_phase, f"appending generation {number}/{len(written)}…")
        folder = relative_posix(os.fspath(manifest_path.parent), os.fspath(root))
        scope = url.join(folder.rpartition("/")[0])
        manifest_url = url.object_url(f"{folder}/{manifest_path.name}")
        chain_url = url.object_url(f"{folder}/{CHAIN_FILENAME}")
        try:
            store.put(manifest_path, manifest_url, if_generation_match=0)
        except PreconditionFailed as exc:
            raise _changed(scope) from exc
        try:
            chain_path = manifest_path.parent / CHAIN_FILENAME
            store.put(chain_path, chain_url, if_generation_match=tree.chain_generation(folder))
        except MhlError as exc:
            with contextlib.suppress(MhlError):
                store.delete(manifest_url)
            if isinstance(exc, PreconditionFailed):
                raise _changed(scope) from exc
            raise
        pushed.append(manifest_url)
    return pushed


def _changed(scope: BucketUrl) -> MhlError:
    return MhlError(
        f"the History of {scope} changed while generating; run again",
        hint="Another writer appended to it between this run's reading and writing.",
        code=ExitCode.ERROR,
    )


# -----------------------------------------------------------------------------
# generate classic
# -----------------------------------------------------------------------------


@dataclass
class BucketSeal:
    """
    The outcome of one classic seal of a bucket: the engine's result (its
    `manifest_path` names the mirror, gone by now) and the `gs://` URL of the
    manifest written.
    """

    result: SealResult
    manifest: str


def seal_bucket(
    store: "Store",
    url: BucketUrl,
    algorithms: "Sequence[str]" = (),
    *,
    output: "BucketUrl | None" = None,
    exclude_patterns: "Sequence[str]" = (),
    on_phase: "Callable[[str], None] | None" = None,
    on_line: "OnLine | None" = None,
) -> BucketSeal:
    """
    Write a classic MHL of the objects under `url` from their md5 metadata, as
    `generate classic` writes one of a directory: every object but OS junk and
    the matches of `exclude_patterns` (gitignore syntax), recorded with its
    size, mtime and md5, the object's `timeCreated` as hashdate; nothing is
    verified first. The manifest, named after the prefix, is put at the prefix -
    or at `output`, the prefix itself or one of its parents in the same bucket,
    the recorded paths then relative to it. Only md5 is ever recorded;
    `algorithms` may name it or nothing. Raises MhlError for an object with no
    md5Hash in scope, a classic seal's own refusals (nothing to record, empty
    objects, colliding names, an `output` elsewhere), and whatever the store
    cannot do.
    """
    if tuple(algorithms) not in ((), (MD5,)):
        raise SealError("a bucket can only be sealed by md5")
    output, below = _output_prefix(url, output)

    with _mirror(store, url, on_phase, require_md5=True, below=below) as (root, tree):
        out_dir = root.parents[below.count("/")] if below else root
        _phase(on_phase, "reading object metadata…")
        digests = tree.precomputed()
        records = [
            MediaRecord(path=rel, size=st.st_size, last_modification_date=file_dates(st)[1], entries=digests[rel])
            for _abs_path, rel, st in sealable_files(
                os.fspath(root), None, exclude_patterns=exclude_patterns, walk=tree.walk
            )
        ]
        provenance = "; ".join(
            p for p in (f"md5 from the object metadata of {url}", exclusion_note(exclude_patterns)) if p
        )
        rebased_line = None if on_line is None else (lambda line: on_line(_rebase(line, out_dir, output)))
        try:
            result = seal_classic_records(
                os.fspath(root),
                records,
                log=provenance,
                output_dir=os.fspath(out_dir),
                seal_context=_bucket_context(root),
                on_line=rebased_line,
            )
        except MhlError as err:
            _rebase_error(err, out_dir, output)
            raise
        target = output.object_url(os.path.basename(result.manifest_path))
        _phase(on_phase, "writing manifest…")
        try:
            store.put(Path(result.manifest_path), target, if_generation_match=0)
        except PreconditionFailed as exc:
            raise MhlError(
                f"'{target}' appeared while sealing; run again",
                hint="Another writer put a manifest of that name between this run's listing and writing.",
                code=ExitCode.ERROR,
            ) from exc
    return BucketSeal(result, target)


def _output_prefix(url: BucketUrl, output: "BucketUrl | None") -> tuple[BucketUrl, str]:
    """
    Where a bucket seal's manifest goes and the mirror's path below it: `url`
    itself when `output` is None; else `output`, which must be `url` or one of
    its parents in the same bucket - verify resolves each <file> entry relative
    to the manifest's own place and blocks any '..' escape.
    """
    if output is None:
        return url, ""
    if output.bucket != url.bucket:
        raise SealError("is not in the sealed prefix's bucket", subject=str(output))
    rel = output.relative(url.prefix)
    if rel is None:
        raise SealError("is not the sealed prefix or one of its parents", subject=str(output))
    return output, rel
