"""
Cross-platform OS / filesystem helpers.

Portable wrappers over platform-specific quirks, shared by every engine and
CLI of the suite so the tools cannot drift.

The concerns that live here:
  * Host identity - friendly_hostname(): the human-facing machine name.
  * Seal context - seal_context(): the OS and source-volume facts a seal records
    into its manifest (name-form provenance).
  * Directory scanning - scan_directory(): the classification of a directory's
    entries that every manifest walk (classic seal, ASC MHL generate and check)
    is built on; walk_tree(): the one recursive walk the seal engines share,
    returning the tree of what a manifest may contain.
  * Unicode path resolution - resolve_on_disk() /
    normalization_variant_on_disk() / colliding_identity_groups(): reconciling
    NFC/NFD filenames across normalization-sensitive filesystems;
    not_found_message() / unreadable_message() are the CLIs' and engines' one
    wording for a path that is absent (with the normalization hint) or that the
    OS refused to read.
  * Names an MHL cannot record - unrecordable() / unrecordable_names(): text
    XML cannot carry (bytes that are no text, control characters), with the
    sealers' one wording for refusing such names; escape_unrecordable() for a
    manifest's free text, and escape_unencodable(), the error handler through
    which every verb prints such a name.
  * Names on a line - escape_control(): a line as it is printed, the control
    characters a name may carry escaped.
  * Path text - relative_posix(): the forward-slash relative form manifests
    record; to_terminal_sep(): the one place those paths are rendered with the
    platform separator; supports_color(): whether ANSI colour should be written
    to a given stream.
  * Output naming - filename_timestamp(): the UTC YYYY-MM-DD_HHMMSSZ stamp in
    the name of every file the suite writes (spec 6.3).
  * Durable writes - sync_to_disk() / replace_file() / stage_replacement():
    a file the user keeps counts as written only once its bytes are synced to
    the medium, and a file with previous content is replaced atomically.
"""

import codecs
import contextlib
import functools
import getpass
import os
import platform
import re
import secrets
import subprocess
import sys
import unicodedata
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Protocol

from mhl_suite.sorting import sort_key

if TYPE_CHECKING:
    from collections.abc import Callable, Container, Iterable, Iterator, Sequence

    OnSkip = Callable[[str, str, bool], None]

# -----------------------------------------------------------------------------
# Directory scanning
# -----------------------------------------------------------------------------


def scan_directory(
    path: str, on_skip: "OnSkip | None" = None
) -> "tuple[list[tuple[os.DirEntry[str], os.stat_result]], list[tuple[os.DirEntry[str], os.stat_result]]]":
    """
    One directory's entries as (subdirectories, regular files), each paired
    with its lstat, in readdir order - the walkers decide traversal shape and
    order themselves and share only this: what a manifest may contain and how
    everything else is reported.

    `on_skip(path, reason, is_warning)` is called for everything not returned:
      * an unreadable directory (`path` itself; is_warning=True)
      * an entry that is neither directory nor regular file ("not a regular
        file": symlinks, sockets, devices)
      * an entry that vanished between scandir and stat ("vanished")
    """
    subdirs: list[tuple[os.DirEntry[str], os.stat_result]] = []
    files: list[tuple[os.DirEntry[str], os.stat_result]] = []
    try:
        entries = list(os.scandir(path))
    except OSError as exc:
        if on_skip is not None:
            on_skip(path, exc.strerror or str(exc), True)
        return subdirs, files
    for entry in entries:
        try:
            if entry.is_dir(follow_symlinks=False):
                subdirs.append((entry, entry.stat(follow_symlinks=False)))
            elif entry.is_file(follow_symlinks=False):
                files.append((entry, entry.stat(follow_symlinks=False)))
            elif on_skip is not None:
                on_skip(entry.path, "not a regular file", False)
        except OSError:
            if on_skip is not None:
                on_skip(entry.path, "vanished", False)
    return subdirs, files


@dataclass
class DirNode:
    """
    One directory of a walk_tree() result. `files` are (absolute path, posix
    path relative to the walk root, lstat) in readdir order; `subdirs` the
    directories walked beneath it. A node whose absolute path was named in
    `stop_at` is returned with `stopped` set and nothing beneath it.
    """

    abs_path: str
    rel: str  # '' for the walk root
    stat: "os.stat_result | None"
    files: "list[tuple[str, str, os.stat_result]]" = field(default_factory=list)
    subdirs: "list[DirNode]" = field(default_factory=list)
    stopped: bool = False

    def walk(self) -> "Iterable[DirNode]":
        """This node and every descendant, pre-order."""
        pending: list[DirNode] = [self]
        while pending:
            node = pending.pop()
            yield node
            pending.extend(node.subdirs)

    def ordered_files(self) -> "Iterable[tuple[str, str, os.stat_result]]":
        """
        Every file beneath this node in mhl_suite.sorting order - each
        directory's subtree ahead of that directory's own files, names ordered
        per level..
        """
        # Iterative post-order, like the walk itself: a frame per open directory
        # holding the subdirectories still to enter; a directory's own files are
        # emitted once its last subtree is done.

        def subdirs_of(node: DirNode) -> "Iterator[DirNode]":
            return iter(sorted(node.subdirs, key=lambda d: sort_key(os.path.basename(d.rel))))

        frames: list[tuple[DirNode, Iterator[DirNode]]] = [(self, subdirs_of(self))]
        while frames:
            node, pending = frames[-1]
            sub = next(pending, None)
            if sub is not None:
                frames.append((sub, subdirs_of(sub)))
            else:
                frames.pop()
                yield from sorted(node.files, key=lambda f: sort_key(os.path.basename(f[1])))


class TreeWalk(Protocol):
    """
    The walk seam of the ASC MHL engines: walk_tree's signature. verify and
    generate take any callable of this shape in place of the filesystem walk.
    """

    def __call__(
        self,
        root: str,
        *,
        skip: "Callable[[str, str, bool], bool]",
        stop_at: "Container[str]" = ...,
        on_skip: "OnSkip | None" = ...,
    ) -> DirNode: ...


def walk_tree(
    root: str,
    *,
    skip: "Callable[[str, str, bool], bool]",
    stop_at: "Container[str]" = frozenset(),
    on_skip: "OnSkip | None" = None,
) -> DirNode:
    """
    Walk `root` recursively and return its DirNode tree - the files a manifest
    may contain, with their stats, and the directories they hang from.

    `skip(abs_path, rel, is_dir)` decides what the walk leaves out (an ignore
    rule; it may report the entry itself); a skipped directory is not entered.
    `stop_at` names absolute directory paths the walk stops at without entering
    (a nested history's root). Everything scan_directory drops - unreadable
    directories, entries that are not regular files, entries that vanish
    mid-walk - is reported as `on_skip(rel, reason, is_warning)` with the
    root-relative posix path ('.' for an unreadable root itself).

    Iterative (stack-based), so a deeply nested shoot cannot hit Python's
    recursion limit. Order within a node is readdir order: the callers sort
    (mhl_suite.sorting) after the walk, so the walk itself is order-agnostic.
    """
    tree = DirNode(root, "", _stat_or_none(root))
    pending = [tree]
    while pending:
        node = pending.pop()
        if node.abs_path in stop_at:
            node.stopped = True
            continue
        subdirs, files = scan_directory(node.abs_path, _relative_reporter(node, on_skip))
        for entry, entry_stat in subdirs:
            rel = f"{node.rel}/{entry.name}" if node.rel else entry.name
            if not skip(entry.path, rel, True):
                child = DirNode(entry.path, rel, entry_stat)
                node.subdirs.append(child)
                pending.append(child)
        for entry, entry_stat in files:
            rel = f"{node.rel}/{entry.name}" if node.rel else entry.name
            if not skip(entry.path, rel, False):
                node.files.append((entry.path, rel, entry_stat))
    return tree


def _relative_reporter(node: DirNode, on_skip: "OnSkip | None") -> "OnSkip | None":
    """
    scan_directory's on_skip for `node`, re-addressed to root-relative paths.
    """
    if on_skip is None:
        return None

    def report(path: str, reason: str, is_warning: bool) -> None:
        if is_warning:  # the directory itself
            on_skip(node.rel or ".", reason, True)
        else:
            on_skip(f"{node.rel}/{os.path.basename(path)}" if node.rel else os.path.basename(path), reason, False)

    return report


def _stat_or_none(path: str) -> "os.stat_result | None":
    try:
        return os.stat(path)
    except OSError:
        return None


# -----------------------------------------------------------------------------
# Terminal display
#
# Internally every path is the canonical forward-slash form. The terminal is the
# one place we show the operator their platform's native separator. Shared by
# both CLIs so the same manifest verified either way shows the same separators.
# -----------------------------------------------------------------------------


class TerminalLine(str):
    """
    A line that ends in text of the OS's own, an error message: `line`, then
    `os_text`. to_terminal_sep converts the first and leaves the second as it
    is, so "Input/output error" keeps its slash.
    """

    os_text_at: int

    def __new__(cls, line: str, os_text: str) -> "TerminalLine":
        self = super().__new__(cls, line + os_text)
        self.os_text_at = len(line)
        return self

    def after(self, prefix: str) -> "TerminalLine":
        """This line with `prefix` in front of it."""
        return TerminalLine(prefix + self[: self.os_text_at], self[self.os_text_at :])


def to_terminal_sep(text: str) -> str:
    """
    Convert forward slashes to the platform separator for terminal display; a
    no-op where os.sep is already '/' or for a cloud URL. The OS's text at the
    end of a TerminalLine is not converted.
    """
    if os.sep == "/" or "gs://" in text:
        return text
    cut = text.os_text_at if isinstance(text, TerminalLine) else len(text)
    return text[:cut].replace("/", os.sep) + text[cut:]


def relative_posix(path: str, base: str) -> str:
    """
    `path` relative to `base` with forward slashes - the form every manifest
    records and mhl_suite.sorting keys on. The bytes are the caller's,
    verbatim: no normalization.
    """
    rel = os.path.relpath(path, base)
    return rel.replace(os.sep, "/") if os.sep != "/" else rel


# Windows console handle IDs, keyed by the POSIX fd the stream wraps.
_STD_HANDLE_BY_FD = {1: -11, 2: -12}  # STD_OUTPUT_HANDLE, STD_ERROR_HANDLE
_ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004


class TerminalStream(Protocol):
    """
    Structural type for the stream the colour check inspects.

    Typing against the two methods actually called, rather than the concrete
    TextIO, keeps the annotation honest about what is required and lets test
    doubles conform without an Any escape hatch. sys.stdout / sys.stderr satisfy
    it as they are.
    """

    def isatty(self) -> bool: ...

    def fileno(self) -> int: ...


def _enable_ansi(stream: TerminalStream) -> bool:
    """Enable ANSI escape processing for `stream` on Windows 10+; a no-op on Unix.

    Flips ENABLE_VIRTUAL_TERMINAL_PROCESSING on the stream's console handle so
    VT-aware terminals render colour rather than echoing the escape sequences.
    Returns True when ANSI is usable: always on Unix; on Windows only if the
    stream is one of the two standard handles and the console mode call succeeds.
    """
    if os.name != "nt":
        return True
    try:
        import ctypes  # noqa: PLC0415 - Windows-only import, skipped entirely on Unix

        handle_id = _STD_HANDLE_BY_FD.get(stream.fileno())
        if handle_id is None:
            return False
        kernel32 = ctypes.windll.kernel32  # windll is Windows-only
        handle = kernel32.GetStdHandle(handle_id)
        mode = ctypes.c_ulong()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        kernel32.SetConsoleMode(handle, mode.value | _ENABLE_VIRTUAL_TERMINAL_PROCESSING)
        return True
    except (AttributeError, OSError, ValueError):  # no console attached, missing DLL, detached stream
        return False


def supports_color(stream: TerminalStream) -> bool:
    """True when ANSI colour should be written to `stream`.

    Follows the NO_COLOR / FORCE_COLOR conventions (https://no-color.org): a
    non-empty NO_COLOR disables colour, else a non-empty FORCE_COLOR forces it,
    else colour is used when the stream is a TTY and ANSI is available. Only a
    non-empty value counts, so NO_COLOR="" leaves the decision to the TTY check.

    Evaluated per call rather than cached at import so the environment is read
    at the point of output, which also keeps it patchable from tests.
    """
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    try:
        return stream.isatty() and _enable_ansi(stream)
    except Exception:  # noqa: BLE001 - the stream may be closed or replaced; stay monochrome
        return False


# -----------------------------------------------------------------------------
# Host identity
#
# Shared by seal/generate (the <hostname> in a manifest's creatorinfo block) and
# verify (the Host field in a verification report). Kept in one place so the
# verbs report the same machine name and cannot drift.
# -----------------------------------------------------------------------------


def friendly_hostname() -> str:
    """
    The human-facing machine name, matching what other media tools (e.g. ShotPut
    Pro) record. On macOS that's the 'ComputerName' from System Settings
    ("Luis's MacBook Pro"), not the network hostname platform.node() returns
    ("Mac"). Falls back to platform.node() off macOS or if the lookup fails for
    any reason.
    """
    if sys.platform == "darwin":
        try:
            # scutil emits UTF-8 from the dynamic store regardless of locale.
            # Decode it as such (not via the locale, which is ASCII under LANG=C
            # - common in cron/SSH) so a ComputerName with a curly apostrophe,
            # accent, or emoji can't raise UnicodeDecodeError.
            name = subprocess.run(
                ["/usr/sbin/scutil", "--get", "ComputerName"],
                capture_output=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
                check=True,
            ).stdout.strip()
            if name:
                return name
        except (OSError, subprocess.SubprocessError):
            pass
    return platform.node() or "unknown"


def current_username() -> str:
    """
    The operating user's login name, or "unknown" if it cannot be determined.

    getpass.getuser() reads LOGNAME/USER/LNAME/USERNAME and raises OSError when
    none are set.
    """
    try:
        return getpass.getuser()
    except (OSError, KeyError, ImportError):
        return "unknown"


# -----------------------------------------------------------------------------
# Seal context
#
# OS and source-volume facts a seal records alongside its hashes. The recorded
# byte form of a filename is only as meaningful as the filesystem that reported
# it - e.g. the macOS 26 FSKit exFAT driver reports composable names (é-class)
# in its own decomposed dialect whichever form is on disk, though singleton
# codepoints such as U+212B pass through verbatim, while ext4 reports literal
# disk bytes - so the manifest carries where its paths came from. Best effort
# throughout: a field that cannot be determined is omitted, and nothing here
# may abort a seal.
# -----------------------------------------------------------------------------


def seal_context(path: str) -> dict[str, str]:
    """
    The seal-context fields for the volume holding `path`, in recording order:
    'os' (marketing name and version), 'kernel' (uname system + release),
    'filesystem' (the volume's filesystem type as mounted, lowercase - the
    protocol name for network/shared mounts, e.g. "smbfs"), and on macOS
    'driver' ("fskit" when the volume is mounted through an FSKit module -
    the driver generation is part of name provenance, since each ships its
    own Unicode handling).

    Classic seals flatten this into the creatorinfo <log> line; ASC MHL seals
    record it as a namespaced element in the hashlist <metadata> slot.
    """
    context: dict[str, str] = {}
    system = platform.system()
    if system == "Darwin":
        context["os"] = f"macOS {platform.mac_ver()[0]}".strip()
    elif system == "Windows":
        context["os"] = f"Windows {platform.release()}".strip()
    elif system == "Linux":
        try:
            context["os"] = platform.freedesktop_os_release().get("PRETTY_NAME") or "Linux"
        except OSError:
            context["os"] = "Linux"
    elif system:
        context["os"] = system
    if system:
        context["kernel"] = f"{system} {platform.release()}".strip()
    filesystem, mount_point = _volume_filesystem(path)
    if filesystem:
        context["filesystem"] = filesystem.lower()
    if sys.platform == "darwin" and mount_point and _is_fskit_mount(mount_point):
        context["driver"] = "fskit"
    return context


def _volume_filesystem(path: str) -> "tuple[str | None, str | None]":
    """(filesystem type, mount point) of the volume holding `path`, best effort."""
    try:
        # A path that doesn't exist has no volume: report nothing rather than
        # guess. (Linux's mount-table prefix match would otherwise answer for
        # any string - "/" matches everything.)
        os.stat(path)
        if sys.platform == "darwin":
            return _statfs_typename_darwin(path)
        if os.name == "nt":
            return _volume_info_windows(path)
        if sys.platform.startswith("linux"):
            return _proc_mounts_linux(path)
    except (OSError, ValueError, AttributeError):
        pass
    return None, None


def _statfs_typename_darwin(path: str) -> "tuple[str | None, str | None]":
    """f_fstypename and f_mntonname from statfs(2) - the API `mount` itself uses."""
    import ctypes  # noqa: PLC0415 - platform-specific, imported only on the branch that needs it

    class Statfs(ctypes.Structure):
        # struct statfs, sys/mount.h (64-bit inode layout, the only one on
        # current macOS; MFSTYPENAMELEN=16, MAXPATHLEN=1024).
        _fields_ = [
            ("f_bsize", ctypes.c_uint32),
            ("f_iosize", ctypes.c_int32),
            ("f_blocks", ctypes.c_uint64),
            ("f_bfree", ctypes.c_uint64),
            ("f_bavail", ctypes.c_uint64),
            ("f_files", ctypes.c_uint64),
            ("f_ffree", ctypes.c_uint64),
            ("f_fsid", ctypes.c_int32 * 2),
            ("f_owner", ctypes.c_uint32),
            ("f_type", ctypes.c_uint32),
            ("f_flags", ctypes.c_uint32),
            ("f_fssubtype", ctypes.c_uint32),
            ("f_fstypename", ctypes.c_char * 16),
            ("f_mntonname", ctypes.c_char * 1024),
            ("f_mntfromname", ctypes.c_char * 1024),
            ("f_flags_ext", ctypes.c_uint32),
            ("f_reserved", ctypes.c_uint32 * 7),
        ]

    libc = ctypes.CDLL(None, use_errno=True)
    # x86_64 exposes the 64-bit-inode variant under a decorated symbol;
    # arm64 has only the plain name.
    statfs = getattr(libc, "statfs$INODE64", None) or libc.statfs
    buf = Statfs()
    if statfs(os.fsencode(os.path.abspath(path)), ctypes.byref(buf)) != 0:
        return None, None
    return buf.f_fstypename.decode("ascii", "replace") or None, os.fsdecode(buf.f_mntonname) or None


def _proc_mounts_linux(path: str) -> "tuple[str | None, str | None]":
    """
    Filesystem type from the kernel's mount table: the entry with the longest
    mount point holding `path` and, where several entries share that mount
    point, the last of them. The table is in mount order and a later mount
    covers an earlier one - an automount's autofs trigger stays listed under
    the filesystem it mounted, on the same mount point.
    """
    real = os.path.realpath(path)
    best_mount, best_type = "", None
    for line in _linux_mount_table().splitlines():
        try:
            _device, mount, fstype = line.split()[:3]
        except ValueError:
            continue
        mount = _unescape_mount_point(mount)
        if (real == mount or real.startswith(mount.rstrip("/") + "/")) and len(mount) >= len(best_mount):
            best_mount, best_type = mount, fstype
    return best_type, best_mount or None


def _linux_mount_table() -> str:
    """
    /proc/self/mounts, the mounts this process sees, in mount order. Decoded as
    paths are, so a mount point compares equal to the realpath of what lies
    beneath it whatever its bytes.
    """
    with open("/proc/self/mounts", encoding="utf-8", errors="surrogateescape") as fh:
        return fh.read()


def _unescape_mount_point(mount: str) -> str:
    """
    A mount point as the kernel lists it, with its octal escapes decoded: the
    table is whitespace-separated, so the kernel writes a mount point's space,
    tab, newline and backslash as \\040, \\011, \\012 and \\134. Backslash
    last, so a literal backslash ahead of three digits is not read as an
    escape.
    """
    for escape, char in (("\\040", " "), ("\\011", "\t"), ("\\012", "\n"), ("\\134", "\\")):
        mount = mount.replace(escape, char)
    return mount


def _volume_info_windows(path: str) -> "tuple[str | None, str | None]":
    """Filesystem name from GetVolumeInformationW on the path's volume root."""
    if os.name != "nt":  # caller-checked; repeated here so windll narrows
        return None, None
    import ctypes  # noqa: PLC0415 - platform-specific, imported only on the branch that needs it

    kernel32 = ctypes.windll.kernel32  # windll is Windows-only
    root = ctypes.create_unicode_buffer(261)
    if not kernel32.GetVolumePathNameW(os.path.abspath(path), root, 261):
        return None, None
    name = ctypes.create_unicode_buffer(64)
    if not kernel32.GetVolumeInformationW(root, None, 0, None, None, None, name, 64):
        return None, root.value or None
    return name.value or None, root.value or None


def _is_fskit_mount(mount_point: str) -> bool:
    """
    True when the macOS mount table lists the volume with the `fskit` option -
    e.g. `/dev/disk6s1 on /Volumes/CARD (exfat, local, ..., fskit, mounted by
    user)`. The distinction matters for name provenance: the FSKit and kext
    generations of the same filesystem driver render Unicode names differently.
    """
    marker = f" on {mount_point} ("
    for line in _mount_table().splitlines():
        if marker in line:
            options = line.rsplit("(", 1)[-1].rstrip(")")
            return "fskit" in {opt.strip() for opt in options.split(",")}
    return False


@functools.lru_cache(maxsize=1)
def _mount_table() -> str:
    """The `mount` listing, fetched once per process."""
    try:
        return subprocess.run(
            ["/sbin/mount"],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            check=True,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


# -----------------------------------------------------------------------------
# Filesystem path resolution across Unicode normalization forms
#
# Background: filesystems disagree on Unicode normalization. HFS+ forces a
# decomposed (NFD-ish) form; APFS/NTFS-upcase are normalization-*insensitive*
# but byte-preserving; exFAT/ext4 (default)/NTFS are normalization-*sensitive*,
# so "rosé"-NFC and "rosé"-NFD are distinct entries. A path that visually
# matches may therefore fail a byte-exact lookup. These helpers match on NFC
# while only ever opening names that actually exist on disk - and only when the
# match is unambiguous: if several coexisting entries share one NFC identity, no
# fallback is attempted, because any pick would be a guess.
# -----------------------------------------------------------------------------


def colliding_identity_groups(rel_paths: "Iterable[str]") -> "list[list[str]]":
    """
    Groups of paths that share one NFC canonical identity - names that a
    normalization-insensitive filesystem (or any normalizing tool) cannot tell
    apart. Such pairs coexist only on normalization-sensitive volumes; sealing
    them would record entries that verify cannot unambiguously match back to
    disk, and that silently merge or overwrite on the first copy to APFS/HFS+. A
    group can also be two byte-identical paths: a damaged exFAT directory can
    list one name twice, in which case one of the two entries' data is
    unreachable. Sealers abort when any group has more than one member.
    """
    by_identity: dict[str, list[str]] = {}
    for rel in rel_paths:
        by_identity.setdefault(unicodedata.normalize("NFC", rel), []).append(rel)
    return [group for group in by_identity.values() if len(group) > 1]


def resolve_on_disk(
    base: str,
    rel_path: str,
    dir_index: "dict[str, dict[str, str | None]]",
    allow_fallback: bool = True,
) -> str | None:
    """
    Resolve a manifest-relative path to its real on-disk path, matching across
    Unicode normalization forms.

    Walks ``rel_path`` one component at a time from ``base``. Each component is
    tried as literal bytes first - the common case, and the only correct choice
    when several normalization forms coexist on a normalization-*sensitive*
    filesystem (exFAT/ext4/NTFS), where ``rosé``-NFC and ``rosé``-NFD are
    distinct entries. On a literal miss we scan the directory once and match the
    component's NFC form against the NFC form of each real entry, so a name
    stored in a different form (e.g. an NFD name from an HFS+ round-trip, looked
    up from an NFC manifest) still resolves. Returns the real absolute path, or
    ``None`` if any component is genuinely absent.

    The fallback fires only when it cannot guess wrong. If two real entries in
    one directory share an NFC identity, that identity maps to ``None`` in the
    index and never matches - reporting the byte form as missing is a plain
    fact, silently picking one of two equivalent entries is not. Callers pass
    ``allow_fallback=False`` when the *looked-up* side is equally ambiguous
    (two manifest records sharing one identity), which restricts resolution to
    literal bytes for every component.

    ``dir_index`` caches each scanned directory as ``{ NFC(name): real_name }``
    (``None`` marking ambiguous identities) so a manifest with many files in
    one folder scans that folder only once. It is passed in (not module-global)
    so each ``verify()`` call sees a fresh view of the filesystem rather than a
    stale listing from a previous run.
    """
    current = base
    for comp in rel_path.split(os.sep):
        if not comp or comp == os.curdir:
            continue
        literal = os.path.join(current, comp)
        if os.path.lexists(literal):
            current = literal  # fast path: exact bytes exist on disk
            continue
        if not allow_fallback:
            return None  # byte-exact resolution only
        index = dir_index.get(current)
        if index is None:
            index = {}
            try:
                for entry in os.scandir(current):
                    key = unicodedata.normalize("NFC", entry.name)
                    index[key] = None if key in index else entry.name
            except OSError:
                return None  # current dir unreadable/absent → file is missing
            dir_index[current] = index
        real = index.get(unicodedata.normalize("NFC", comp))
        if real is None:
            return None  # absent, or ambiguous across coexisting forms
        current = os.path.join(current, real)
    return current


def unreadable_message(path: "str | os.PathLike[str]", exc: OSError) -> TerminalLine:
    """The one wording for a path the OS refused to read: its strerror, or the exception text when there is none."""
    return TerminalLine(f"'{path}' cannot be read: ", str(exc.strerror or exc))


def rename_target_taken(old: "str | os.PathLike[str]", new: "str | os.PathLike[str]") -> bool:
    """
    Whether `new` already names an entry other than `old`, i.e. a rename onto it
    would clobber something.
    """
    if not os.path.lexists(new):
        return False
    try:
        a, b = os.lstat(old), os.lstat(new)
    except OSError:
        return True
    if (a.st_dev, a.st_ino) != (b.st_dev, b.st_ino):
        return True
    return os.path.basename(os.fspath(new)) in os.listdir(os.path.dirname(os.path.abspath(new)))


def normalization_hint(path: "str | os.PathLike[str]") -> "list[str] | None":
    """
    The "did you mean" hint, as its lines, for a path that does not exist while
    a Unicode-normalization variant of it does, or None when there is no such
    variant.
    """
    path = os.fspath(path)
    variant = normalization_variant_on_disk(path)
    if variant is None:
        return None
    shown = variant if os.path.isabs(path) else os.path.relpath(variant)
    return ["A path with a different Unicode normalization exists - did you mean:", f"  {shown}"]


def not_found_message(path: str) -> str:
    """
    The wording for a path that does not exist, with the "did you mean" hint
    when a Unicode-normalization variant of it does.
    """
    lines = [f"'{path}' not found", *(f"  {line}" for line in normalization_hint(path) or ())]
    return "\n".join(escape_control(line) for line in lines)


def normalization_variant_on_disk(path: str) -> str | None:
    """
    If ``path`` does not exist as typed but a Unicode-normalization variant of
    it does, return that real on-disk path; otherwise None.

    Used purely to add a "did you mean" hint to not-found errors for paths a
    user types on the command line (e.g. the .mhl for verify, the root dir for
    seal, or the target for verify). It never changes what a command operates on
    - unlike a manifest's internal <file> entries (a portable artifact authored
    elsewhere, which we actively reconcile), the typed path is a local,
    interactive reference, so we leave matching to the OS and only *suggest* the
    real spelling. This keeps behaviour aligned with cat/cp/ls instead of
    silently resolving a path they cannot open.
    """
    abspath = os.path.abspath(path)
    drive, tail = os.path.splitdrive(abspath)
    rel = tail.lstrip(os.sep)
    if not rel:
        return None
    resolved = resolve_on_disk(drive + os.sep, rel, {})
    return resolved if resolved is not None and resolved != abspath else None


# -----------------------------------------------------------------------------
# Names an MHL cannot record
#
# A manifest is an XML 1.0 document encoded as UTF-8: its text is Unicode
# characters, and XML has no escape for the ones it leaves out. A POSIX filename
# is bytes. So two kinds of name have no place in a manifest: one whose bytes
# are not text in the filesystem encoding - ext4, XFS and their kin take any
# byte but NUL and '/', and Python carries the undecodable ones as lone
# surrogates (PEP 383) - and one holding a control character other than a tab, a
# newline or a carriage return. The sealers refuse both by name, before any
# hashing. The other verbs meet such a name only as something to print - a file
# on disk that no manifest records - and write it through escape_unencodable,
# its bytes escaped.
# -----------------------------------------------------------------------------

# What the XML 1.0 `Char` production leaves out.
_NOT_XML_TEXT = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")


def unrecordable(text: str) -> "str | None":
    """
    Why an MHL cannot record `text` - a name, an ignore pattern - or None when
    it can.
    """
    found = _NOT_XML_TEXT.findall(text)
    if not found:
        return None
    if any("\ud800" <= ch <= "\udfff" for ch in found):
        return f"not valid {codecs.lookup(sys.getfilesystemencoding()).name.upper()}"
    return "control character" if any(ch < " " for ch in found) else "not a character XML allows"


def unrecordable_names(rel_paths: "Iterable[str]") -> "list[str]":
    """
    The entries among `rel_paths` (posix, relative) whose own name an MHL cannot
    record, each once, as the path down to that name. Ordered by their bytes, so
    the same tree lists the same way on every volume.
    """
    found: set[str] = set()
    for rel in rel_paths:
        if _NOT_XML_TEXT.search(rel) is None:
            continue
        parts = rel.split("/")
        found.update("/".join(parts[: i + 1]) for i, part in enumerate(parts) if _NOT_XML_TEXT.search(part))
    return sorted(found, key=os.fsencode)


def unrecordable_names_refusal(names: "Sequence[str]") -> "tuple[list[str], str]":
    """
    The sealers' one wording for refusing unrecordable_names(): (the message's
    lines, hint). Each name is shown as its bytes.
    """
    plural = len(names) != 1
    lines = [f"{len(names)} {'names' if plural else 'name'} cannot be recorded in an MHL:"]
    lines.extend(f"    {os.fsencode(name)!r}  ({unrecordable(name.rpartition('/')[2])})" for name in names)
    them = "them" if plural else "it"
    return lines, f"Rename {them}, or exclude {them} with -e, and retry."


def escape_unrecordable(text: str) -> str:
    """
    `text` with what XML cannot carry escaped, as the terminal shows it: for a
    manifest's free text (its creatorinfo and metadata), which names things for
    a reader and is never matched against the disk. Its line breaks stay.
    """
    return _NOT_XML_TEXT.sub(lambda found: _escape(found.group()), text)


def escape_unencodable(error: UnicodeError) -> "tuple[str, int]":
    """
    The codec error handler (registered as UNENCODABLE) the CLI's streams and
    the verification report write through: what a stream cannot encode goes out
    escaped instead of raising. The bytes of an undecodable filename - Python
    carries each as a lone surrogate U+DC80..U+DCFF - are written as the bytes
    they stand for, \\xNN; anything else as backslashreplace would write it.
    """
    if not isinstance(error, UnicodeEncodeError):
        raise error
    return "".join(_escape(ch) for ch in error.object[error.start : error.end]), error.end


def _escape(ch: str) -> str:
    if "\udc80" <= ch <= "\udcff":
        return f"\\x{ord(ch) - 0xDC00:02x}"
    return f"\\x{ord(ch):02x}" if ch < "\x80" else ch.encode("ascii", "backslashreplace").decode("ascii")


UNENCODABLE = "mhl_suite.escape"
codecs.register_error(UNENCODABLE, escape_unencodable)


# -----------------------------------------------------------------------------
# Names on a line
#
# A name may hold any character a manifest can record, line breaks included
# (spec 6.4.8), and a name on disk any byte. Printed as it is, a newline in one
# starts a line the tool never wrote, and a carriage return or an escape
# sequence rewrites the line it stands on. So a line is escaped where it is
# printed, whole: once a name is inside a line, its line break cannot be told
# from the line's own. Text of several lines escapes each before joining them.
# What a manifest records is never touched.
# -----------------------------------------------------------------------------

# C0 with tab, newline and carriage return, DEL, and C1.
_CONTROL = re.compile("[\x00-\x1f\x7f-\x9f]")


def escape_control(line: str) -> str:
    """
    `line` as it is printed: each control character as \\xNN, the notation a
    byte that is no text gets. Escaping twice changes nothing.
    """
    return _CONTROL.sub(lambda found: _escape(found.group()), line)


# -----------------------------------------------------------------------------
# Output naming
# -----------------------------------------------------------------------------


def filename_timestamp(moment: datetime) -> str:
    """<date>_<time> for the files the suite writes: UTC, YYYY-MM-DD_HHMMSSZ (spec 6.3)."""
    return moment.astimezone(UTC).strftime("%Y-%m-%d_%H%M%SZ")


# -----------------------------------------------------------------------------
# Durable writes
#
# close() does not put a file's bytes on the medium: the kernel takes them into
# its page cache and writes them back later, when no fd is left to hear of a
# failure. Every file the user keeps is synced before it counts as written, and
# a failed writeback surfaces while the command can still report it. That is
# detection, not a guarantee. A file with previous content is replaced
# atomically so a failure leaves the previous version intact.
# -----------------------------------------------------------------------------


class SyncableFile(Protocol):
    """
    The two methods sync_to_disk calls; binary and text file objects alike
    satisfy it.
    """

    def flush(self) -> None: ...

    def fileno(self) -> int: ...


def sync_to_disk(fh: SyncableFile) -> None:
    """
    Push `fh`'s buffered bytes to the OS and the OS's cached pages to the
    device; an OSError means they may not be on the medium. Plain fsync(2), not
    macOS F_FULLFSYNC: the aim is to surface a filesystem that loses a
    writeback, not to survive a power cut in the drive's own cache.
    """
    fh.flush()
    os.fsync(fh.fileno())


def discard(path: "str | os.PathLike[str]") -> None:
    """
    Remove `path` if it is there - cleanup on a failure path, which must never
    mask the failure itself.
    """
    with contextlib.suppress(OSError):
        os.unlink(path)


def _open_temp_beside(path: str) -> "tuple[str, int]":
    """
    Exclusively create a hidden `.<name>.<random>.tmp` beside `path` and return
    (temp path, fd). Created 0o666 so the umask applies exactly as it would to a
    plain open of `path` (mkstemp's 0o600 would leave a new file private).
    """
    directory, name = os.path.split(path)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    while True:
        tmp = os.path.join(directory, f".{name}.{secrets.token_hex(4)}.tmp")
        try:
            return tmp, os.open(tmp, flags, 0o666)
        except FileExistsError:
            continue


def stage_replacement(path: "str | os.PathLike[str]", data: bytes, *, mtime: "float | None" = None) -> str:
    """
    Write `data` to a synced hidden temp file beside `path` and return the
    temp's path, ready to be os.replace()d over `path`. The temp takes `path`'s
    permission bits when `path` exists, and `mtime` as its modification time
    when given. A failure removes the temp before the error propagates.
    """
    tmp, fd = _open_temp_beside(os.fspath(path))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            sync_to_disk(fh)
        with contextlib.suppress(FileNotFoundError):
            os.chmod(tmp, os.stat(path).st_mode & 0o7777)
        if mtime is not None:
            os.utime(tmp, (mtime, mtime))
    except BaseException:
        discard(tmp)
        raise
    return tmp


def replace_file(path: "str | os.PathLike[str]", data: bytes) -> None:
    """
    Replace (or create) `path` with `data` atomically: staged and synced beside
    it, then renamed over it, so a failure at any step leaves the previous
    content in place and no temp behind.
    """
    tmp = stage_replacement(path, data)
    try:
        os.replace(tmp, path)
    except BaseException:
        discard(tmp)
        raise
