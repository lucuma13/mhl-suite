"""
The XML plumbing both dialects' readers and writers share.

Reading: `open_for_lxml` / `iterparse` hand lxml a manifest whatever the bytes
of its path, `parser_reason` is why one did not parse, `localname` and
`release_processed` are the two iterparse idioms - namespace-agnostic tag
matching and constant-memory streaming - and `root_element` / `is_asc_root`
sniff a manifest's dialect from its start tag alone. Writing: `serialize`
renders one element for its place inside a streamed document.

Pure functions, no dialect knowledge beyond the ASC namespace: the parsers and
writers in classic_verify / classic_seal / ascmhl_history / ascmhl_generate /
discovery build on these so a fix to one idiom lands in every manifest.
"""

import contextlib
import os
from typing import TYPE_CHECKING

from lxml import etree

if TYPE_CHECKING:
    from collections.abc import Generator, Iterator, Sequence
    from typing import BinaryIO

    Source = str | os.PathLike[str] | BinaryIO  # a manifest by path, or open

ASC_NAMESPACE = "urn:ASC:MHL:v2.0"


# -----------------------------------------------------------------------------
# Reading
# -----------------------------------------------------------------------------


def open_for_lxml(path: "str | os.PathLike[str]") -> "BinaryIO":
    """
    Open the manifest at `path` for lxml to read, by descriptor.

    lxml labels what it parses with the file's name - the path it is given, or
    an open file's `name` - and encodes that name as UTF-8, which the path of a
    POSIX file need not be: it is bytes. A file opened by descriptor has no name
    for lxml to encode.
    """
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        return os.fdopen(fd, "rb")
    except OSError:
        os.close(fd)
        raise


def iterparse(
    source: "Source", *, events: "Sequence[str]" = ("end",), tag: "str | Sequence[str] | None" = None
) -> "Iterator[tuple[str, etree._Element]]":
    """
    lxml's iterparse over a manifest named by path whatever its bytes (see
    open_for_lxml), or already open.
    """
    with _readable(source) as stream:
        yield from etree.iterparse(stream, events=events, tag=tag)


@contextlib.contextmanager
def _readable(source: "Source") -> "Generator[BinaryIO]":
    """
    `source` as a stream for lxml: a path is opened here (see open_for_lxml) and
    closed on the way out, a stream passes through.
    """
    if isinstance(source, (str, os.PathLike)):
        with open_for_lxml(source) as stream:
            yield stream
    else:
        yield source


def parser_reason(error: "etree.XMLSyntaxError") -> str:
    """
    Why the parser gave up, with the line and column: its message without the
    label lxml adds for the source, which every caller names itself.
    """
    return error.msg or str(error)


def localname(tag: object) -> str:
    """
    The local-name part of a possibly-namespaced lxml tag.

    lxml stores namespaced tags as '{uri}localname'. Non-string tags (lxml
    Comment and ProcessingInstruction nodes carry a callable as their .tag) are
    returned as '' so callers can match them against element names safely.
    """
    if not isinstance(tag, str):
        return ""
    return tag.rpartition("}")[2] if "}" in tag else tag


def release_processed(element: "etree._Element") -> None:
    """
    Release `element` and every already-processed sibling during iterparse,
    keeping peak DOM memory proportional to one element however large the
    document.
    """
    element.clear()
    parent = element.getparent()
    while parent is not None and element.getprevious() is not None:
        del parent[0]


def root_element(file_path: "Source") -> "etree._Element":
    """
    The document's root element from its start tag alone, for callers that only
    need to know what kind of manifest they hold.
    """
    with _readable(file_path) as source:
        events = etree.iterparse(source, events=("start",))
        _, root = next(iter(events))
        if events.error_log:
            for _ in events:  # libxml2 has already objected; finishing the parse raises its verdict
                pass
        return root


def is_asc_root(root: "etree._Element") -> bool:
    """
    True when a manifest's root element is ASC MHL rather than classic: the ASC
    namespace, or a `version` whose major component is > 1.
    """
    tag = root.tag
    if tag.startswith("{") and tag[1 : tag.index("}")] == ASC_NAMESPACE:
        return True
    try:
        return int(root.get("version", "").split(".", maxsplit=1)[0]) > 1
    except ValueError:
        return False


# -----------------------------------------------------------------------------
# Writing
# -----------------------------------------------------------------------------


_INDENT = "  "  # one level of a manifest's indentation


def serialize(element: "etree._Element", level: int = 1) -> bytes:
    """
    One element, indented for its place `level` deep inside a streamed root.
    """
    etree.indent(element, space=_INDENT, level=level)
    return f"{_INDENT * level}{etree.tostring(element, encoding='unicode')}\n".encode()
