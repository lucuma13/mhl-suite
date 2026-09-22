"""
The XML plumbing both dialects' readers and writers share.

Reading: `localname` and `release_processed` are the two iterparse idioms -
namespace-agnostic tag matching and constant-memory streaming - and
`root_element` / `is_asc_root` sniff a manifest's dialect from its start tag
alone. Writing: `serialize` renders one element for its place inside a streamed
document, and `iso_timestamp` / `file_dates` are the one spelling of the
timestamps every manifest carries.

Pure functions, no dialect knowledge beyond the ASC namespace: the parsers and
writers in classic_verify / classic_seal / ascmhl_history / ascmhl_generate /
ascmhl_ops build on these so a fix to one idiom lands in every manifest.
"""

import os
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from lxml import etree

if TYPE_CHECKING:
    from pathlib import Path

ASC_NAMESPACE = "urn:ASC:MHL:v2.0"


# -----------------------------------------------------------------------------
# Reading
# -----------------------------------------------------------------------------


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


def root_element(file_path: "str | Path") -> "etree._Element":
    """
    The document's root element from its start tag alone, for callers that only
    need to know what kind of manifest they hold.
    """
    events = etree.iterparse(file_path, events=("start",))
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


def serialize(element: "etree._Element", indent: str = "  ") -> bytes:
    """One pretty-printed element, indented for its place inside a streamed root."""
    text = etree.tostring(element, pretty_print=True, encoding="unicode")
    return "".join(f"{indent}{line}\n" for line in text.splitlines()).encode("utf-8")


def iso_timestamp(moment: datetime) -> str:
    """ISO-8601 in local time with a ±HH:MM offset, e.g. 2026-07-16T11:45:00+01:00."""
    return moment.astimezone().isoformat(timespec="seconds")


def file_dates(stat_result: os.stat_result) -> "tuple[str | None, str]":
    """(creation date, or None where the platform has no birth time; last modification date) as manifest text."""
    birthtime = getattr(stat_result, "st_birthtime", None)
    created = iso_timestamp(datetime.fromtimestamp(birthtime, UTC)) if birthtime is not None else None
    return created, iso_timestamp(datetime.fromtimestamp(stat_result.st_mtime, UTC))
