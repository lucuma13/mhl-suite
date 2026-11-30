"""
XSD schema validation for both MHL dialects, against the schemas bundled in
mhl_suite.xsd.

The pip-installed reference `ascmhl` wheel does not ship its XSD files, and a
classic manifest's schema is defined by MediaHashList_v1_1.xsd - so the suite
bundles both dialects' schemas and validates against its own copies. One
module, one return shape: (ExitCode, error lines); never prints or exits.
"""

import importlib.resources
from typing import TYPE_CHECKING

from lxml import etree

from mhl_suite._exit_codes import ExitCode
from mhl_suite.osutils import unreadable_message
from mhl_suite.xmlutil import open_for_lxml, parser_reason

if TYPE_CHECKING:
    from pathlib import Path

CLASSIC_SCHEMA = "MediaHashList_v1_1.xsd"
ASCMHL_SCHEMA = "ASCMHL.xsd"
ASCMHL_DIRECTORY_SCHEMA = "ASCMHLDirectory__combined.xsd"


def _schema_report(file_path: "str | Path", schema_name: str) -> "tuple[int, list[str]]":
    """
    Validate `file_path` against a bundled schema, returning (code, lines): 0
    (valid), 41 (well-formed but schema non-compliant), 40 (malformed XML), or 1
    when the file cannot be read.
    """
    xsd_path = str(importlib.resources.files("mhl_suite.xsd") / schema_name)
    try:
        # Parse both documents and compile the schema. lxml's XMLSchema
        # constructor compiles the validator.
        with open_for_lxml(file_path) as f:
            tree = etree.parse(f)
        xsd = etree.XMLSchema(etree.parse(xsd_path))
    except etree.XMLSyntaxError as exc:
        return ExitCode.MALFORMED_XML, [f"Error: '{file_path}' is not well-formed XML: {parser_reason(exc)}"]
    except OSError as exc:
        return ExitCode.ERROR, [f"Error: {unreadable_message(file_path, exc)}"]

    if not xsd.validate(tree):
        return ExitCode.SCHEMA_NONCOMPLIANT, [
            f"Error: '{file_path}' does not match the XSD: {err.message} (line {err.line})" for err in xsd.error_log
        ]
    return ExitCode.OK, []


def classic_schema_report(mhl_file: "str | Path") -> "tuple[int, list[str]]":
    """Validate a classic manifest against MediaHashList_v1_1.xsd."""
    return _schema_report(mhl_file, CLASSIC_SCHEMA)


def ascmhl_schema_report(file_path: "str | Path", *, directory_file: bool = False) -> "tuple[int, list[str]]":
    """
    Validate an ASC MHL file against its bundled XSD: a generation manifest
    against ASCMHL.xsd, or (`directory_file=True`) an ascmhl_chain.xml against
    the directory schema. Schema non-compliance keeps its own code (41),
    deliberately distinct from the 11 the reference tool reuses for
    hash-mismatch.
    """
    schema = ASCMHL_DIRECTORY_SCHEMA if directory_file else ASCMHL_SCHEMA
    return _schema_report(file_path, schema)
