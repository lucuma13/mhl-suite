"""
The one error line every tool prints.

MhlError owns the quoting of the subject and the indentation of the hint, so
the wording rule holds wherever an error is raised from; these pin the shape
and the exit code each kind carries.
"""

from pathlib import Path

import pytest

from mhl_suite._exit_codes import ExitCode
from mhl_suite.ascmhl_generate import AscmhlGenerateError
from mhl_suite.ascmhl_history import (
    MalformedHistoryError,
    MissingManifestError,
    ModifiedManifestError,
    NoChainError,
    NoHistoryError,
    NotAscManifestError,
    UnchainedManifestError,
)
from mhl_suite.classic_seal import SealError
from mhl_suite.classic_verify import AscManifestError, MalformedManifestError, NotManifestError
from mhl_suite.errors import MhlError
from mhl_suite.refactor_report import ReportError


class TestRendering:
    def test_subject_is_quoted_by_the_type(self):
        assert str(MhlError("is not a directory", subject="/data/card")) == "'/data/card' is not a directory"

    def test_a_subjectless_error_renders_its_message_alone(self):
        assert str(MhlError("old and new path are identical")) == "old and new path are identical"

    def test_the_hint_is_indented_beneath_the_line(self):
        error = MhlError("already has an ASC MHL history", subject="/data/card", hint="Use `generate` instead.")
        assert str(error) == "'/data/card' already has an ASC MHL history\n  Use `generate` instead."

    def test_multiline_message_indents_continuation_lines_under_error_prefix(self):
        error = MhlError(
            "'a.bin' is empty and cannot be sealed\n'b.bin' is empty and cannot be sealed",
            hint="Remove any empty files.",
        )
        assert str(error) == (
            "'a.bin' is empty and cannot be sealed\n"
            "       'b.bin' is empty and cannot be sealed\n"
            "  Remove any empty files."
        )

    def test_a_path_like_subject_is_rendered_not_repr_d(self):
        assert str(MhlError("not found", subject=Path("/data/card"))) == "'/data/card' not found"


class TestExitCodes:
    def test_the_default_is_the_usage_code_argparse_uses(self):
        assert MhlError("x").code == ExitCode.USAGE == 2

    @pytest.mark.parametrize(
        ("error", "code"),
        [
            (NoHistoryError("/c"), ExitCode.NO_HISTORY),
            (NoChainError("/c/ascmhl/0001.mhl"), ExitCode.NO_CHAIN),
            (ModifiedManifestError("/c"), ExitCode.MODIFIED_MANIFEST),
            (MissingManifestError("/c"), ExitCode.MISSING_MANIFEST),
            (UnchainedManifestError("/c"), ExitCode.UNCHAINED_MANIFEST),
            (MalformedHistoryError("/c", "boom"), ExitCode.MALFORMED_XML),
            (NotAscManifestError("/c"), ExitCode.ERROR),
            (MalformedManifestError("/c", "boom"), ExitCode.MALFORMED_XML),
            (NotManifestError("/c"), ExitCode.ERROR),
            (AscManifestError("/c"), ExitCode.ERROR),
            (SealError("is not a directory", subject="/c"), ExitCode.USAGE),
            (AscmhlGenerateError("nothing to record"), ExitCode.USAGE),
            (ReportError("lists no files", subject="/r.txt"), ExitCode.USAGE),
        ],
    )
    def test_each_kind_carries_its_pinned_code(self, error, code):
        assert error.code == code
        assert isinstance(error, MhlError), "every engine error is catchable as one type"


class TestMessages:
    @pytest.mark.parametrize(
        ("error", "expected"),
        [
            (NoHistoryError("/c"), "'/c' has no ASC MHL history"),
            (NoChainError("/c/ascmhl/0001.mhl"), "'/c/ascmhl' has no chain file"),
            (ModifiedManifestError("/m"), "'/m' was modified after the chain recorded it"),
            (MissingManifestError("/m"), "'/m' is recorded in the chain but missing"),
            (UnchainedManifestError("/m"), "'/m' is not recorded in the chain"),
            (MalformedHistoryError("/m", "line 1"), "'/m' is not well-formed XML: line 1"),
            (MalformedManifestError("/m", "line 1"), "'/m' is not well-formed XML: line 1"),
            (NotManifestError("/m"), "'/m' is not an MHL manifest"),
            (AscManifestError("/m"), "'/m' is an ASC MHL manifest"),
        ],
    )
    def test_wording(self, error, expected):
        assert str(error) == expected

    def test_a_parse_reason_stays_available_apart_from_the_line(self):
        """`mhl verify` shows the parser's own text under its own headline, not the whole line."""
        assert MalformedManifestError("/m", "Start tag expected").reason == "Start tag expected"
        assert MalformedHistoryError("/m", "Start tag expected").reason == "Start tag expected"
