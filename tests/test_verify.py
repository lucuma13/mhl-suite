"""
The shared verify core (mhl_suite.verify): its semantic result model and its
renderer.

VerifyReport is the single type both dialects return; the first tests pin the
semantics of its entries (defaults, the hash-mismatch predicate), independent of
either engine. render_verify_lines is the only place [OK]/[ERROR] terminal text
is built; the render tests pin that a semantic VerifyReport reproduces the
terminal form in both quiet and verbose modes. The engine (verify_records) is
exercised through the dialect drivers in test_classic_verify /
test_ascmhl_history.
"""

from mhl_suite.verify import (
    ErrorKind,
    HashComparison,
    RenderedLine,
    Status,
    VerifyEntry,
    VerifyReport,
    render_diff_tagged,
    render_verify_lines,
    render_verify_tagged,
)


class TestVerifyEntrySemantics:
    """
    VerifyEntry is a formatting-free semantic carrier: no pre-rendered terminal
    text, flags off by default, and mismatch kinds derived from the recorded
    comparisons rather than stored labels.
    """

    def test_defaults(self):
        e = VerifyEntry(path="clip.mov", status=Status.OK)
        assert e.detail == ""
        assert e.size_only is False
        assert e.existence_only is False
        assert e.hashes == []
        assert e.error is None
        assert e.recorded_size is None
        assert e.actual_size is None

    def test_hash_mismatch_derived_from_comparisons(self):
        ok = HashComparison(tag="md5", expected="aa", computed="aa", ok=True)
        bad = HashComparison(tag="md5", expected="aa", computed="bb", ok=False)
        assert VerifyEntry(path="f", status=Status.MISMATCH, hashes=[ok, bad]).hash_mismatch is True
        assert VerifyEntry(path="f", status=Status.OK, hashes=[ok]).hash_mismatch is False


class TestRenderMismatchVerboseDetail:
    """render_verify_lines emits a mismatch entry's verbose continuation
    derived from its semantic comparison fields, and suppresses it without -v."""

    def test_mismatch_detail_line_shown_only_when_verbose(self):
        report = VerifyReport(
            entries=[
                VerifyEntry(
                    path="a.bin",
                    status=Status.MISMATCH,
                    hashes=[HashComparison(tag="md5", expected="aa", computed="bb", ok=False)],
                )
            ],
            code=11,
        )
        verbose = render_verify_lines(report, verbose=True)
        assert "[ERROR] hash mismatch: a.bin" in verbose
        assert "        (calc md5: bb | stored md5: aa)" in verbose
        # Without -v the continuation is suppressed.
        plain = render_verify_lines(report, verbose=False)
        assert "(calc" not in "\n".join(plain)


class TestRenderLines:
    """render_verify_lines reproduces the terminal text from a semantic VerifyReport."""

    def _report(self):
        return VerifyReport(
            notices=["Verified with size-only checks"],
            entries=[
                VerifyEntry(
                    path="ok.txt",
                    status=Status.OK,
                    hashes=[HashComparison(tag="xxh64", expected="a" * 16, computed="a" * 16, ok=True)],
                ),
                VerifyEntry(path="bad.txt", status=Status.MISMATCH, recorded_size=4, actual_size=9),
            ],
        )

    def test_quiet_shows_notices_and_failures_only(self):
        lines = render_verify_lines(self._report(), verbose=False)
        assert lines == ["Verified with size-only checks", "[ERROR] size mismatch: bad.txt"]

    def test_verbose_adds_ok_lines_and_detail_continuation(self):
        lines = render_verify_lines(self._report(), verbose=True)
        assert lines == [
            "Verified with size-only checks",
            f"[OK] ok.txt  xxh64: {'a' * 16}",
            "[ERROR] size mismatch: bad.txt",
            "        (calc size: 9 | stored size: 4)",
        ]

    def test_diff_lists_unknown_files_without_verbose_while_verify_counts_them(self):
        report = VerifyReport(
            entries=[
                VerifyEntry(path="ok.txt", status=Status.OK, existence_only=True),
                VerifyEntry(path="extra.txt", status=Status.NEW),
            ],
            code=21,
        )
        assert render_verify_tagged(report, verbose=False) == [
            RenderedLine("[WARNING] 1 unknown file (list with -v)", True),
        ]
        assert render_diff_tagged(report, verbose=False) == [
            RenderedLine("[WARNING] unknown file: extra.txt", True),
        ]
        assert render_diff_tagged(report, verbose=True) == [
            RenderedLine("[OK] ok.txt  (existence-only check - no hash or size stored)", False),
            RenderedLine("[WARNING] unknown file: extra.txt", True),
        ]


class TestRenderUnstoredFormat:
    """
    A requested format no file of the manifest records is one line for the
    manifest; the per-file lines stay whenever any file could be checked.
    """

    @staticmethod
    def _unstored(path, detail="xxh128"):
        return VerifyEntry(path=path, status=Status.ERROR, error=ErrorKind.HASH_NOT_STORED, detail=detail)

    def test_no_file_records_it_collapses_to_one_line(self):
        report = VerifyReport(entries=[self._unstored("a"), self._unstored("b")], code=11)
        assert render_verify_lines(report, verbose=True) == [
            "[ERROR] requested hash xxh128 not stored for any of 2 files"
        ]

    def test_a_file_that_was_hashed_keeps_the_per_file_lines(self):
        hashed = VerifyEntry(
            path="c",
            status=Status.OK,
            hashes=[HashComparison(tag="xxh128", expected="a", computed="a", ok=True)],
        )
        report = VerifyReport(entries=[self._unstored("a"), self._unstored("b"), hashed], code=11)
        assert render_verify_lines(report, verbose=False) == [
            "[ERROR] requested hash xxh128 not stored: a",
            "[ERROR] requested hash xxh128 not stored: b",
        ]

    def test_differing_missing_formats_keep_the_per_file_lines(self):
        report = VerifyReport(entries=[self._unstored("a"), self._unstored("b", "md5, xxh128")], code=11)
        assert render_verify_lines(report, verbose=False) == [
            "[ERROR] requested hash xxh128 not stored: a",
            "[ERROR] requested hashes md5, xxh128 not stored: b",
        ]
