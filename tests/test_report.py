"""
The verification report model and renderer.

_render_report and _format_file_result are pure functions writing to a buffer,
and ManifestResult over the engines' VerifyEntries is the model they render. The
CLI run tests (test_cli_verify) only feed the renderer empty/all-OK results, so
the per-status summaries, the Details section, the Issues roll-up, and the
size-only/existence-only verdict downgrades are exercised here against
hand-built ManifestResults.
"""

import io
from pathlib import Path

from mhl_suite import __version__, report
from mhl_suite.verify import ErrorKind, HashComparison, Status, VerifyEntry


class TestManifestResultCounts:
    """
    The n_* convenience properties on ManifestResult tally file_results by
    status; verify each counts only its own status.
    """

    def test_counts_by_status(self):
        mr = report.ManifestResult(
            manifest_path=Path("m.mhl"),
            manifest_status="failed",
            file_results=[
                VerifyEntry(path="a", status=Status.OK),
                VerifyEntry(path="b", status=Status.OK),
                VerifyEntry(path="c", status=Status.MISSING),
                VerifyEntry(path="d", status=Status.MISMATCH),
                VerifyEntry(path="e", status=Status.NEW),
                VerifyEntry(path="f", status=Status.ERROR),
            ],
        )
        assert mr.n_ok == 2
        assert mr.n_missing == 1
        assert mr.n_mismatch == 1
        assert mr.n_new == 1
        assert mr.n_error == 1
        assert mr.n_files == 6

    def test_empty_results_are_all_zero(self):
        mr = report.ManifestResult(manifest_path=Path("m.mhl"), manifest_status="ok")
        assert (mr.n_ok, mr.n_missing, mr.n_mismatch, mr.n_new, mr.n_error, mr.n_files) == (0, 0, 0, 0, 0, 0)


class TestRenderReportDetails:
    """
    _render_report is a pure fn writing to a file handle. The TestRun cases only
    feed it empty/all-OK results, leaving the per-status summary appends, the
    Details section, and the manifest-error line uncovered. Here we feed it
    populated ManifestResults to exercise those branches.
    """

    def _render(self, manifest_results, exit_status):
        buf = io.StringIO()
        now = report.datetime.now()
        report.render_report(buf, Path("/src"), now, now, manifest_results, exit_status)
        return buf.getvalue()

    def test_summary_lists_each_nonzero_status(self):
        """
        A manifest with one of every failing status produces a summary line
        naming missing / mismatch / error / new counts.
        """
        mr = report.ManifestResult(
            manifest_path=Path("m.mhl"),
            manifest_status="failed",
            file_results=[
                VerifyEntry(path="ok.mxf", status=Status.OK),
                VerifyEntry(path="gone.mxf", status=Status.MISSING),
                VerifyEntry(path="bad.mxf", status=Status.MISMATCH),
                VerifyEntry(path="boom.mxf", status=Status.ERROR, error=ErrorKind.IO, detail="boom"),
                VerifyEntry(path="extra.mxf", status=Status.NEW),
            ],
        )
        out = self._render([mr], exit_status=40)

        assert "❌ FAILED" in out
        assert "1 missing" in out
        assert "1 mismatch" in out
        assert "1 error" in out
        assert "1 new or unknown" in out
        # Manifest section is rendered for a non-empty result set (singular
        # header for a single manifest).
        assert "Manifest\n" in out
        assert "📄 m.mhl" in out
        # Per-file lines come from _format_file_result.
        assert "gone.mxf" in out
        assert "extra.mxf" in out

    def test_summary_all_size_only_verdict(self):
        """
        All-size-only: the global summary is downgraded to a warning while the
        per-manifest line keeps the plain ✅ VERIFIED prefix.
        """
        mr = report.ManifestResult(
            manifest_path=Path("m.mhl"),
            manifest_status="ok",
            file_results=[
                VerifyEntry(path="a.mxf", status=Status.OK, size_only=True),
                VerifyEntry(path="b.mxf", status=Status.OK, size_only=True),
            ],
        )
        out = self._render([mr], exit_status=0)
        assert "⚠️ VERIFIED WITH WARNINGS (SIZE-ONLY CHECKS)" in out  # global summary
        assert "✅ VERIFIED (SIZE-ONLY CHECKS)" in out  # per-manifest, unchanged
        assert "PARTIAL" not in out

    def test_summary_partial_size_only_verdict(self):
        """
        Partial size-only: global downgraded to a warning, per-manifest stays
        plain.
        """
        mr = report.ManifestResult(
            manifest_path=Path("m.mhl"),
            manifest_status="ok",
            file_results=[
                VerifyEntry(path="a.mxf", status=Status.OK),
                VerifyEntry(path="b.mxf", status=Status.OK, size_only=True),
            ],
        )
        out = self._render([mr], exit_status=0)
        assert "⚠️ VERIFIED WITH WARNINGS (SOME SIZE-ONLY CHECKS)" in out  # global
        assert "✅ VERIFIED (SOME SIZE-ONLY CHECKS)" in out  # per-manifest

    def test_summary_no_size_only_is_plain_verified(self):
        """A fully hash-verified manifest keeps the plain VERIFIED verdict."""
        mr = report.ManifestResult(
            manifest_path=Path("m.mhl"),
            manifest_status="ok",
            file_results=[VerifyEntry(path="a.mxf", status=Status.OK)],
        )
        out = self._render([mr], exit_status=0)
        assert "✅ VERIFIED" in out
        assert "SIZE-ONLY" not in out

    def test_summary_existence_only_verdict_is_labelled_distinctly(self):
        """
        An existence-only entry (null, no <size>) downgrades the global verdict
        to a warning and is labelled EXISTENCE-ONLY - never SIZE-ONLY, since no
        size was checked.
        """
        mr = report.ManifestResult(
            manifest_path=Path("m.mhl"),
            manifest_status="ok",
            file_results=[
                VerifyEntry(path="a.mxf", status=Status.OK),
                VerifyEntry(path="b.mxf", status=Status.OK, existence_only=True),
            ],
        )
        out = self._render([mr], exit_status=0)
        assert "⚠️ VERIFIED WITH WARNINGS (SOME EXISTENCE-ONLY CHECKS)" in out  # global
        assert "✅ VERIFIED (SOME EXISTENCE-ONLY CHECKS)" in out  # per-manifest
        assert "SIZE-ONLY" not in out

    def test_summary_mixed_size_and_existence_only_names_both(self):
        """
        When a run mixes size-only and existence-only entries, the verdict names
        both.
        """
        mr = report.ManifestResult(
            manifest_path=Path("m.mhl"),
            manifest_status="ok",
            file_results=[
                VerifyEntry(path="a.mxf", status=Status.OK, size_only=True),
                VerifyEntry(path="b.mxf", status=Status.OK, existence_only=True),
            ],
        )
        out = self._render([mr], exit_status=0)
        assert "⚠️ VERIFIED WITH WARNINGS (SIZE-ONLY AND EXISTENCE-ONLY CHECKS)" in out

    def test_manifest_level_error_renders_error_line(self):
        """
        A manifest whose own status is 'error' prints the manifest error and
        skips per-file rendering.
        """
        mr = report.ManifestResult(
            manifest_path=Path("broken.mhl"),
            manifest_status="error",
            manifest_error="could not read manifest",
        )
        out = self._render([mr], exit_status=40)
        assert "📄 broken.mhl" in out
        assert "could not read manifest" in out

    def test_manifest_error_falls_back_to_default_text(self):
        """
        When manifest_status is 'error' but no message was attached, a generic
        label is printed instead.
        """
        mr = report.ManifestResult(
            manifest_path=Path("broken.mhl"),
            manifest_status="error",
            manifest_error="",
        )
        out = self._render([mr], exit_status=40)
        assert "manifest-level error" in out

    def test_header_carries_provenance_fields(self):
        """
        The header records tool, host, user, source, and the start/finish window
        that anchor a fixity record for archival.
        """
        out = self._render([], exit_status=0)
        for label in ("Tool:", "Host:", "User:", "Source:", "Started:", "Finished:"):
            assert label in out
        assert f"Tool:       mhl-suite {__version__}\n" in out

    def test_operator_falls_back_when_lookup_fails(self, monkeypatch):
        """
        Environments that can't resolve a username must not crash the report.
        """
        monkeypatch.setattr("getpass.getuser", lambda: (_ for _ in ()).throw(OSError()))
        out = self._render([], exit_status=0)
        assert "User:       unknown" in out

    def test_issues_section_collects_non_ok_across_manifests(self):
        """
        The Issues section surfaces every non-OK entry - including unknown/not-recorded
        warnings and manifest-level errors - pulled above the per-manifest
        Manifests section.
        """
        good = report.ManifestResult(
            manifest_path=Path("good.mhl"),
            manifest_status="ok",
            file_results=[VerifyEntry(path="ok.mxf", status=Status.OK)],
        )
        bad = report.ManifestResult(
            manifest_path=Path("bad.mhl"),
            manifest_status="failed",
            file_results=[
                VerifyEntry(path="bad.mxf", status=Status.MISMATCH),
                VerifyEntry(path="extra.mxf", status=Status.NEW),
            ],
        )
        broken = report.ManifestResult(
            manifest_path=Path("broken.mhl"),
            manifest_status="error",
            manifest_error="parse failed",
        )
        out = self._render([good, bad, broken], exit_status=40)
        issues = out.split("Issues", 1)[1].split("Manifests", 1)[0]
        assert "bad.mxf" in issues
        assert "extra.mxf" in issues  # new or unknown included
        assert "parse failed" in issues  # manifest-level error included
        assert "ok.mxf" not in issues  # clean entries stay out

    def test_issues_section_omitted_when_all_ok(self):
        """No Issues heading when every file passed."""
        mr = report.ManifestResult(
            manifest_path=Path("m.mhl"),
            manifest_status="ok",
            file_results=[VerifyEntry(path="ok.mxf", status=Status.OK)],
        )
        out = self._render([mr], exit_status=0)
        assert "Issues" not in out

    def test_per_manifest_sub_summary_line(self):
        """
        Each manifest header is followed by its own verdict line; an unknown
        file is a warning: it downgrades the verdict but flips neither the
        manifest nor the run (exit 21) to FAILED.
        """
        mr = report.ManifestResult(
            manifest_path=Path("m.mhl"),
            manifest_status="ok",
            file_results=[
                VerifyEntry(path="ok.mxf", status=Status.OK),
                VerifyEntry(path="extra.mxf", status=Status.NEW),
            ],
        )
        summary, details = self._render([mr], exit_status=21).split("Manifest\n", 1)
        assert "⚠️ VERIFIED WITH WARNINGS | 1 manifest | 2 files | 1 verified | 1 new or unknown" in summary
        assert "📄 m.mhl" in details
        assert "⚠️ VERIFIED WITH WARNINGS | 2 files | 1 verified | 1 new or unknown" in details


class TestFormatFileResult:
    """_format_file_result is a pure status→lines mapper; cover every arm."""

    def test_ok(self):
        out = "\n".join(report._format_file_result(VerifyEntry(path="f.mxf", status=Status.OK)))
        assert "✓" in out
        assert "f.mxf" in out

    def test_missing(self):
        out = "\n".join(report._format_file_result(VerifyEntry(path="f.mxf", status=Status.MISSING)))
        assert "missing" in out
        assert "f.mxf" in out

    def test_hash_mismatch_splits_label_and_parenthetical(self):
        fr = VerifyEntry(
            path="f.mxf",
            status=Status.MISMATCH,
            hashes=[HashComparison(tag="md5", expected="b", computed="a", ok=False)],
        )
        out = "\n".join(report._format_file_result(fr))
        assert "hash mismatch: f.mxf" in out
        assert "(calc md5: a | stored md5: b)" in out

    def test_size_mismatch_renders_size_parenthetical(self):
        fr = VerifyEntry(path="f.mxf", status=Status.MISMATCH, recorded_size=4170, actual_size=122)
        out = "\n".join(report._format_file_result(fr))
        assert "size mismatch: f.mxf" in out
        assert "(calc size: 122 | stored size: 4170)" in out

    def test_multi_hash_mismatch_has_no_single_parenthetical(self):
        fr = VerifyEntry(
            path="f.mxf",
            status=Status.MISMATCH,
            hashes=[
                HashComparison(tag="md5", expected="b", computed="a", ok=False),
                HashComparison(tag="sha1", expected="d", computed="c", ok=False),
            ],
        )
        out = "\n".join(report._format_file_result(fr))
        assert "hash mismatch: f.mxf" in out
        assert "\n" not in out  # no single parenthetical second line

    def test_new(self):
        out = "\n".join(report._format_file_result(VerifyEntry(path="f.mxf", status=Status.NEW)))
        assert "new or unknown" in out
        assert "f.mxf" in out

    def test_io_error_names_kind_and_os_text(self):
        fr = VerifyEntry(path="f.mxf", status=Status.ERROR, error=ErrorKind.IO, detail="boom")
        out = "\n".join(report._format_file_result(fr))
        assert "error" in out
        assert "f.mxf" in out
        assert "(cannot verify: boom)" in out

    def test_error_reason_comes_from_kind(self):
        fr = VerifyEntry(path="f.mxf", status=Status.ERROR, error=ErrorKind.TRAVERSAL)
        out = "\n".join(report._format_file_result(fr))
        assert "error" in out
        assert "f.mxf" in out
        assert "(blocked traversal attempt)" in out
