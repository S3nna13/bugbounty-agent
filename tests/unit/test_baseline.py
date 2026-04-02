"""Tests for baseline comparison and reporting."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from BUGBOUNTY_AGENT.reporting.baseline import (
    BaselineDiff,
    _finding_signature,
    compare_engagements,
    render_baseline_report,
)


def _make_finding(title: str, severity: str = "high", cwe_ids: list | None = None,
                  raw: dict | None = None):
    return SimpleNamespace(
        title=title,
        severity_guess=severity,
        cwe_ids=cwe_ids or [],
        raw=raw or {},
        description=f"Description for {title}",
    )


class TestFindingSignature:
    def test_same_finding_same_sig(self):
        f1 = _make_finding("XSS in /search", "high", ["CWE-79"])
        f2 = _make_finding("XSS in /search", "high", ["CWE-79"])
        assert _finding_signature(f1) == _finding_signature(f2)

    def test_different_title_different_sig(self):
        f1 = _make_finding("XSS in /search", "high")
        f2 = _make_finding("SQLi in /login", "high")
        assert _finding_signature(f1) != _finding_signature(f2)

    def test_case_insensitive_title(self):
        f1 = _make_finding("XSS in /search")
        f2 = _make_finding("xss in /search")
        assert _finding_signature(f1) == _finding_signature(f2)

    def test_different_severity_same_sig(self):
        """H30: Signature must NOT depend on severity (changes on reassessment)."""
        f1 = _make_finding("XSS", "high")
        f2 = _make_finding("XSS", "critical")
        assert _finding_signature(f1) == _finding_signature(f2)

    def test_url_in_raw_does_not_affect_sig(self):
        """H30: Signature must NOT depend on URL (changes on URL migration)."""
        f1 = _make_finding("XSS", raw={"url": "https://example.com/a"})
        f2 = _make_finding("XSS", raw={"url": "https://example.com/b"})
        assert _finding_signature(f1) == _finding_signature(f2)

    def test_handles_none_fields(self):
        f = SimpleNamespace(title=None, severity_guess=None, cwe_ids=None, raw=None)
        sig = _finding_signature(f)
        assert isinstance(sig, str) and len(sig) == 16


class TestCompareEngagements:
    def test_all_new(self):
        store = MagicMock()
        store.list_findings.side_effect = [
            [],  # base has nothing
            [_make_finding("XSS"), _make_finding("SQLi")],  # current has 2
        ]
        diff = compare_engagements(store, "base-id", "current-id")
        assert len(diff.new_findings) == 2
        assert len(diff.resolved_findings) == 0
        assert len(diff.persisting_findings) == 0

    def test_all_resolved(self):
        store = MagicMock()
        store.list_findings.side_effect = [
            [_make_finding("XSS"), _make_finding("SQLi")],  # base had 2
            [],  # current has nothing
        ]
        diff = compare_engagements(store, "base-id", "current-id")
        assert len(diff.new_findings) == 0
        assert len(diff.resolved_findings) == 2
        assert len(diff.persisting_findings) == 0

    def test_mixed(self):
        shared = _make_finding("XSS in /search", "high", ["CWE-79"])
        store = MagicMock()
        store.list_findings.side_effect = [
            [shared, _make_finding("Old bug", "low")],  # base
            [shared, _make_finding("New bug", "critical")],  # current
        ]
        diff = compare_engagements(store, "base-id", "current-id")
        assert len(diff.persisting_findings) == 1
        assert len(diff.new_findings) == 1
        assert len(diff.resolved_findings) == 1

    def test_summary_property(self):
        diff = BaselineDiff(
            new_findings=[1, 2],
            resolved_findings=[3],
            persisting_findings=[4, 5, 6],
        )
        assert diff.summary == {"new": 2, "resolved": 1, "persisting": 3}


class TestRenderBaselineReport:
    def test_empty_diff(self):
        diff = BaselineDiff()
        report = render_baseline_report(diff)
        assert "# Baseline Comparison Report" in report
        assert "**New findings**: 0" in report
        assert "## New Findings" not in report

    def test_with_new_findings(self):
        diff = BaselineDiff(new_findings=[_make_finding("XSS", "critical")])
        report = render_baseline_report(diff)
        assert "## New Findings (Regressions)" in report
        assert "[critical] XSS" in report

    def test_with_resolved_findings(self):
        diff = BaselineDiff(resolved_findings=[_make_finding("Old bug", "low")])
        report = render_baseline_report(diff)
        assert "## Resolved Findings" in report
        assert "~~[low] Old bug~~" in report

    def test_full_report(self):
        diff = BaselineDiff(
            new_findings=[_make_finding("New vuln", "high")],
            resolved_findings=[_make_finding("Fixed vuln", "medium")],
            persisting_findings=[_make_finding("Still there", "low")],
        )
        report = render_baseline_report(diff)
        assert "**New findings**: 1" in report
        assert "**Resolved findings**: 1" in report
        assert "**Persisting findings**: 1" in report
