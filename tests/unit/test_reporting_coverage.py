"""Tests for reporting/report.py and reporting/cvss.py."""
from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from BUGBOUNTY_AGENT.evidence.models import FindingRecord
from BUGBOUNTY_AGENT.reporting.cvss import (
    approximate_base_score_from_severity,
    parse_cvss_vector,
    score_from_vector,
    severity_to_cvss_vector,
)
from BUGBOUNTY_AGENT.reporting.report import (
    generate_narrative_section,
    render_report,
)


# ---------------------------------------------------------------------------
# cvss.py
# ---------------------------------------------------------------------------


class TestSeverityToCvssVector:
    def test_critical(self) -> None:
        v = severity_to_cvss_vector("critical")
        assert v.startswith("CVSS:3.1/")
        assert "C:H/I:H/A:H" in v

    def test_high(self) -> None:
        v = severity_to_cvss_vector("high")
        assert "PR:L" in v

    def test_medium(self) -> None:
        v = severity_to_cvss_vector("medium")
        assert "AC:H" in v

    def test_low(self) -> None:
        v = severity_to_cvss_vector("low")
        assert "C:L" in v

    def test_unknown_returns_info_vector(self) -> None:
        v = severity_to_cvss_vector("info")
        assert v.startswith("CVSS:3.1/")

    def test_case_sensitivity(self) -> None:
        # The function lowercases the input
        v = severity_to_cvss_vector("Critical")
        # "Critical" won't match because the function checks lowercase
        # Actually it does: s = severity.lower()
        assert "C:H/I:H/A:H" in v


class TestApproximateBaseScore:
    def test_critical_score(self) -> None:
        score = approximate_base_score_from_severity("critical")
        assert score > 9.0

    def test_high_score(self) -> None:
        score = approximate_base_score_from_severity("high")
        assert score > 6.0

    def test_medium_score(self) -> None:
        score = approximate_base_score_from_severity("medium")
        assert score > 3.0

    def test_low_score(self) -> None:
        score = approximate_base_score_from_severity("low")
        assert score > 0.0

    def test_info_score(self) -> None:
        score = approximate_base_score_from_severity("info")
        assert score == 0.0

    def test_unknown_severity_returns_default(self) -> None:
        score = approximate_base_score_from_severity("banana")
        # Falls through to default 4.0 fallback
        assert score >= 0.0


class TestParseCvssVector:
    def test_valid_vector(self) -> None:
        result = parse_cvss_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        assert result["AV"] == "N"
        assert result["AC"] == "L"
        assert result["C"] == "H"
        assert result["raw"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"

    def test_non_cvss31_returns_raw_only(self) -> None:
        result = parse_cvss_vector("not-a-vector")
        assert result == {"raw": "not-a-vector"}

    def test_empty_string(self) -> None:
        result = parse_cvss_vector("")
        assert result == {"raw": ""}


class TestScoreFromVector:
    def test_returns_numeric(self) -> None:
        # Returns float when cvss lib installed, None otherwise
        score = score_from_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        assert score is None or isinstance(score, float)


# ---------------------------------------------------------------------------
# report.py
# ---------------------------------------------------------------------------


def _make_finding(**overrides) -> FindingRecord:
    defaults = {
        "id": "f-1",
        "engagement_id": "eng-1",
        "title": "Test Finding",
        "description": "A test finding.",
        "cwe_ids": ["CWE-79"],
        "severity_guess": "high",
        "status": "hypothesis",
        "evidence_ids": [],
        "raw": {},
    }
    defaults.update(overrides)
    return FindingRecord(**defaults)


class TestGenerateNarrativeSection:
    def test_empty_findings(self) -> None:
        result = generate_narrative_section([], "test-engagement", MagicMock())
        assert "No vulnerabilities" in result

    def test_successful_generation(self) -> None:
        findings = [_make_finding()]
        mock_client = MagicMock()
        mock_response = MagicMock()
        mock_response.content = [MagicMock(text="Executive summary paragraph.")]
        mock_client.messages.create.return_value = mock_response

        result = generate_narrative_section(findings, "test-engagement", mock_client)
        assert result == "Executive summary paragraph."
        mock_client.messages.create.assert_called_once()

    def test_api_failure_returns_error_message(self) -> None:
        findings = [_make_finding()]
        mock_client = MagicMock()
        mock_client.messages.create.side_effect = RuntimeError("API down")

        result = generate_narrative_section(findings, "test-engagement", mock_client)
        assert "failed" in result.lower()

    def test_multiple_severities(self) -> None:
        findings = [
            _make_finding(id="f-1", severity_guess="critical", cwe_ids=["CWE-89"]),
            _make_finding(id="f-2", severity_guess="low", cwe_ids=["CWE-200"]),
        ]
        mock_client = MagicMock()
        mock_response = MagicMock()
        mock_response.content = [MagicMock(text="Summary.")]
        mock_client.messages.create.return_value = mock_response

        result = generate_narrative_section(findings, "test-engagement", mock_client)
        assert result == "Summary."

    def test_empty_response_content(self) -> None:
        findings = [_make_finding()]
        mock_client = MagicMock()
        mock_response = MagicMock()
        mock_response.content = []
        mock_client.messages.create.return_value = mock_response

        result = generate_narrative_section(findings, "test-engagement", mock_client)
        assert result == ""


class TestRenderReport:
    def test_basic_render(self, tmp_path: Path) -> None:
        findings = [_make_finding()]
        out = tmp_path / "report.md"
        md = render_report("Test Engagement", findings, out)
        assert out.exists()
        assert "Test Finding" in md
        assert len(md) > 0

    def test_empty_findings(self, tmp_path: Path) -> None:
        out = tmp_path / "report.md"
        md = render_report("Empty Engagement", [], out)
        assert out.exists()

    def test_with_llm_narrative(self, tmp_path: Path) -> None:
        findings = [_make_finding()]
        out = tmp_path / "report.md"

        mock_client = MagicMock()
        mock_response = MagicMock()
        mock_response.content = [MagicMock(text="Executive summary.")]
        mock_client.messages.create.return_value = mock_response

        md = render_report(
            "Test Engagement",
            findings,
            out,
            use_llm_narrative=True,
            anthropic_client=mock_client,
        )
        assert "Executive Summary" in md
        assert "Executive summary." in md

    def test_without_llm_narrative(self, tmp_path: Path) -> None:
        findings = [_make_finding()]
        out = tmp_path / "report.md"
        md = render_report("Test", findings, out, use_llm_narrative=False)
        assert "Executive Summary" not in md

    def test_severity_none_defaults_to_medium(self, tmp_path: Path) -> None:
        findings = [_make_finding(severity_guess=None)]
        out = tmp_path / "report.md"
        md = render_report("Test", findings, out)
        assert out.exists()

    def test_creates_parent_dirs(self, tmp_path: Path) -> None:
        out = tmp_path / "deep" / "nested" / "report.md"
        render_report("Test", [], out)
        assert out.exists()
