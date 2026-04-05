from pathlib import Path

from BUGBOUNTY_AGENT.evidence.models import FindingRecord
from BUGBOUNTY_AGENT.reporting.report import render_report


def test_angle_brackets_not_double_escaped(tmp_path):
    """HTML entities should appear once, not double-escaped."""
    finding = FindingRecord(
        id="f1",
        engagement_id="eng-1",
        title="Reflected XSS via <script>",
        description="The <script> tag is reflected in the response body",
        cwe_ids=["CWE-79"],
        severity_guess="high",
        status="new",
        evidence_ids=[],
        raw={},
    )
    out = tmp_path / "report.md"
    md = render_report("Test Engagement", [finding], out)
    assert "&amp;lt;" not in md, f"Double-escaped found in output: {md[:500]}"
    assert "&amp;gt;" not in md, f"Double-escaped found in output: {md[:500]}"


def test_ampersand_not_double_escaped(tmp_path):
    """Ampersands should be escaped once, not double-escaped."""
    finding = FindingRecord(
        id="f2",
        engagement_id="eng-1",
        title="CSRF on /api?a=1&b=2",
        description="The URL /api?a=1&b=2 is vulnerable to CSRF",
        cwe_ids=["CWE-352"],
        severity_guess="medium",
        status="new",
        evidence_ids=[],
        raw={},
    )
    out = tmp_path / "report.md"
    md = render_report("Test", [finding], out)
    assert "&amp;amp;" not in md, f"Double-escaped ampersand found"
