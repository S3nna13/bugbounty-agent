"""Reporting tests."""

from pathlib import Path

from BUGBOUNTY_AGENT.evidence.models import FindingRecord
from BUGBOUNTY_AGENT.reporting.report import render_report


def test_render_report(tmp_path: Path):
    findings = [
        FindingRecord(
            id="1",
            engagement_id="e",
            title="Test",
            description="Something longer than ten chars for critic.",
            cwe_ids=["CWE-79"],
            severity_guess="high",
            status="hypothesis",
        )
    ]
    p = tmp_path / "out.md"
    md = render_report("lab", findings, p)
    assert "Test" in md
    assert p.exists()
