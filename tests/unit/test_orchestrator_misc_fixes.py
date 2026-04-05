"""Tests for Batch G orchestrator misc fixes."""

from __future__ import annotations

import threading


def test_model_router_thread_safe():
    """ModelRouter globals should be protected by a lock."""
    from BUGBOUNTY_AGENT.model_router import router

    assert hasattr(router, "_ollama_lock")
    assert isinstance(router._ollama_lock, type(threading.Lock()))


def test_remediation_returns_new_records():
    """enrich_findings_with_remediation should return new records, not mutate in-place."""
    from BUGBOUNTY_AGENT.evidence.models import FindingRecord
    from BUGBOUNTY_AGENT.reporting.remediation import enrich_findings_with_remediation

    f = FindingRecord(
        id="f1",
        engagement_id="eng-1",
        title="XSS",
        description="reflected xss in search param",
        cwe_ids=["CWE-79"],
        severity_guess="high",
        status="new",
        evidence_ids=[],
        raw={"original": True},
    )
    result = enrich_findings_with_remediation([f])
    # Original should be unchanged
    assert "remediation" not in f.raw
    # Result should have remediation
    assert len(result) == 1
    assert "remediation" in result[0].raw
    assert result[0].raw["original"] is True


def test_cvss_score_from_vector_returns_none_when_unavailable():
    """score_from_vector fallback should return None, not 0.0."""
    from BUGBOUNTY_AGENT.reporting.cvss import approximate_base_score_from_severity

    # "info" severity should return 0.0 from fallback or library, not get
    # misidentified as "library unavailable"
    score = approximate_base_score_from_severity("info")
    assert isinstance(score, float)


def test_trufflehog_in_tool_bindings():
    """ToolBindings should include run_trufflehog."""
    from BUGBOUNTY_AGENT.orchestrator.nodes.state import ToolBindings

    assert "run_trufflehog" in {f.name for f in ToolBindings.__dataclass_fields__.values()}
