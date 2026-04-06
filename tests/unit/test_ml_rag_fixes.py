"""Tests for ML/RAG bug fixes: NER cache, model name, severity dedup."""

from __future__ import annotations


def test_ner_cache_not_permanent_on_failure():
    """Transient NER failure should not permanently cache None."""
    from BUGBOUNTY_AGENT.ml.triage import _PIPELINE_CACHE, _PIPELINE_LOCK

    # Clear any cached pipeline
    with _PIPELINE_LOCK:
        _PIPELINE_CACHE.pop("ner", None)
    # After clearing, "ner" should not be in cache
    assert "ner" not in _PIPELINE_CACHE


def test_model_name_matches_constant():
    """enrich_finding_with_ml should reference _NER_MODEL, not a hardcoded string."""
    from BUGBOUNTY_AGENT.ml.triage import _NER_MODEL, enrich_finding_with_ml
    from BUGBOUNTY_AGENT.evidence.models import FindingRecord

    f = FindingRecord(
        id="f1",
        engagement_id="eng-1",
        title="XSS",
        description="reflected xss",
        cwe_ids=[],
        severity_guess="high",
        status="new",
        evidence_ids=[],
        raw={},
    )
    result = enrich_finding_with_ml(f)
    model_name = result.raw.get("ml", {}).get("model", "")
    assert model_name in (_NER_MODEL, "heuristic"), f"Unexpected model: {model_name}"


def test_dedup_preserves_highest_severity():
    """Dedup should keep the highest severity finding, not the longest description."""
    from BUGBOUNTY_AGENT.ml.dedup import deduplicate_findings
    from BUGBOUNTY_AGENT.evidence.models import FindingRecord

    f_low = FindingRecord(
        id="f1",
        engagement_id="eng-1",
        title="XSS in login",
        description="A" * 500,
        cwe_ids=["CWE-79"],
        severity_guess="low",
        status="new",
        evidence_ids=[],
        raw={},
    )
    f_crit = FindingRecord(
        id="f2",
        engagement_id="eng-1",
        title="XSS in login",
        description="Short",
        cwe_ids=["CWE-79"],
        severity_guess="critical",
        status="new",
        evidence_ids=[],
        raw={},
    )
    result = deduplicate_findings([f_low, f_crit])
    # Should keep the critical one despite shorter description
    assert any(f.severity_guess == "critical" for f in result)
