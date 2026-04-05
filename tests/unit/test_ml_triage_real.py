"""Tests for the upgraded ml/triage.py."""

from __future__ import annotations

import uuid
from unittest.mock import patch

import pytest

from BUGBOUNTY_AGENT.evidence.models import FindingRecord
from BUGBOUNTY_AGENT.ml.triage import (
    _heuristic_extract_entities,
    _heuristic_score,
    enrich_finding_with_ml,
    extract_security_entities,
    score_snippet_local,
    triage_available,
)


def _make_finding(desc: str = "test vulnerability") -> FindingRecord:
    return FindingRecord(
        id=str(uuid.uuid4()),
        engagement_id="eng-1",
        title="Test Finding",
        description=desc,
        cwe_ids=[],
        severity_guess="medium",
        status="hypothesis",
        evidence_ids=[],
        raw={},
    )


# ---------------------------------------------------------------------------
# Heuristic score ranges
# ---------------------------------------------------------------------------

def test_heuristic_score_high_risk() -> None:
    score = _heuristic_score("This is a sql injection vulnerability in the login form")
    # Continuous scoring: "sql injection" (0.9) -> 0.9/3.0 = 0.3
    assert 0.2 < score < 0.5


def test_heuristic_score_medium_risk() -> None:
    score = _heuristic_score("Information disclosure via verbose error messages")
    # Continuous scoring: "information disclosure" (0.4) -> 0.4/3.0 ≈ 0.133
    assert 0.1 < score < 0.3


def test_heuristic_score_low_risk() -> None:
    score = _heuristic_score("The server responded with HTTP 200 OK")
    # No weighted keywords match -> 0.0
    assert score == 0.0


def test_heuristic_score_xss() -> None:
    score = _heuristic_score("Reflected xss in the search parameter")
    # Continuous scoring: "xss" (0.7) -> 0.7/3.0 ≈ 0.233
    assert 0.2 < score < 0.4


def test_heuristic_score_rce() -> None:
    score = _heuristic_score("Remote code execution via deserialization")
    # Continuous scoring: "remote code execution" (1.0) + "deserialization" (0.9) -> 1.9/3.0 ≈ 0.633
    assert 0.5 < score < 0.8


# ---------------------------------------------------------------------------
# score_snippet_local
# ---------------------------------------------------------------------------

def test_score_snippet_none_for_empty() -> None:
    assert score_snippet_local("") is None
    assert score_snippet_local("   ") is None


def test_score_snippet_returns_float() -> None:
    result = score_snippet_local("SQL injection in login form")
    assert result is not None
    assert 0.0 <= result <= 1.0


# ---------------------------------------------------------------------------
# extract_security_entities — NER returns empty dict when transformers missing
# ---------------------------------------------------------------------------

def test_extract_entities_returns_empty_without_transformers() -> None:
    with patch("BUGBOUNTY_AGENT.ml.triage.triage_available", return_value=False):
        with patch("BUGBOUNTY_AGENT.ml.triage._get_ner_pipeline", return_value=None):
            result = extract_security_entities("CVE-2024-1234 SQL injection vulnerability")
            # Should fall back to heuristic extraction
            assert isinstance(result, dict)


def test_extract_entities_empty_input() -> None:
    result = extract_security_entities("")
    assert result == {}


def test_heuristic_extract_entities_finds_cve() -> None:
    result = _heuristic_extract_entities("Found CVE-2024-12345 in Apache HTTPD")
    assert "CVE-2024-12345" in result.get("CVE", [])


def test_heuristic_extract_entities_finds_cwe() -> None:
    result = _heuristic_extract_entities("This is CWE-79 (XSS) vulnerability")
    assert "CWE-79" in result.get("CWE", [])


def test_heuristic_extract_entities_finds_vuln_keyword() -> None:
    result = _heuristic_extract_entities("SQL injection found in the login endpoint")
    assert len(result.get("VULN", [])) > 0


# ---------------------------------------------------------------------------
# enrich_finding_with_ml
# ---------------------------------------------------------------------------

def test_enrich_finding_adds_ml_key() -> None:
    finding = _make_finding("SQL injection vulnerability in login form")
    enriched = enrich_finding_with_ml(finding)
    assert "ml" in enriched.raw
    assert "entities" in enriched.raw["ml"]
    assert "entity_density" in enriched.raw["ml"]


def test_enrich_finding_preserves_original() -> None:
    finding = _make_finding("XSS in search field")
    original_id = finding.id
    enriched = enrich_finding_with_ml(finding)
    assert enriched.id == original_id
    # Original should be unchanged (finding is immutable-like)
    assert "ml" not in finding.raw


def test_enrich_finding_merges_cwe_ids() -> None:
    finding = _make_finding("CWE-89 SQL injection vulnerability")
    finding = FindingRecord(
        id=finding.id,
        engagement_id=finding.engagement_id,
        title=finding.title,
        description=finding.description,
        cwe_ids=["CWE-20"],  # pre-existing CWE
        severity_guess=finding.severity_guess,
        status=finding.status,
        evidence_ids=finding.evidence_ids,
        raw=finding.raw,
    )
    enriched = enrich_finding_with_ml(finding)
    # Should have both the original and any NER-extracted CWEs
    assert "CWE-20" in enriched.cwe_ids
