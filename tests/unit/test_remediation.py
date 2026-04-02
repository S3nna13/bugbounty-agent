"""Tests for remediation guidance module."""
from unittest.mock import MagicMock, patch

from BUGBOUNTY_AGENT.reporting.remediation import (
    CWE_REMEDIATION_MAP,
    generate_remediation,
    enrich_findings_with_remediation,
)


def _make_finding(**kwargs):
    """Create a minimal mock finding."""
    finding = MagicMock()
    finding.title = kwargs.get("title", "Test XSS Vulnerability")
    finding.description = kwargs.get("description", "Reflected XSS in search param")
    finding.cwe_ids = kwargs.get("cwe_ids", ["CWE-79"])
    finding.severity_guess = kwargs.get("severity_guess", "high")
    finding.raw = kwargs.get("raw", {})
    return finding


def test_generate_remediation_static_fallback():
    finding = _make_finding(cwe_ids=["CWE-89"])
    result = generate_remediation(finding)
    assert "parameterized" in result.lower()


def test_generate_remediation_xss():
    finding = _make_finding(cwe_ids=["CWE-79"])
    result = generate_remediation(finding)
    assert "Content-Security-Policy" in result


def test_generate_remediation_unknown_cwe():
    finding = _make_finding(cwe_ids=["CWE-99999"])
    result = generate_remediation(finding)
    assert "Review the finding details" in result


def test_generate_remediation_no_cwe():
    finding = _make_finding(cwe_ids=[])
    result = generate_remediation(finding)
    assert "Review the finding details" in result


def test_generate_remediation_llm_success():
    router = MagicMock()
    router.complete.return_value = "1. Apply input validation\n2. Use WAF"
    finding = _make_finding()
    result = generate_remediation(finding, model_router=router)
    assert "input validation" in result
    router.complete.assert_called_once()


def test_generate_remediation_llm_failure_falls_back():
    router = MagicMock()
    router.complete.side_effect = Exception("LLM unavailable")
    finding = _make_finding(cwe_ids=["CWE-79"])
    result = generate_remediation(finding, model_router=router)
    # Should fall back to static map
    assert "Content-Security-Policy" in result


def test_enrich_findings_with_remediation():
    findings = [_make_finding(cwe_ids=["CWE-89"]), _make_finding(cwe_ids=["CWE-22"])]
    result = enrich_findings_with_remediation(findings)
    assert len(result) == 2
    assert "remediation" in result[0].raw
    assert "remediation" in result[1].raw
    assert "parameterized" in result[0].raw["remediation"].lower()
    assert "file path" in result[1].raw["remediation"].lower()


def test_enrich_findings_initializes_raw():
    finding = _make_finding(raw=None)
    finding.raw = None
    enrich_findings_with_remediation([finding])
    assert finding.raw is not None
    assert "remediation" in finding.raw


def test_cwe_map_has_entries():
    assert len(CWE_REMEDIATION_MAP) >= 10
    assert "CWE-79" in CWE_REMEDIATION_MAP
    assert "CWE-89" in CWE_REMEDIATION_MAP
