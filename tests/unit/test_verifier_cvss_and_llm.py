from BUGBOUNTY_AGENT.evidence.models import FindingRecord
from BUGBOUNTY_AGENT.critic.verifier import verify_finding


def _make_finding(**kw):
    defaults = dict(
        id="f1", engagement_id="eng-1", title="SQL Injection in login",
        description="The login endpoint is vulnerable to SQL injection via the username parameter",
        cwe_ids=["CWE-89"], severity_guess="critical", status="new",
        evidence_ids=[], raw={},
    )
    defaults.update(kw)
    return FindingRecord(**defaults)


def test_critical_with_low_cvss_rejected():
    """Critical severity + CVSS 7.5 should fail (CVSS v3.1: critical >= 9.0)."""
    f = _make_finding(raw={"cvss_score": 7.5})
    result = verify_finding(f)
    assert result.passed is False
    assert "cvss_severity_mismatch" in result.reason


def test_critical_with_valid_cvss_passes():
    """Critical severity + CVSS 9.5 should pass."""
    f = _make_finding(raw={"cvss_score": 9.5})
    result = verify_finding(f)
    assert result.passed is True


def test_high_with_low_cvss_rejected():
    """High severity + CVSS 3.0 should fail (CVSS v3.1: high >= 7.0)."""
    f = _make_finding(severity_guess="high", raw={"cvss_score": 3.0})
    result = verify_finding(f)
    assert result.passed is False
    assert "cvss_severity_mismatch" in result.reason


def test_medium_with_low_cvss_rejected():
    """Medium severity + CVSS 1.0 should fail (CVSS v3.1: medium >= 4.0)."""
    f = _make_finding(severity_guess="medium", raw={"cvss_score": 1.0})
    result = verify_finding(f)
    assert result.passed is False
    assert "cvss_severity_mismatch" in result.reason


def test_low_with_any_cvss_passes():
    """Low severity + any CVSS >= 0.1 should pass."""
    f = _make_finding(severity_guess="low", raw={"cvss_score": 2.0})
    result = verify_finding(f)
    assert result.passed is True


def test_no_cvss_score_passes():
    """Finding with no CVSS score should pass (no cross-check to do)."""
    f = _make_finding(raw={})
    result = verify_finding(f)
    assert result.passed is True
