from unittest.mock import patch, MagicMock
from BUGBOUNTY_AGENT.intel.engine import CVEIntelEngine
from BUGBOUNTY_AGENT.evidence.models import FindingRecord


def _finding(severity="medium") -> FindingRecord:
    import uuid
    return FindingRecord(
        id=str(uuid.uuid4()),
        engagement_id="test-eng",
        title="Test Finding",
        description="SQL injection in login form. CVE-2021-44228",
        cwe_ids=["CWE-89"],
        severity_guess=severity,
        status="open",
        evidence_ids=[],
        raw={},
    )


def test_engine_upgrades_severity_for_kev_cve():
    engine = CVEIntelEngine(kev_enabled=True, epss_enabled=False, nvd_enabled=False)
    finding = _finding(severity="low")
    finding.description = "Vulnerable to CVE-2021-44228"

    with patch("BUGBOUNTY_AGENT.intel.engine.load_kev_catalog") as mock_kev:
        mock_kev.return_value.is_exploited.return_value = True
        enriched = engine.enrich_finding(finding)

    assert enriched.severity_guess == "critical"
    assert enriched.raw.get("cve_intel", {}).get("kev_exploited") is True


def test_engine_noop_when_no_cves_found():
    engine = CVEIntelEngine(kev_enabled=True, epss_enabled=True, nvd_enabled=False)
    finding = _finding()
    finding.description = "XSS in search parameter with no CVE"
    with patch("BUGBOUNTY_AGENT.intel.engine.load_kev_catalog") as mock_kev:
        enriched = engine.enrich_finding(finding)
    assert enriched.severity_guess == finding.severity_guess
