"""Tests for threat intelligence adapters."""

from __future__ import annotations

import uuid
from pathlib import Path
from unittest.mock import patch

import pytest

from BUGBOUNTY_AGENT.evidence.models import FindingRecord
from BUGBOUNTY_AGENT.policy.engine import PolicyEngine
from BUGBOUNTY_AGENT.policy.schema import ScopeManifest
from BUGBOUNTY_AGENT.tools.adapters.threat_intel import (
    _looks_like_ip,
    _strip_to_host,
    censys_host_search,
    enrich_finding,
    shodan_host_info,
    virustotal_domain_report,
)


def _make_finding(host: str = "example.com", engagement_id: str = "eng-1") -> FindingRecord:
    return FindingRecord(
        id=str(uuid.uuid4()),
        engagement_id=engagement_id,
        title="Test finding",
        description=f"Found on {host}",
        cwe_ids=[],
        severity_guess="medium",
        status="hypothesis",
        evidence_ids=[],
        raw={"host": host},
    )


# ---------------------------------------------------------------------------
# Graceful None when API keys missing
# ---------------------------------------------------------------------------

def test_shodan_returns_none_without_key() -> None:
    with patch.dict("os.environ", {}, clear=True):
        result = shodan_host_info("1.2.3.4")
        assert result is None


def test_virustotal_returns_none_without_key() -> None:
    with patch.dict("os.environ", {}, clear=True):
        result = virustotal_domain_report("example.com")
        assert result is None


def test_censys_returns_none_without_keys() -> None:
    with patch.dict("os.environ", {}, clear=True):
        result = censys_host_search("1.2.3.4")
        assert result is None


def test_shodan_returns_none_when_not_installed() -> None:
    with patch.dict("os.environ", {"SHODAN_API_KEY": "fake"}):
        with patch.dict("sys.modules", {"shodan": None}):
            result = shodan_host_info("1.2.3.4")
            assert result is None


# ---------------------------------------------------------------------------
# Scope validation in enrich_finding
# ---------------------------------------------------------------------------

def test_enrich_finding_skips_out_of_scope_host() -> None:
    manifest = ScopeManifest(
        name="test",
        domains=["example.com"],
        allow_tools=["subfinder"],
    )
    policy = PolicyEngine(manifest)
    finding = _make_finding(host="evil.com")

    # Should NOT call shodan/censys/virustotal for out-of-scope host
    with patch("BUGBOUNTY_AGENT.tools.adapters.threat_intel.shodan_host_info") as mock_shodan:
        enriched = enrich_finding(finding, policy)
        mock_shodan.assert_not_called()

    assert "threat_intel" not in enriched.raw


def test_enrich_finding_enriches_in_scope_domain() -> None:
    manifest = ScopeManifest(
        name="test",
        domains=["example.com"],
        allow_tools=["subfinder"],
    )
    policy = PolicyEngine(manifest)
    finding = _make_finding(host="example.com")

    with patch(
        "BUGBOUNTY_AGENT.tools.adapters.threat_intel.virustotal_domain_report",
        return_value={"malicious": 0, "reputation": 5},
    ):
        enriched = enrich_finding(finding, policy)

    assert "threat_intel" in enriched.raw
    assert "virustotal" in enriched.raw["threat_intel"]


def test_enrich_finding_enriches_ip_with_shodan() -> None:
    manifest = ScopeManifest(
        name="test",
        domains=[],
        hosts=["1.2.3.4"],
        allow_tools=["subfinder"],
    )
    policy = PolicyEngine(manifest)
    finding = _make_finding(host="1.2.3.4")

    with (
        patch(
            "BUGBOUNTY_AGENT.tools.adapters.threat_intel.shodan_host_info",
            return_value={"ports": [80, 443], "vulns": []},
        ),
        patch(
            "BUGBOUNTY_AGENT.tools.adapters.threat_intel.censys_host_search",
            return_value=None,
        ),
    ):
        enriched = enrich_finding(finding, policy)

    assert "shodan" in enriched.raw.get("threat_intel", {})


# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------

def test_looks_like_ip() -> None:
    assert _looks_like_ip("1.2.3.4") is True
    assert _looks_like_ip("192.168.1.1") is True
    assert _looks_like_ip("example.com") is False
    assert _looks_like_ip("sub.example.com") is False


def test_strip_to_host() -> None:
    assert _strip_to_host("https://example.com/path") == "example.com"
    assert _strip_to_host("http://api.example.com:8080/v1") == "api.example.com"
    assert _strip_to_host("example.com") == "example.com"
