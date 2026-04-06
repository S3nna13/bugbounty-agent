"""Coverage tests for intel/engine.py, intel/cache.py, and tools/adapters/threat_intel.py."""
from __future__ import annotations

import json
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from BUGBOUNTY_AGENT.evidence.models import FindingRecord
from BUGBOUNTY_AGENT.intel.engine import CVEIntelEngine, _max_severity


# ==================================================================
# _max_severity helper
# ==================================================================

class TestMaxSeverity:
    def test_none_vs_high(self):
        assert _max_severity(None, "high") == "high"

    def test_low_vs_critical(self):
        assert _max_severity("low", "critical") == "critical"

    def test_critical_vs_low(self):
        assert _max_severity("critical", "low") == "critical"

    def test_same_severity(self):
        assert _max_severity("medium", "medium") == "medium"

    def test_info_vs_medium(self):
        assert _max_severity("info", "medium") == "medium"


# ==================================================================
# CVEIntelEngine.enrich_finding
# ==================================================================

def _make_finding(desc="Found CVE-2023-1234 in component", sev="medium", raw=None):
    return FindingRecord(
        id="f-1", engagement_id="eng-1", title="Test Finding",
        description=desc, cwe_ids=[], severity_guess=sev,
        status="hypothesis", evidence_ids=[], raw=raw or {},
    )


class TestCVEIntelEngine:
    def test_no_cves_in_description(self):
        engine = CVEIntelEngine()
        f = _make_finding(desc="No CVE references here")
        result = engine.enrich_finding(f)
        assert result == f  # unchanged

    def test_kev_exploited_upgrades_severity(self):
        engine = CVEIntelEngine(kev_enabled=True, epss_enabled=False, nvd_enabled=False)
        f = _make_finding(desc="Vuln CVE-2023-1234", sev="medium")
        mock_kev = MagicMock()
        mock_kev.is_exploited.return_value = True
        result = engine.enrich_finding(f, kev_catalog=mock_kev)
        assert result.severity_guess == "critical"
        assert result.raw["cve_intel"]["kev_exploited"] is True

    def test_kev_not_exploited(self):
        engine = CVEIntelEngine(kev_enabled=True, epss_enabled=False, nvd_enabled=False)
        f = _make_finding(desc="Vuln CVE-2023-1234", sev="low")
        mock_kev = MagicMock()
        mock_kev.is_exploited.return_value = False
        result = engine.enrich_finding(f, kev_catalog=mock_kev)
        assert result.severity_guess == "low"
        assert result.raw["cve_intel"]["kev_exploited"] is False

    def test_kev_exception_handled(self):
        engine = CVEIntelEngine(kev_enabled=True, epss_enabled=False, nvd_enabled=False)
        f = _make_finding(desc="Vuln CVE-2023-1234")
        result = engine.enrich_finding(f, kev_catalog=None)
        # Should not crash; uses load_kev_catalog fallback which may fail
        assert isinstance(result, FindingRecord)

    def test_epss_high_score_upgrades(self):
        engine = CVEIntelEngine(kev_enabled=False, epss_enabled=True, nvd_enabled=False,
                                 epss_threshold=0.7)
        f = _make_finding(desc="Vuln CVE-2023-5678", sev="low")
        result = engine.enrich_finding(f, epss_scores={"CVE-2023-5678": 0.85})
        assert result.severity_guess == "high"
        assert result.raw["cve_intel"]["epss_max"] == 0.85

    def test_epss_low_score_no_upgrade(self):
        engine = CVEIntelEngine(kev_enabled=False, epss_enabled=True, nvd_enabled=False)
        f = _make_finding(desc="Vuln CVE-2023-5678", sev="low")
        result = engine.enrich_finding(f, epss_scores={"CVE-2023-5678": 0.1})
        assert result.severity_guess == "low"

    def test_epss_batch_fallback(self):
        engine = CVEIntelEngine(kev_enabled=False, epss_enabled=True, nvd_enabled=False)
        f = _make_finding(desc="Vuln CVE-2023-5678")
        with patch("BUGBOUNTY_AGENT.intel.engine.get_epss_scores_batch",
                    return_value={"CVE-2023-5678": 0.3}):
            result = engine.enrich_finding(f)
        assert result.raw["cve_intel"]["epss_max"] == 0.3

    def test_nvd_critical_score(self):
        engine = CVEIntelEngine(kev_enabled=False, epss_enabled=False, nvd_enabled=True)
        f = _make_finding(desc="Vuln CVE-2023-9999", sev="medium")
        nvd_data = {"CVE-2023-9999": {"cvss_v31_score": 9.8}}
        result = engine.enrich_finding(f, nvd_data=nvd_data)
        assert result.severity_guess == "critical"

    def test_nvd_high_score(self):
        engine = CVEIntelEngine(kev_enabled=False, epss_enabled=False, nvd_enabled=True)
        f = _make_finding(desc="Vuln CVE-2023-9999", sev="low")
        nvd_data = {"CVE-2023-9999": {"cvss_v31_score": 7.5}}
        result = engine.enrich_finding(f, nvd_data=nvd_data)
        assert result.severity_guess == "high"

    def test_nvd_below_threshold(self):
        engine = CVEIntelEngine(kev_enabled=False, epss_enabled=False, nvd_enabled=True)
        f = _make_finding(desc="Vuln CVE-2023-9999", sev="low")
        nvd_data = {"CVE-2023-9999": {"cvss_v31_score": 3.0}}
        result = engine.enrich_finding(f, nvd_data=nvd_data)
        assert result.severity_guess == "low"

    def test_nvd_client_fallback(self):
        engine = CVEIntelEngine(kev_enabled=False, epss_enabled=False, nvd_enabled=True)
        f = _make_finding(desc="Vuln CVE-2023-9999")
        mock_client = MagicMock()
        mock_client.fetch_cves_batch.return_value = {"CVE-2023-9999": {"cvss_v31_score": 5.0}}
        with patch("BUGBOUNTY_AGENT.intel.engine.NVDClient", return_value=mock_client):
            result = engine.enrich_finding(f)
        assert "cve_intel" in result.raw


# ==================================================================
# CVEIntelEngine.bulk_enrich
# ==================================================================

class TestBulkEnrich:
    def test_bulk_enrich(self):
        engine = CVEIntelEngine(kev_enabled=True, epss_enabled=True, nvd_enabled=False)
        f1 = _make_finding(desc="Vuln CVE-2023-1111")
        f2 = _make_finding(desc="Vuln CVE-2023-2222")
        mock_kev = MagicMock()
        mock_kev.is_exploited.return_value = False
        with patch("BUGBOUNTY_AGENT.intel.engine.load_kev_catalog", return_value=mock_kev), \
             patch("BUGBOUNTY_AGENT.intel.engine.get_epss_scores_batch",
                    return_value={"CVE-2023-1111": 0.1, "CVE-2023-2222": 0.2}):
            results = engine.bulk_enrich([f1, f2])
        assert len(results) == 2

    def test_bulk_enrich_kev_exception(self):
        engine = CVEIntelEngine(kev_enabled=True, epss_enabled=False, nvd_enabled=False)
        f1 = _make_finding(desc="Vuln CVE-2023-1111")
        with patch("BUGBOUNTY_AGENT.intel.engine.load_kev_catalog", side_effect=Exception("fail")):
            results = engine.bulk_enrich([f1])
        assert len(results) == 1

    def test_bulk_enrich_epss_exception(self):
        engine = CVEIntelEngine(kev_enabled=False, epss_enabled=True, nvd_enabled=False)
        f1 = _make_finding(desc="Vuln CVE-2023-1111")
        with patch("BUGBOUNTY_AGENT.intel.engine.get_epss_scores_batch",
                    side_effect=Exception("fail")):
            results = engine.bulk_enrich([f1])
        assert len(results) == 1

    def test_bulk_enrich_nvd(self):
        engine = CVEIntelEngine(kev_enabled=False, epss_enabled=False, nvd_enabled=True)
        f1 = _make_finding(desc="Vuln CVE-2023-1111")
        mock_client = MagicMock()
        mock_client.fetch_cves_batch.return_value = {}
        with patch("BUGBOUNTY_AGENT.intel.engine.NVDClient", return_value=mock_client):
            results = engine.bulk_enrich([f1])
        assert len(results) == 1

    def test_bulk_enrich_nvd_exception(self):
        engine = CVEIntelEngine(kev_enabled=False, epss_enabled=False, nvd_enabled=True)
        f1 = _make_finding(desc="Vuln CVE-2023-1111")
        with patch("BUGBOUNTY_AGENT.intel.engine.NVDClient") as mock_cls:
            mock_cls.return_value.fetch_cves_batch.side_effect = Exception("fail")
            results = engine.bulk_enrich([f1])
        assert len(results) == 1


# ==================================================================
# intel/cache.py
# ==================================================================

from BUGBOUNTY_AGENT.intel.cache import _MEMORY_CACHE, get_cached, set_cached


class TestIntelCache:
    def setup_method(self):
        _MEMORY_CACHE.clear()

    def test_memory_cache_hit(self):
        set_cached("key1", {"data": 42}, ttl_seconds=60)
        result = get_cached("key1", ttl_seconds=60)
        assert result == {"data": 42}

    def test_memory_cache_miss(self):
        result = get_cached("missing", ttl_seconds=60)
        assert result is None

    def test_memory_cache_expired(self):
        _MEMORY_CACHE["old"] = (time.time() - 10, "stale")
        result = get_cached("old", ttl_seconds=60)
        assert result is None
        assert "old" not in _MEMORY_CACHE

    def test_disk_cache_hit(self, tmp_path):
        disk_path = tmp_path / "cache.json"
        disk_path.write_text(json.dumps({
            "key": "disk_key",
            "value": {"cached": True},
            "expires_at": time.time() + 3600,
        }))
        result = get_cached("disk_key", ttl_seconds=60, disk_path=disk_path)
        assert result == {"cached": True}

    def test_disk_cache_expired(self, tmp_path):
        disk_path = tmp_path / "cache.json"
        disk_path.write_text(json.dumps({
            "key": "disk_expired",
            "value": {"cached": True},
            "expires_at": time.time() - 3600,
        }))
        result = get_cached("disk_expired", ttl_seconds=60, disk_path=disk_path)
        assert result is None

    def test_disk_cache_no_envelope_key(self, tmp_path):
        disk_path = tmp_path / "cache.json"
        disk_path.write_text(json.dumps({"cached": True}))
        result = get_cached("no_meta", ttl_seconds=60, disk_path=disk_path)
        assert result is None

    def test_set_cached_with_disk(self, tmp_path):
        disk_path = tmp_path / "cache.json"
        set_cached("dk", {"val": 1}, ttl_seconds=300, disk_path=disk_path)
        assert disk_path.exists()
        envelope = json.loads(disk_path.read_text())
        assert envelope["key"] == "dk"
        assert "expires_at" in envelope
        assert "value" in envelope

    def test_set_cached_disk_write_error(self, tmp_path):
        # Point to a non-existent deeply nested path with read-only parent
        disk_path = tmp_path / "sub" / "cache.json"
        # Should not raise
        set_cached("err_key", {"val": 1}, ttl_seconds=300, disk_path=disk_path)
        # Memory cache should still be set
        assert get_cached("err_key", ttl_seconds=300) == {"val": 1}


# ==================================================================
# tools/adapters/threat_intel.py
# ==================================================================

from BUGBOUNTY_AGENT.tools.adapters.threat_intel import (
    _extract_host_from_finding,
    _is_globally_routable,
    _looks_like_ip,
    _strip_to_host,
    censys_host_search,
    enrich_finding,
    shodan_host_info,
    virustotal_domain_report,
)


class TestThreatIntelHelpers:
    def test_is_globally_routable_public(self):
        assert _is_globally_routable("8.8.8.8") is True

    def test_is_globally_routable_private(self):
        assert _is_globally_routable("192.168.1.1") is False

    def test_is_globally_routable_loopback(self):
        assert _is_globally_routable("127.0.0.1") is False

    def test_is_globally_routable_invalid(self):
        assert _is_globally_routable("not-an-ip") is False

    def test_looks_like_ip_true(self):
        assert _looks_like_ip("1.2.3.4") is True

    def test_looks_like_ip_false(self):
        assert _looks_like_ip("example.com") is False

    def test_strip_to_host_url(self):
        assert _strip_to_host("https://example.com/path") == "example.com"

    def test_strip_to_host_bare(self):
        assert _strip_to_host("example.com:8080") == "example.com"

    def test_extract_host_from_raw_matched_at(self):
        f = _make_finding(raw={"matched-at": "https://target.com/login"})
        assert _extract_host_from_finding(f) == "target.com"

    def test_extract_host_from_raw_host(self):
        f = _make_finding(raw={"host": "https://api.example.com"})
        assert _extract_host_from_finding(f) == "api.example.com"

    def test_extract_host_from_description(self):
        f = _make_finding(desc="Found issue at https://vuln.example.com/path", raw={})
        assert _extract_host_from_finding(f) == "vuln.example.com"

    def test_extract_host_empty(self):
        f = _make_finding(desc="No URLs here", raw={})
        assert _extract_host_from_finding(f) == ""


class TestShodanHostInfo:
    def test_private_ip_raises(self):
        with pytest.raises(ValueError, match="not globally routable"):
            shodan_host_info("10.0.0.1")

    def test_no_api_key(self):
        with patch.dict("os.environ", {}, clear=True):
            result = shodan_host_info("8.8.8.8")
        assert result is None

    def test_import_error(self):
        with patch.dict("os.environ", {"SHODAN_API_KEY": "key"}), \
             patch("builtins.__import__", side_effect=ImportError):
            result = shodan_host_info("8.8.8.8")
        assert result is None


class TestVirusTotalDomainReport:
    def test_no_api_key(self):
        with patch.dict("os.environ", {}, clear=True):
            result = virustotal_domain_report("example.com")
        assert result is None


class TestCensysHostSearch:
    def test_private_ip_raises(self):
        with pytest.raises(ValueError, match="not globally routable"):
            censys_host_search("192.168.1.1")

    def test_no_api_keys(self):
        with patch.dict("os.environ", {}, clear=True):
            result = censys_host_search("8.8.8.8")
        assert result is None


class TestEnrichFinding:
    def test_no_host(self):
        f = _make_finding(desc="No URLs", raw={})
        policy = MagicMock()
        result = enrich_finding(f, policy)
        assert result == f

    def test_host_not_allowed(self):
        f = _make_finding(raw={"host": "https://example.com"})
        policy = MagicMock()
        policy.allow_target_host.return_value = MagicMock(allowed=False)
        result = enrich_finding(f, policy)
        assert result == f

    def test_domain_enrichment_with_vt(self):
        f = _make_finding(raw={"host": "https://example.com"})
        policy = MagicMock()
        policy.allow_target_host.return_value = MagicMock(allowed=True)
        audit = MagicMock()
        with patch("BUGBOUNTY_AGENT.tools.adapters.threat_intel.virustotal_domain_report",
                    return_value={"malicious": 5}):
            result = enrich_finding(f, policy, audit=audit, engagement_id="eng-1")
        assert "threat_intel" in result.raw
        assert result.raw["threat_intel"]["virustotal"]["malicious"] == 5

    def test_ip_enrichment_with_shodan(self):
        f = _make_finding(raw={"host": "8.8.8.8"})
        policy = MagicMock()
        policy.allow_target_host.return_value = MagicMock(allowed=True)
        audit = MagicMock()
        with patch("BUGBOUNTY_AGENT.tools.adapters.threat_intel.shodan_host_info",
                    return_value={"ports": [80, 443]}), \
             patch("BUGBOUNTY_AGENT.tools.adapters.threat_intel.censys_host_search",
                    return_value=None):
            result = enrich_finding(f, policy, audit=audit, engagement_id="eng-1")
        assert result.raw["threat_intel"]["shodan"]["ports"] == [80, 443]

    def test_ip_enrichment_with_censys(self):
        f = _make_finding(raw={"host": "8.8.8.8"})
        policy = MagicMock()
        policy.allow_target_host.return_value = MagicMock(allowed=True)
        audit = MagicMock()
        with patch("BUGBOUNTY_AGENT.tools.adapters.threat_intel.shodan_host_info",
                    return_value=None), \
             patch("BUGBOUNTY_AGENT.tools.adapters.threat_intel.censys_host_search",
                    return_value={"services": []}):
            result = enrich_finding(f, policy, audit=audit, engagement_id="eng-1")
        assert result.raw["threat_intel"]["censys"]["services"] == []

    def test_no_audit_no_engagement(self):
        f = _make_finding(raw={"host": "https://example.com"})
        policy = MagicMock()
        policy.allow_target_host.return_value = MagicMock(allowed=True)
        with patch("BUGBOUNTY_AGENT.tools.adapters.threat_intel.virustotal_domain_report",
                    return_value=None):
            result = enrich_finding(f, policy)
        # No threat_intel key added because VT returned None
        assert "threat_intel" not in result.raw
