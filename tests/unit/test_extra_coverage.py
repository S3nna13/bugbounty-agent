"""Extra coverage tests for modules that are still below the 70% threshold.

Covers: export/sarif_bundle, intel/cache, intel/engine, critic/verifier,
        model_router/ollama, logging, agents/pool, threat_intel.
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from BUGBOUNTY_AGENT.evidence.models import FindingRecord


def _finding(**overrides) -> FindingRecord:
    defaults = dict(
        id="f-1", engagement_id="eng-1", title="XSS in login",
        description="Reflected XSS via q parameter",
        cwe_ids=["CWE-79"], severity_guess="high", status="hypothesis",
        evidence_ids=[], raw={},
    )
    defaults.update(overrides)
    return FindingRecord(**defaults)


# ---------------------------------------------------------------------------
# export/sarif_bundle.py  (was 0%)
# ---------------------------------------------------------------------------

from BUGBOUNTY_AGENT.export.sarif_bundle import (
    _build_rules,
    _finding_to_sarif_result,
    export_sarif_bundle,
)


class TestBuildRules:
    def test_builds_rules_from_findings(self) -> None:
        findings = [_finding(), _finding(id="f-2", title="SQLi")]
        rules = _build_rules(findings)
        assert len(rules) == 2
        assert rules[0]["shortDescription"]["text"] == "XSS in login"

    def test_deduplicates_by_rule_id(self) -> None:
        f = _finding()
        rules = _build_rules([f, f])
        assert len(rules) == 1

    def test_uses_raw_rule_id(self) -> None:
        f = _finding(raw={"rule_id": "custom-rule-1"})
        rules = _build_rules([f])
        assert rules[0]["id"] == "custom-rule-1"

    def test_cwe_tags(self) -> None:
        f = _finding(cwe_ids=["CWE-79", "CWE-80"])
        rules = _build_rules([f])
        assert rules[0]["properties"]["tags"] == ["CWE-79", "CWE-80"]

    def test_no_cwe_no_properties(self) -> None:
        f = _finding(cwe_ids=[])
        rules = _build_rules([f])
        assert "properties" not in rules[0]


class TestFindingToSarifResult:
    def test_critical_maps_to_error(self) -> None:
        f = _finding(severity_guess="critical")
        r = _finding_to_sarif_result(f)
        assert r["level"] == "error"

    def test_medium_maps_to_warning(self) -> None:
        f = _finding(severity_guess="medium")
        r = _finding_to_sarif_result(f)
        assert r["level"] == "warning"

    def test_low_maps_to_note(self) -> None:
        f = _finding(severity_guess="low")
        r = _finding_to_sarif_result(f)
        assert r["level"] == "note"

    def test_unknown_severity_defaults_warning(self) -> None:
        f = _finding(severity_guess="banana")
        r = _finding_to_sarif_result(f)
        assert r["level"] == "warning"

    def test_with_locations(self) -> None:
        f = _finding(raw={"locations": [{"file": "app.py"}]})
        r = _finding_to_sarif_result(f)
        assert r["locations"] == [{"file": "app.py"}]

    def test_cwe_properties(self) -> None:
        f = _finding(cwe_ids=["CWE-89"])
        r = _finding_to_sarif_result(f)
        assert r["properties"]["cwe"] == ["CWE-89"]


class TestExportSarifBundle:
    def test_creates_file(self, tmp_path: Path) -> None:
        out = tmp_path / "output.sarif"
        result = export_sarif_bundle([_finding()], out)
        assert result == out
        assert out.exists()
        data = json.loads(out.read_text())
        assert data["version"] == "2.1.0"
        assert len(data["runs"][0]["results"]) == 1

    def test_creates_parent_dirs(self, tmp_path: Path) -> None:
        out = tmp_path / "deep" / "dir" / "output.sarif"
        export_sarif_bundle([], out)
        assert out.exists()

    def test_empty_findings(self, tmp_path: Path) -> None:
        out = tmp_path / "empty.sarif"
        export_sarif_bundle([], out)
        data = json.loads(out.read_text())
        assert data["runs"][0]["results"] == []


# ---------------------------------------------------------------------------
# intel/cache.py  (was 26%)
# ---------------------------------------------------------------------------

from BUGBOUNTY_AGENT.intel.cache import get_cached, set_cached, _MEMORY_CACHE


class TestIntelCache:
    def setup_method(self) -> None:
        _MEMORY_CACHE.clear()

    def test_set_and_get_memory(self) -> None:
        set_cached("test_key", {"data": 1}, ttl_seconds=60.0)
        result = get_cached("test_key", ttl_seconds=60.0)
        assert result == {"data": 1}

    def test_expired_memory_cache(self) -> None:
        _MEMORY_CACHE["expired"] = (time.monotonic() - 10, "old")
        result = get_cached("expired", ttl_seconds=60.0)
        assert result is None

    def test_disk_cache_write_and_read(self, tmp_path: Path) -> None:
        disk = tmp_path / "cache.json"
        set_cached("disk_key", [1, 2, 3], ttl_seconds=300.0, disk_path=disk)
        assert disk.exists()
        meta = disk.with_suffix(".cache_meta.json")
        assert meta.exists()

        # Clear memory, read from disk
        _MEMORY_CACHE.clear()
        result = get_cached("disk_key", ttl_seconds=300.0, disk_path=disk)
        assert result == [1, 2, 3]

    def test_disk_cache_expired(self, tmp_path: Path) -> None:
        disk = tmp_path / "cache.json"
        disk.write_text(json.dumps("value"))
        meta = disk.with_suffix(".cache_meta.json")
        meta.write_text(json.dumps({"expires_at": time.time() - 100}))

        result = get_cached("old_disk", ttl_seconds=60.0, disk_path=disk)
        assert result is None

    def test_missing_key(self) -> None:
        result = get_cached("nonexistent", ttl_seconds=60.0)
        assert result is None

    def test_disk_cache_corrupted(self, tmp_path: Path) -> None:
        disk = tmp_path / "cache.json"
        disk.write_text("not valid json")
        meta = disk.with_suffix(".cache_meta.json")
        meta.write_text("also not json")

        result = get_cached("corrupt", ttl_seconds=60.0, disk_path=disk)
        assert result is None


# ---------------------------------------------------------------------------
# intel/engine.py  (was 40%)
# ---------------------------------------------------------------------------

from BUGBOUNTY_AGENT.intel.engine import CVEIntelEngine, _max_severity


class TestMaxSeverity:
    def test_upgrades(self) -> None:
        assert _max_severity("low", "high") == "high"

    def test_no_downgrade(self) -> None:
        assert _max_severity("critical", "low") == "critical"

    def test_none_input(self) -> None:
        assert _max_severity(None, "medium") == "medium"


class TestCVEIntelEngine:
    def test_no_cves_returns_unchanged(self) -> None:
        engine = CVEIntelEngine(kev_enabled=False, epss_enabled=False, nvd_enabled=False)
        f = _finding(description="No CVE references here")
        result = engine.enrich_finding(f)
        assert result.raw == f.raw

    def test_kev_enrichment(self) -> None:
        engine = CVEIntelEngine(kev_enabled=True, epss_enabled=False, nvd_enabled=False)
        f = _finding(description="Found CVE-2024-1234 in the service")

        mock_kev = MagicMock()
        mock_kev.is_exploited.return_value = True

        result = engine.enrich_finding(f, kev_catalog=mock_kev)
        assert result.raw["cve_intel"]["kev_exploited"] is True
        assert result.severity_guess == "critical"

    def test_epss_enrichment_with_scores(self) -> None:
        engine = CVEIntelEngine(kev_enabled=False, epss_enabled=True, nvd_enabled=False,
                                epss_threshold=0.5)
        f = _finding(description="CVE-2024-5678 is present")

        result = engine.enrich_finding(f, epss_scores={"CVE-2024-5678": 0.9})
        assert result.raw["cve_intel"]["epss_max"] == 0.9
        assert result.severity_guess == "high"

    def test_epss_below_threshold(self) -> None:
        engine = CVEIntelEngine(kev_enabled=False, epss_enabled=True, nvd_enabled=False,
                                epss_threshold=0.7)
        f = _finding(description="CVE-2024-5678 is present", severity_guess="medium")

        result = engine.enrich_finding(f, epss_scores={"CVE-2024-5678": 0.3})
        assert result.severity_guess == "medium"

    def test_nvd_enrichment(self) -> None:
        engine = CVEIntelEngine(kev_enabled=False, epss_enabled=False, nvd_enabled=True)
        f = _finding(description="CVE-2024-9999 found")
        nvd_data = {"CVE-2024-9999": {"cvss_v31_score": 9.5}}

        result = engine.enrich_finding(f, nvd_data=nvd_data)
        assert result.severity_guess == "critical"

    def test_nvd_high_score(self) -> None:
        engine = CVEIntelEngine(kev_enabled=False, epss_enabled=False, nvd_enabled=True)
        f = _finding(description="CVE-2024-1111 found", severity_guess="medium")
        nvd_data = {"CVE-2024-1111": {"cvss_v31_score": 7.5}}

        result = engine.enrich_finding(f, nvd_data=nvd_data)
        assert result.severity_guess == "high"

    def test_bulk_enrich(self) -> None:
        engine = CVEIntelEngine(kev_enabled=False, epss_enabled=False, nvd_enabled=False)
        findings = [
            _finding(id="f-1", description="CVE-2024-1234"),
            _finding(id="f-2", description="No CVE here"),
        ]
        results = engine.bulk_enrich(findings)
        assert len(results) == 2

    @patch("BUGBOUNTY_AGENT.intel.engine.load_kev_catalog")
    @patch("BUGBOUNTY_AGENT.intel.engine.get_epss_scores_batch")
    def test_bulk_enrich_with_kev_and_epss(self, mock_epss: MagicMock, mock_kev: MagicMock) -> None:
        mock_kev_catalog = MagicMock()
        mock_kev_catalog.is_exploited.return_value = False
        mock_kev.return_value = mock_kev_catalog
        mock_epss.return_value = {"CVE-2024-1234": 0.1}

        engine = CVEIntelEngine(kev_enabled=True, epss_enabled=True, nvd_enabled=False)
        findings = [_finding(description="CVE-2024-1234")]
        results = engine.bulk_enrich(findings)
        assert len(results) == 1

    @patch("BUGBOUNTY_AGENT.intel.engine.load_kev_catalog", side_effect=RuntimeError("fail"))
    def test_bulk_enrich_kev_load_failure(self, mock_kev: MagicMock) -> None:
        engine = CVEIntelEngine(kev_enabled=True, epss_enabled=False, nvd_enabled=False)
        results = engine.bulk_enrich([_finding(description="CVE-2024-1234")])
        assert len(results) == 1


# ---------------------------------------------------------------------------
# critic/verifier.py  (was 34%)
# ---------------------------------------------------------------------------

from BUGBOUNTY_AGENT.critic.verifier import verify_finding, verify_all, VerificationResult


class TestVerifyFinding:
    def test_empty_title_fails(self) -> None:
        f = _finding(title="")
        r = verify_finding(f)
        assert not r.passed
        assert r.reason == "empty_title"

    def test_short_description_fails(self) -> None:
        f = _finding(description="short")
        r = verify_finding(f)
        assert not r.passed
        assert r.reason == "description_too_short"

    def test_invalid_severity_fails(self) -> None:
        f = _finding(severity_guess="super_bad")
        r = verify_finding(f)
        assert not r.passed
        assert "invalid_severity" in r.reason

    def test_generic_title_fails(self) -> None:
        f = _finding(title="vulnerability")
        r = verify_finding(f)
        assert not r.passed
        assert "generic_title" in r.reason

    def test_cvss_mismatch_critical(self) -> None:
        f = _finding(severity_guess="critical", raw={"cvss_score": "3.0"})
        r = verify_finding(f)
        assert not r.passed
        assert "cvss_severity_mismatch" in r.reason

    def test_cvss_mismatch_high(self) -> None:
        f = _finding(severity_guess="high", raw={"cvss_score": "2.0"})
        r = verify_finding(f)
        assert not r.passed
        assert "cvss_severity_mismatch" in r.reason

    def test_non_numeric_cvss_ignored(self) -> None:
        f = _finding(severity_guess="high", raw={"cvss_score": "unknown"})
        r = verify_finding(f)
        assert r.passed

    def test_valid_finding_passes(self) -> None:
        f = _finding()
        r = verify_finding(f)
        assert r.passed
        assert r.confidence == 0.7

    def test_llm_low_confidence_fails(self) -> None:
        f = _finding()
        mock_router = MagicMock()
        mock_router.complete.return_value = "15"
        r = verify_finding(f, model_router=mock_router)
        assert not r.passed
        assert "llm_low_confidence" in r.reason

    def test_llm_high_confidence_passes(self) -> None:
        f = _finding()
        mock_router = MagicMock()
        mock_router.complete.return_value = "85"
        r = verify_finding(f, model_router=mock_router)
        assert r.passed
        assert r.confidence == 0.85

    def test_llm_error_graceful(self) -> None:
        f = _finding()
        mock_router = MagicMock()
        mock_router.complete.side_effect = RuntimeError("LLM down")
        r = verify_finding(f, model_router=mock_router)
        assert r.passed  # Falls through to ok


class TestVerifyAll:
    def test_returns_tuples(self) -> None:
        findings = [_finding(), _finding(id="f-2", title="")]
        results = verify_all(findings)
        assert len(results) == 2
        assert results[0][1] is True  # first passes
        assert results[1][1] is False  # second fails (empty title)


# ---------------------------------------------------------------------------
# model_router/ollama.py  (was 30%)
# ---------------------------------------------------------------------------

from BUGBOUNTY_AGENT.model_router.ollama import OllamaClient


class TestOllamaClient:
    def test_init_defaults(self) -> None:
        c = OllamaClient()
        assert c._base_url == "http://localhost:11434"
        assert c._model == "llama3"

    def test_complete_success(self) -> None:
        c = OllamaClient()
        mock_httpx = MagicMock()
        mock_resp = MagicMock()
        mock_resp.json.return_value = {"message": {"content": "Hello!"}}
        mock_httpx.post.return_value = mock_resp

        with patch.dict("sys.modules", {"httpx": mock_httpx}):
            import importlib
            import BUGBOUNTY_AGENT.model_router.ollama as mod
            importlib.reload(mod)
            client = mod.OllamaClient()
            result = client.complete("test prompt", system="system msg")

        assert result == "Hello!"

    def test_complete_failure_raises(self) -> None:
        c = OllamaClient()
        mock_httpx = MagicMock()
        mock_httpx.post.side_effect = ConnectionError("refused")

        with patch.dict("sys.modules", {"httpx": mock_httpx}):
            import importlib
            import BUGBOUNTY_AGENT.model_router.ollama as mod
            importlib.reload(mod)
            client = mod.OllamaClient()
            with pytest.raises(RuntimeError, match="Ollama error"):
                client.complete("test")

    def test_is_available_true(self) -> None:
        mock_httpx = MagicMock()
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_httpx.get.return_value = mock_resp

        with patch.dict("sys.modules", {"httpx": mock_httpx}):
            import importlib
            import BUGBOUNTY_AGENT.model_router.ollama as mod
            importlib.reload(mod)
            assert mod.OllamaClient().is_available() is True

    def test_is_available_false(self) -> None:
        mock_httpx = MagicMock()
        mock_httpx.get.side_effect = ConnectionError("refused")

        with patch.dict("sys.modules", {"httpx": mock_httpx}):
            import importlib
            import BUGBOUNTY_AGENT.model_router.ollama as mod
            importlib.reload(mod)
            assert mod.OllamaClient().is_available() is False


# ---------------------------------------------------------------------------
# logging.py  (was 32%)
# ---------------------------------------------------------------------------

from BUGBOUNTY_AGENT.logging import (
    configure_logging,
    get_logger,
    bind_engagement_context,
    clear_engagement_context,
)


class TestLogging:
    def test_configure_logging_console(self) -> None:
        configure_logging(json_output=False, level="WARNING")

    def test_configure_logging_json(self) -> None:
        configure_logging(json_output=True, level="DEBUG")

    def test_get_logger(self) -> None:
        log = get_logger("test_module")
        assert log is not None

    def test_bind_and_clear_context(self) -> None:
        bind_engagement_context("eng-123", name="Test")
        clear_engagement_context()


# ---------------------------------------------------------------------------
# agents/pool.py  (was 69%)
# ---------------------------------------------------------------------------

from BUGBOUNTY_AGENT.agents.pool import AgentPool, AgentTask, AgentResult


class TestAgentPool:
    def test_dispatch_no_handler(self) -> None:
        pool = AgentPool()
        task = AgentTask(agent="missing", tool="subfinder", target="example.com")
        result = pool.dispatch(task)
        assert not result.success
        assert "No handler" in result.error

    def test_dispatch_success(self) -> None:
        pool = AgentPool()
        pool.register("recon", lambda t: f"done:{t.target}")
        task = AgentTask(agent="recon", tool="subfinder", target="example.com")
        result = pool.dispatch(task)
        assert result.success
        assert "example.com" in result.output

    def test_dispatch_handler_exception(self) -> None:
        pool = AgentPool()
        pool.register("bad", lambda t: 1 / 0)
        task = AgentTask(agent="bad", tool="x", target="y")
        result = pool.dispatch(task)
        assert not result.success
        assert "division" in result.error.lower()

    def test_dispatch_parallel(self) -> None:
        pool = AgentPool(max_workers=2)
        pool.register("recon", lambda t: f"done:{t.target}")
        tasks = [
            AgentTask(agent="recon", tool="subfinder", target="a.com"),
            AgentTask(agent="recon", tool="subfinder", target="b.com"),
        ]
        results = pool.dispatch_parallel(tasks)
        assert len(results) == 2
        assert all(r.success for r in results)


# ---------------------------------------------------------------------------
# threat_intel.py  (was 49%) - additional coverage
# ---------------------------------------------------------------------------

from BUGBOUNTY_AGENT.tools.adapters.threat_intel import (
    _is_globally_routable,
    _extract_host_from_finding,
    _strip_to_host,
    _looks_like_ip,
    shodan_host_info,
    virustotal_domain_report,
    censys_host_search,
    enrich_finding,
)


class TestIsGloballyRoutable:
    def test_public_ip(self) -> None:
        assert _is_globally_routable("8.8.8.8") is True

    def test_private_ip(self) -> None:
        assert _is_globally_routable("192.168.1.1") is False

    def test_loopback(self) -> None:
        assert _is_globally_routable("127.0.0.1") is False

    def test_invalid(self) -> None:
        assert _is_globally_routable("not_an_ip") is False


class TestStripToHost:
    def test_url(self) -> None:
        assert _strip_to_host("https://example.com/path") == "example.com"

    def test_bare_host(self) -> None:
        assert _strip_to_host("example.com:8080") == "example.com"


class TestLooksLikeIp:
    def test_ipv4(self) -> None:
        assert _looks_like_ip("1.2.3.4") is True

    def test_domain(self) -> None:
        assert _looks_like_ip("example.com") is False


class TestExtractHostFromFinding:
    def test_from_raw_host(self) -> None:
        f = _finding(raw={"host": "https://target.com/page"})
        assert _extract_host_from_finding(f) == "target.com"

    def test_from_raw_matched_at(self) -> None:
        f = _finding(raw={"matched-at": "http://vuln.example.com/x"})
        assert _extract_host_from_finding(f) == "vuln.example.com"

    def test_from_description(self) -> None:
        f = _finding(raw={}, description="Found issue at https://host.example.com/path")
        assert _extract_host_from_finding(f) == "host.example.com"

    def test_no_host_found(self) -> None:
        f = _finding(raw={}, description="No URL here")
        assert _extract_host_from_finding(f) == ""


class TestShodanHostInfo:
    def test_private_ip_raises(self) -> None:
        with pytest.raises(ValueError):
            shodan_host_info("10.0.0.1")

    @patch.dict("os.environ", {"SHODAN_API_KEY": ""})
    def test_no_api_key(self) -> None:
        result = shodan_host_info("8.8.8.8")
        assert result is None

    @patch.dict("os.environ", {"SHODAN_API_KEY": "testkey"})
    def test_import_error(self) -> None:
        with patch.dict("sys.modules", {"shodan": None}):
            result = shodan_host_info("8.8.8.8")
        assert result is None


class TestVirusTotalDomainReport:
    @patch.dict("os.environ", {"VT_API_KEY": ""})
    def test_no_api_key(self) -> None:
        result = virustotal_domain_report("example.com")
        assert result is None

    @patch.dict("os.environ", {"VT_API_KEY": "testkey"})
    def test_import_error(self) -> None:
        with patch.dict("sys.modules", {"vt": None}):
            result = virustotal_domain_report("example.com")
        assert result is None


class TestCensysHostSearch:
    def test_private_ip_raises(self) -> None:
        with pytest.raises(ValueError):
            censys_host_search("192.168.0.1")

    @patch.dict("os.environ", {"CENSYS_API_ID": "", "CENSYS_API_SECRET": ""})
    def test_no_credentials(self) -> None:
        result = censys_host_search("8.8.8.8")
        assert result is None


class TestEnrichFinding:
    def test_no_host_returns_unchanged(self) -> None:
        f = _finding(raw={}, description="No URL here")
        mock_policy = MagicMock()
        result = enrich_finding(f, mock_policy)
        assert result.raw == f.raw

    def test_host_out_of_scope(self) -> None:
        f = _finding(raw={"host": "https://target.com"})
        mock_policy = MagicMock()
        mock_policy.allow_target_host.return_value = MagicMock(allowed=False)
        result = enrich_finding(f, mock_policy)
        assert "threat_intel" not in result.raw

    @patch.dict("os.environ", {"VT_API_KEY": ""})
    def test_domain_enrichment_no_keys(self) -> None:
        f = _finding(raw={"host": "https://target.com"})
        mock_policy = MagicMock()
        mock_policy.allow_target_host.return_value = MagicMock(allowed=True)
        result = enrich_finding(f, mock_policy)
        # No API keys, so no enrichment data added
        assert "threat_intel" not in result.raw
