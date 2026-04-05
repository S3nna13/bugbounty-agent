"""Coverage tests for zap_alerts, dedup, critic/verifier, config."""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from BUGBOUNTY_AGENT.evidence.models import FindingRecord


# ==================================================================
# orchestrator/zap_alerts.py
# ==================================================================

from BUGBOUNTY_AGENT.orchestrator.zap_alerts import _risk_to_sev, parse_zap_summary_json


class TestRiskToSev:
    def test_none(self):
        assert _risk_to_sev(None) == "medium"

    def test_high(self):
        assert _risk_to_sev("High") == "high"

    def test_medium(self):
        assert _risk_to_sev("Medium") == "medium"

    def test_low(self):
        assert _risk_to_sev("Low") == "low"

    def test_informational(self):
        assert _risk_to_sev("Informational") == "info"

    def test_unknown(self):
        assert _risk_to_sev("unknown") == "medium"

    def test_empty_string(self):
        assert _risk_to_sev("") == "medium"


class TestParseZapSummaryJson:
    def test_missing_file(self, tmp_path):
        result = parse_zap_summary_json(tmp_path / "missing.json", "eng-1")
        assert result == []

    def test_invalid_json(self, tmp_path):
        p = tmp_path / "bad.json"
        p.write_text("not json{{{")
        result = parse_zap_summary_json(p, "eng-1")
        assert result == []

    def test_not_ok(self, tmp_path):
        p = tmp_path / "nok.json"
        p.write_text(json.dumps({"ok": False}))
        result = parse_zap_summary_json(p, "eng-1")
        assert result == []

    def test_alerts_as_list(self, tmp_path):
        p = tmp_path / "zap.json"
        p.write_text(json.dumps({
            "ok": True,
            "alerts": [
                {"name": "XSS Reflected", "risk": "High", "description": "XSS found", "url": "http://x/a"},
                {"alert": "SQLi", "Risk": "Medium", "desc": "SQL injection", "url": "http://x/b"},
            ],
        }))
        findings = parse_zap_summary_json(p, "eng-1")
        assert len(findings) == 2
        assert findings[0].title == "XSS Reflected"
        assert findings[0].severity_guess == "high"
        assert findings[1].title == "SQLi"

    def test_alerts_as_nested_dict(self, tmp_path):
        p = tmp_path / "zap.json"
        p.write_text(json.dumps({
            "ok": True,
            "alerts": {"alerts": [
                {"name": "CSRF", "risk": "Low", "description": "Missing token"},
            ]},
        }))
        findings = parse_zap_summary_json(p, "eng-1")
        assert len(findings) == 1
        assert findings[0].severity_guess == "low"

    def test_non_dict_items_skipped(self, tmp_path):
        p = tmp_path / "zap.json"
        p.write_text(json.dumps({
            "ok": True,
            "alerts": ["not-a-dict", {"name": "Valid", "risk": "High", "description": "ok"}],
        }))
        findings = parse_zap_summary_json(p, "eng-1")
        assert len(findings) == 1

    def test_missing_alert_fields(self, tmp_path):
        p = tmp_path / "zap.json"
        p.write_text(json.dumps({
            "ok": True,
            "alerts": [
                {},  # all fields missing
            ],
        }))
        findings = parse_zap_summary_json(p, "eng-1")
        assert len(findings) == 1
        assert findings[0].title == "ZAP alert"


# ==================================================================
# ml/dedup.py
# ==================================================================

from BUGBOUNTY_AGENT.ml.dedup import (
    _UnionFind,
    _cosine_similarity_matrix,
    _exact_dedup,
    deduplicate_findings,
)


def _mkfinding(title, desc="description", fid="f1"):
    return FindingRecord(
        id=fid, engagement_id="eng-1", title=title, description=desc,
        cwe_ids=[], severity_guess="medium", status="hypothesis",
        evidence_ids=[], raw={},
    )


class TestExactDedup:
    def test_empty(self):
        assert _exact_dedup([]) == []

    def test_no_duplicates(self):
        f1 = _mkfinding("A", "desc A", "f1")
        f2 = _mkfinding("B", "desc B", "f2")
        assert len(_exact_dedup([f1, f2])) == 2

    def test_duplicates_removed(self):
        f1 = _mkfinding("Same", "same desc", "f1")
        f2 = _mkfinding("Same", "same desc", "f2")
        result = _exact_dedup([f1, f2])
        assert len(result) == 1


class TestUnionFind:
    def test_find_self(self):
        uf = _UnionFind(5)
        assert uf.find(0) == 0

    def test_union_and_find(self):
        uf = _UnionFind(5)
        uf.union(0, 1)
        assert uf.find(0) == uf.find(1)

    def test_transitive(self):
        uf = _UnionFind(5)
        uf.union(0, 1)
        uf.union(1, 2)
        assert uf.find(0) == uf.find(2)

    def test_union_same(self):
        uf = _UnionFind(3)
        uf.union(0, 0)
        assert uf.find(0) == 0

    def test_rank_balancing(self):
        uf = _UnionFind(6)
        uf.union(0, 1)
        uf.union(2, 3)
        uf.union(0, 2)
        uf.union(4, 5)
        uf.union(0, 4)
        # All should be in same set
        root = uf.find(0)
        for i in range(6):
            assert uf.find(i) == root


class TestDeduplicateFindings:
    def test_single_finding(self):
        f = _mkfinding("Only one")
        assert deduplicate_findings([f]) == [f]

    def test_empty(self):
        assert deduplicate_findings([]) == []

    def test_exact_duplicates(self):
        f1 = _mkfinding("Dup", "same desc", "f1")
        f2 = _mkfinding("Dup", "same desc", "f2")
        result = deduplicate_findings([f1, f2])
        assert len(result) == 1

    def test_no_sentence_transformers_fallback(self):
        f1 = _mkfinding("A", "desc A", "f1")
        f2 = _mkfinding("B", "desc B", "f2")
        with patch.dict("sys.modules", {"sentence_transformers": None}):
            with patch("BUGBOUNTY_AGENT.ml.dedup._exact_dedup", return_value=[f1, f2]):
                result = deduplicate_findings([f1, f2])
        assert len(result) == 2


np = pytest.importorskip("numpy")


class TestCosineSimilarityMatrix:
    def test_identity(self):
        embeddings = np.array([[1.0, 0.0], [0.0, 1.0]])
        sim = _cosine_similarity_matrix(embeddings)
        assert abs(sim[0, 0] - 1.0) < 1e-6
        assert abs(sim[0, 1] - 0.0) < 1e-6

    def test_identical_vectors(self):
        embeddings = np.array([[1.0, 2.0], [1.0, 2.0]])
        sim = _cosine_similarity_matrix(embeddings)
        assert abs(sim[0, 1] - 1.0) < 1e-6

    def test_zero_vector(self):
        embeddings = np.array([[0.0, 0.0], [1.0, 0.0]])
        sim = _cosine_similarity_matrix(embeddings)
        # Zero vector handled by epsilon
        assert sim.shape == (2, 2)


# ==================================================================
# critic/verifier.py
# ==================================================================

from BUGBOUNTY_AGENT.critic.verifier import VerificationResult, verify_all, verify_finding


def _vfinding(title="Real XSS", desc="Reflected XSS via q parameter on /search page",
              sev="high", raw=None):
    return FindingRecord(
        id="vf-1", engagement_id="eng-1", title=title, description=desc,
        cwe_ids=[], severity_guess=sev, status="hypothesis",
        evidence_ids=[], raw=raw or {},
    )


class TestVerifyFinding:
    def test_empty_title(self):
        f = _vfinding(title="")
        r = verify_finding(f)
        assert not r.passed
        assert r.reason == "empty_title"

    def test_short_description(self):
        f = _vfinding(desc="too short")
        r = verify_finding(f)
        assert not r.passed
        assert r.reason == "description_too_short"

    def test_invalid_severity(self):
        f = _vfinding(sev="super_critical")
        r = verify_finding(f)
        assert not r.passed
        assert "invalid_severity" in r.reason

    def test_generic_title(self):
        f = _vfinding(title="vulnerability")
        r = verify_finding(f)
        assert not r.passed
        assert "generic_title" in r.reason

    def test_cvss_mismatch_critical(self):
        f = _vfinding(sev="critical", raw={"cvss_score": 3.0})
        r = verify_finding(f)
        assert not r.passed
        assert "cvss_severity_mismatch" in r.reason

    def test_cvss_mismatch_high(self):
        f = _vfinding(sev="high", raw={"cvss_score": 2.0})
        r = verify_finding(f)
        assert not r.passed
        assert "cvss_severity_mismatch" in r.reason

    def test_cvss_valid(self):
        f = _vfinding(sev="critical", raw={"cvss_score": 9.5})
        r = verify_finding(f)
        assert r.passed

    def test_cvss_non_numeric(self):
        f = _vfinding(sev="high", raw={"cvss_score": "n/a"})
        r = verify_finding(f)
        assert r.passed  # non-numeric CVSS is skipped

    def test_no_severity_passes(self):
        f = _vfinding(sev=None)
        r = verify_finding(f)
        assert r.passed

    def test_all_checks_pass_no_router(self):
        f = _vfinding()
        r = verify_finding(f)
        assert r.passed
        assert r.confidence == 0.7

    def test_llm_low_confidence(self):
        f = _vfinding()
        mock_router = MagicMock()
        mock_router.complete.return_value = "15"
        r = verify_finding(f, model_router=mock_router)
        assert not r.passed
        assert "llm_low_confidence" in r.reason

    def test_llm_high_confidence(self):
        f = _vfinding()
        mock_router = MagicMock()
        mock_router.complete.return_value = "85"
        r = verify_finding(f, model_router=mock_router)
        assert r.passed
        assert r.confidence == 0.85

    def test_llm_exception(self):
        f = _vfinding()
        mock_router = MagicMock()
        mock_router.complete.side_effect = Exception("API error")
        r = verify_finding(f, model_router=mock_router)
        assert r.passed  # LLM failure is non-fatal
        assert r.confidence == 0.7


class TestVerifyAll:
    def test_verify_all(self):
        f1 = _vfinding(title="Real XSS")
        f1_copy = f1.model_copy(update={"id": "vf-1"})
        f2 = _vfinding(title="")
        f2_copy = f2.model_copy(update={"id": "vf-2"})
        results = verify_all([f1_copy, f2_copy])
        assert len(results) == 2
        assert results[0][1] is True  # f1 passes
        assert results[1][1] is False  # f2 fails (empty title)


# ==================================================================
# config.py
# ==================================================================

from BUGBOUNTY_AGENT.config import Settings, get_settings, reset_settings


class TestConfig:
    def setup_method(self):
        reset_settings()

    def test_get_settings_singleton(self):
        s1 = get_settings()
        s2 = get_settings()
        assert s1 is s2

    def test_reset_settings(self):
        s1 = get_settings()
        reset_settings()
        s2 = get_settings()
        assert s1 is not s2

    def test_default_values(self):
        s = Settings()
        assert s.default_model == "claude-opus-4-6"
        assert s.log_level == "INFO"
        assert s.metrics_port == 9090
        assert s.external_api_max_retries == 3

    def test_validate_for_chat_no_key(self):
        s = Settings()
        with pytest.raises(ValueError, match="ANTHROPIC_API_KEY"):
            s.validate_for_chat()

    def test_validate_for_chat_with_key(self):
        with patch.dict("os.environ", {"ANTHROPIC_API_KEY": "sk-test"}):
            reset_settings()
            s = Settings()
        # Should not raise
        s.validate_for_chat()

    def test_secret_fields_hidden(self):
        s = Settings()
        # SecretStr fields should not expose values in repr
        repr_str = repr(s)
        assert "sk-" not in repr_str

    def test_ollama_base_url_default(self):
        s = Settings()
        assert s.ollama_base_url == "http://localhost:11434"

    def test_training_sample_threshold(self):
        s = Settings()
        assert s.training_sample_threshold == 500

    def test_finetune_base_model(self):
        s = Settings()
        assert "Qwen" in s.finetune_base_model

    def test_webhook_urls_empty(self):
        s = Settings()
        assert s.slack_webhook_url == ""
        assert s.discord_webhook_url == ""

    def test_log_format_default(self):
        s = Settings()
        assert s.log_format == "console"
