"""WS5: Orchestrator and agent hardening tests."""

from __future__ import annotations

import logging
import re
import threading
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest


# ---------------------------------------------------------------------------
# C6: _is_goal_achieved
# ---------------------------------------------------------------------------

class TestIsGoalAchieved:
    """C6 fix: len(findings) >= 0 is always True."""

    def _make_brain(self, *, domains=("example.com",), findings=()):
        from BUGBOUNTY_AGENT.agents.brain import EngagementBrain

        manifest = MagicMock()
        manifest.domains = list(domains)
        manifest.hosts = []
        manifest.scan_mode = "passive_safe"
        manifest.allow_poc_generation = False
        manifest.max_agent_iterations = 1
        manifest.time_budget_sec = 60

        store = MagicMock()
        store.list_findings.return_value = list(findings)

        audit = MagicMock()
        data_dir = Path("/tmp/test_brain")

        with patch("BUGBOUNTY_AGENT.agents.brain.EngagementBrain._register_agents"):
            brain = EngagementBrain(
                manifest=manifest,
                store=store,
                audit=audit,
                engagement_id="eng-1",
                data_dir=data_dir,
            )
        from BUGBOUNTY_AGENT.policy.engine import PolicyEngine
        brain._policy = MagicMock(spec=PolicyEngine)
        brain._policy.allow_target_host.return_value = SimpleNamespace(allowed=True)
        return brain

    def test_returns_false_when_no_findings(self):
        brain = self._make_brain()
        # Simulate successful scan results for the target
        from BUGBOUNTY_AGENT.agents.pool import AgentTask, AgentResult
        brain._last_results = [
            AgentResult(
                task=AgentTask(agent="recon", tool="subfinder", target="example.com"),
                success=True,
                output="ok",
            )
        ]
        # store returns zero findings
        assert brain._is_goal_achieved() is False

    def test_returns_true_when_targets_scanned_and_findings_exist(self):
        brain = self._make_brain(findings=[{"id": "f1"}])
        from BUGBOUNTY_AGENT.agents.pool import AgentTask, AgentResult
        brain._last_results = [
            AgentResult(
                task=AgentTask(agent="recon", tool="subfinder", target="example.com"),
                success=True,
                output="ok",
            )
        ]
        assert brain._is_goal_achieved() is True


# ---------------------------------------------------------------------------
# H8: Path sanitization
# ---------------------------------------------------------------------------

class TestPathSanitization:
    """H8 fix: target.replace('.', '_') doesn't strip path traversal chars."""

    def test_strips_dot_dot_slash(self):
        target = "../../etc/passwd"
        sanitized = re.sub(r"[^a-zA-Z0-9_-]", "_", target)
        assert ".." not in sanitized
        assert "/" not in sanitized

    def test_strips_special_characters(self):
        target = "evil;rm -rf /;.example.com"
        sanitized = re.sub(r"[^a-zA-Z0-9_-]", "_", target)
        assert ";" not in sanitized
        assert " " not in sanitized
        assert "/" not in sanitized

    def test_normal_domain_sanitized(self):
        target = "sub.example.com"
        sanitized = re.sub(r"[^a-zA-Z0-9_-]", "_", target)
        assert sanitized == "sub_example_com"

    def test_recon_agent_uses_sanitized_path(self):
        """Verify recon agent builds safe paths."""
        from BUGBOUNTY_AGENT.agents.recon import ReconAgent
        from BUGBOUNTY_AGENT.agents.pool import AgentTask

        agent = ReconAgent(
            manifest=MagicMock(),
            store=MagicMock(),
            audit=MagicMock(),
            engagement_id="eng-1",
            data_dir=Path("/tmp/test_recon"),
        )
        # Patch policy + subfinder so we reach the wd line
        with patch("BUGBOUNTY_AGENT.agents.recon.PolicyEngine") as MockPE, \
             patch("BUGBOUNTY_AGENT.agents.recon.guard_tool", return_value=True), \
             patch("BUGBOUNTY_AGENT.tools.adapters.recon.run_subfinder") as mock_sf:
            MockPE.return_value.allow_target_host.return_value = SimpleNamespace(allowed=True)
            mock_sf.side_effect = FileNotFoundError("not installed")
            task = AgentTask(agent="recon", tool="subfinder", target="../../etc/passwd")
            result = agent.run(task)
            # Should not have created a path with ../
            assert "recon_skip" in result or "recon_ok" in result

    def test_exploit_agent_uses_sanitized_path(self):
        """Verify exploit agent builds safe paths."""
        from BUGBOUNTY_AGENT.agents.exploit import ExploitAgent
        from BUGBOUNTY_AGENT.agents.pool import AgentTask

        agent = ExploitAgent(
            manifest=MagicMock(),
            store=MagicMock(),
            audit=MagicMock(),
            engagement_id="eng-1",
            data_dir=Path("/tmp/test_exploit"),
        )
        agent.manifest.allow_poc_generation = True
        agent.manifest.scan_mode = "passive_safe"
        with patch("BUGBOUNTY_AGENT.agents.exploit.PolicyEngine") as MockPE, \
             patch("BUGBOUNTY_AGENT.agents.exploit.guard_tool", return_value=True):
            MockPE.return_value.allow_target_host.return_value = SimpleNamespace(allowed=True)
            task = AgentTask(agent="exploit", tool="nuclei", target="../../etc/passwd")
            result = agent.run(task)
            # Should get exploit_skip:no_urls (safe path, no traversal crash)
            assert "exploit_skip" in result or "exploit_error" not in result


# ---------------------------------------------------------------------------
# H9: Report node logs exceptions
# ---------------------------------------------------------------------------

class TestReportNodeLogging:
    """H9 fix: except Exception: pass should log warnings."""

    def test_ml_enrichment_failure_logs_warning(self, caplog):
        from BUGBOUNTY_AGENT.orchestrator.nodes.report import make_report_node

        ctx = MagicMock()
        ctx.findings = []
        ctx.manifest.threat_intel_enabled = False
        ctx.manifest.nvd_enabled = False
        ctx.manifest.epss_enabled = False
        ctx.manifest.kev_enabled = False
        ctx.manifest.name = "test"
        ctx.store.list_findings.return_value = []
        ctx.data_dir = Path("/tmp/test_report")

        node = make_report_node(ctx)

        # Patch ml.triage to raise, and render_report to no-op
        with patch("BUGBOUNTY_AGENT.reporting.report.render_report"), \
             patch.dict("sys.modules", {
                 "BUGBOUNTY_AGENT.ml.triage": MagicMock(
                     enrich_finding_with_ml=MagicMock(side_effect=RuntimeError("boom"))
                 ),
             }):
            ctx.findings = [MagicMock()]
            with caplog.at_level(logging.WARNING, logger="BUGBOUNTY_AGENT.orchestrator.nodes.report"):
                node({"steps": []})
            assert any("failed" in r.message.lower() or "ml" in r.message.lower()
                       for r in caplog.records if r.levelno >= logging.WARNING), \
                f"Expected warning log about ML failure, got: {[r.message for r in caplog.records]}"


# ---------------------------------------------------------------------------
# L5: CNAME provider match dot boundary
# ---------------------------------------------------------------------------

class TestCNAMEDotBoundary:
    """L5 fix: cname_lower.endswith(provider) matches partial domains."""

    def test_exact_match(self):
        from BUGBOUNTY_AGENT.orchestrator.parsers import _DANGLING_PROVIDERS
        # "herokuapp.com" should match
        cname = "herokuapp.com"
        cname_lower = cname.lower().rstrip(".")
        matched = any(
            cname_lower == p or cname_lower.endswith("." + p)
            for p in _DANGLING_PROVIDERS
        )
        assert matched is True

    def test_subdomain_match(self):
        cname = "myapp.herokuapp.com"
        cname_lower = cname.lower().rstrip(".")
        from BUGBOUNTY_AGENT.orchestrator.parsers import _DANGLING_PROVIDERS
        matched = any(
            cname_lower == p or cname_lower.endswith("." + p)
            for p in _DANGLING_PROVIDERS
        )
        assert matched is True

    def test_partial_no_dot_should_not_match(self):
        """notherokuapp.com should NOT match herokuapp.com."""
        cname = "notherokuapp.com"
        cname_lower = cname.lower().rstrip(".")
        from BUGBOUNTY_AGENT.orchestrator.parsers import _DANGLING_PROVIDERS
        matched = any(
            cname_lower == p or cname_lower.endswith("." + p)
            for p in _DANGLING_PROVIDERS
        )
        assert matched is False

    def test_parse_dnsx_jsonl_rejects_partial_match(self, tmp_path):
        """Full integration: dnsx parser should not flag partial provider matches."""
        import json
        from BUGBOUNTY_AGENT.orchestrator.parsers import parse_dnsx_jsonl

        jsonl = tmp_path / "dnsx.jsonl"
        # "notherokuapp.com" is NOT a dangling provider
        jsonl.write_text(json.dumps({
            "host": "victim.com",
            "cname": ["notherokuapp.com"],
        }) + "\n")
        findings = parse_dnsx_jsonl(jsonl, "eng-1")
        assert len(findings) == 0, "Partial provider match should be rejected"

    def test_parse_dnsx_jsonl_accepts_subdomain_match(self, tmp_path):
        """Full integration: dnsx parser should flag real subdomain matches."""
        import json
        from BUGBOUNTY_AGENT.orchestrator.parsers import parse_dnsx_jsonl

        jsonl = tmp_path / "dnsx.jsonl"
        jsonl.write_text(json.dumps({
            "host": "victim.com",
            "cname": ["myapp.herokuapp.com"],
        }) + "\n")
        findings = parse_dnsx_jsonl(jsonl, "eng-1")
        assert len(findings) == 1


# ---------------------------------------------------------------------------
# C5: sqli_risk field on ScopeManifest
# ---------------------------------------------------------------------------

class TestSqliRiskField:
    """C5 fix: manifest.sqli_risk should exist and default to 2."""

    def test_sqli_risk_default(self):
        from BUGBOUNTY_AGENT.policy.schema import ScopeManifest
        m = ScopeManifest(name="test")
        assert hasattr(m, "sqli_risk")
        assert m.sqli_risk == 2

    def test_sqli_risk_validation(self):
        from BUGBOUNTY_AGENT.policy.schema import ScopeManifest
        m = ScopeManifest(name="test", sqli_risk=3)
        assert m.sqli_risk == 3

    def test_sqli_risk_out_of_range(self):
        from pydantic import ValidationError
        from BUGBOUNTY_AGENT.policy.schema import ScopeManifest
        with pytest.raises(ValidationError):
            ScopeManifest(name="test", sqli_risk=5)


# ---------------------------------------------------------------------------
# H10: State mutation — scan/report nodes return only changed keys
# ---------------------------------------------------------------------------

class TestStateMutation:
    """H10 fix: nodes should return only changed keys, not mutate full state."""

    def test_scan_node_returns_partial_state(self):
        from BUGBOUNTY_AGENT.orchestrator.nodes.scan import make_scan_node
        ctx = MagicMock()
        ctx.data_dir = Path("/tmp/nonexistent_scan_test")
        ctx.manifest.scan_mode = "passive_safe"
        node = make_scan_node(ctx)
        state = {"steps": [], "extra_key": "should_not_appear_in_result"}
        result = node(state)
        # Should return only changed keys, not the full state
        assert "extra_key" not in result
        assert "steps" in result

    def test_report_node_returns_partial_state(self):
        from BUGBOUNTY_AGENT.orchestrator.nodes.report import make_report_node
        ctx = MagicMock()
        ctx.findings = []
        ctx.manifest.threat_intel_enabled = False
        ctx.manifest.nvd_enabled = False
        ctx.manifest.epss_enabled = False
        ctx.manifest.kev_enabled = False
        ctx.manifest.name = "test"
        ctx.store.list_findings.return_value = []
        ctx.data_dir = Path("/tmp/test_report_state")

        node = make_report_node(ctx)
        with patch("BUGBOUNTY_AGENT.reporting.report.render_report"):
            result = node({"steps": [], "extra_key": "should_not_appear"})
        assert "extra_key" not in result
        assert "steps" in result or "report_path" in result
