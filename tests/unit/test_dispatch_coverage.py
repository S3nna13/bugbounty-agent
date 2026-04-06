"""Coverage tests for BUGBOUNTY_AGENT/chat/dispatch.py — ToolDispatcher tests."""
from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from BUGBOUNTY_AGENT.chat.dispatch import ToolDispatcher
from BUGBOUNTY_AGENT.evidence.models import FindingRecord


def _make_dispatcher(tmp_path, *, manifest=None, policy=None, engagement_id="eng-1"):
    store = MagicMock()
    audit = MagicMock()
    return ToolDispatcher(
        store=store,
        audit=audit,
        manifest=manifest,
        policy_engine=policy,
        engagement_id=engagement_id,
        data_dir=tmp_path,
        scope_path=str(tmp_path / "scope.yaml"),
        active_scan_approved=False,
        session_id_fn=lambda: "sess-1",
    )


def _finding(title="XSS in /login", desc="Reflected XSS via q param", sev="high",
             cwe_ids=None, status="hypothesis", raw=None):
    return FindingRecord(
        id="f-1",
        engagement_id="eng-1",
        title=title,
        description=desc,
        cwe_ids=cwe_ids or [],
        severity_guess=sev,
        status=status,
        evidence_ids=[],
        raw=raw or {},
    )


# ------------------------------------------------------------------
# dispatch: unknown tool
# ------------------------------------------------------------------

class TestDispatchRouting:
    def test_unknown_tool(self, tmp_path):
        d = _make_dispatcher(tmp_path)
        result = d.dispatch("nonexistent_tool", {})
        assert "Unknown tool" in result

    def test_invalid_input(self, tmp_path):
        d = _make_dispatcher(tmp_path)
        # run_recon expects "domain" field
        result = d.dispatch("run_recon", {"bad_field": 123})
        assert "Invalid tool input" in result

    def test_registered_but_not_dispatched(self, tmp_path):
        """A tool in TOOL_INPUT_MODELS that is not in the if/elif chain."""
        d = _make_dispatcher(tmp_path)
        # Patch TOOL_INPUT_MODELS to add a fake tool
        from pydantic import BaseModel
        class FakeTool(BaseModel):
            pass
        with patch("BUGBOUNTY_AGENT.chat.dispatch.TOOL_INPUT_MODELS",
                    {"fake_tool": FakeTool}):
            result = d.dispatch("fake_tool", {})
        assert "not yet dispatched" in result


# ------------------------------------------------------------------
# dispatch: show_scope
# ------------------------------------------------------------------

class TestShowScope:
    def test_show_scope_no_manifest(self, tmp_path):
        d = _make_dispatcher(tmp_path, manifest=None)
        with patch("BUGBOUNTY_AGENT.chat.dispatch.assess_tool_output",
                    return_value={"action": "allow", "blocked": False}):
            result = d.dispatch("show_scope", {})
        # Should still work (scope_summary handles None)
        assert isinstance(result, str)


# ------------------------------------------------------------------
# dispatch: show_report
# ------------------------------------------------------------------

class TestShowReport:
    def test_no_engagement(self, tmp_path):
        d = _make_dispatcher(tmp_path, engagement_id=None, manifest=None)
        result = d.dispatch("show_report", {})
        assert "No scope loaded" in result

    def test_no_report_file(self, tmp_path):
        manifest = MagicMock()
        policy = MagicMock()
        d = _make_dispatcher(tmp_path, manifest=manifest, policy=policy)
        with patch("BUGBOUNTY_AGENT.chat.dispatch.assess_tool_output",
                    return_value={"action": "allow", "blocked": False}):
            result = d.dispatch("show_report", {})
        assert "No report found" in result

    def test_report_file_exists(self, tmp_path):
        manifest = MagicMock()
        policy = MagicMock()
        d = _make_dispatcher(tmp_path, manifest=manifest, policy=policy)
        report_path = tmp_path / "report.md"
        report_path.write_text("# Security Report\nFindings here")
        with patch("BUGBOUNTY_AGENT.chat.dispatch.assess_tool_output",
                    return_value={"action": "allow", "blocked": False}):
            result = d.dispatch("show_report", {})
        assert "Security Report" in result

    def test_report_blocked(self, tmp_path):
        manifest = MagicMock()
        policy = MagicMock()
        d = _make_dispatcher(tmp_path, manifest=manifest, policy=policy)
        report_path = tmp_path / "report.md"
        report_path.write_text("# Report with secrets")
        with patch("BUGBOUNTY_AGENT.chat.dispatch.assess_tool_output",
                    return_value={"action": "block", "blocked": True, "reason": "credential_leak"}):
            result = d.dispatch("show_report", {})
        assert "blocked" in result.lower()

    def test_report_flagged(self, tmp_path):
        manifest = MagicMock()
        policy = MagicMock()
        d = _make_dispatcher(tmp_path, manifest=manifest, policy=policy)
        report_path = tmp_path / "report.md"
        report_path.write_text("# Report flagged content")
        with patch("BUGBOUNTY_AGENT.chat.dispatch.assess_tool_output",
                    return_value={"action": "audit", "blocked": False, "reason": "sensitive_file"}):
            result = d.dispatch("show_report", {})
        assert "flagged" in result.lower()


# ------------------------------------------------------------------
# dispatch: list_findings
# ------------------------------------------------------------------

class TestListFindings:
    def test_no_engagement(self, tmp_path):
        d = _make_dispatcher(tmp_path, engagement_id=None, manifest=None)
        result = d.dispatch("list_findings", {})
        assert "No scope loaded" in result

    def test_no_findings(self, tmp_path):
        manifest = MagicMock()
        policy = MagicMock()
        d = _make_dispatcher(tmp_path, manifest=manifest, policy=policy)
        d.store.list_findings.return_value = []
        with patch("BUGBOUNTY_AGENT.chat.dispatch.assess_tool_output",
                    return_value={"action": "allow", "blocked": False}):
            result = d.dispatch("list_findings", {})
        assert "No findings" in result

    def test_findings_listed(self, tmp_path):
        manifest = MagicMock()
        policy = MagicMock()
        d = _make_dispatcher(tmp_path, manifest=manifest, policy=policy)
        f1 = _finding(title="XSS in /login", sev="high")
        f2 = _finding(title="SQLi in /api", sev="critical")
        d.store.list_findings.return_value = [f1, f2]
        with patch("BUGBOUNTY_AGENT.chat.dispatch.assess_tool_output",
                    return_value={"action": "allow", "blocked": False}):
            result = d.dispatch("list_findings", {"min_severity": "high"})
        assert "XSS" in result
        assert "SQLi" in result

    def test_findings_severity_filter(self, tmp_path):
        manifest = MagicMock()
        policy = MagicMock()
        d = _make_dispatcher(tmp_path, manifest=manifest, policy=policy)
        f1 = _finding(title="Info finding", sev="info")
        f2 = _finding(title="Critical bug", sev="critical")
        d.store.list_findings.return_value = [f1, f2]
        with patch("BUGBOUNTY_AGENT.chat.dispatch.assess_tool_output",
                    return_value={"action": "allow", "blocked": False}):
            result = d.dispatch("list_findings", {"min_severity": "high"})
        assert "Critical bug" in result
        # info-level should be filtered out
        assert "Info finding" not in result


# ------------------------------------------------------------------
# _gate_tool_output
# ------------------------------------------------------------------

class TestGateToolOutput:
    def test_allow(self, tmp_path):
        d = _make_dispatcher(tmp_path)
        with patch("BUGBOUNTY_AGENT.chat.dispatch.assess_tool_output",
                    return_value={"action": "allow", "blocked": False}):
            assert d._gate_tool_output("safe output", "test") == "safe output"

    def test_block(self, tmp_path):
        d = _make_dispatcher(tmp_path)
        with patch("BUGBOUNTY_AGENT.chat.dispatch.assess_tool_output",
                    return_value={"action": "block", "blocked": True, "reason": "bad"}):
            result = d._gate_tool_output("dangerous", "test")
        assert "blocked" in result.lower()
        d.audit.append.assert_called()

    def test_warn(self, tmp_path):
        d = _make_dispatcher(tmp_path)
        with patch("BUGBOUNTY_AGENT.chat.dispatch.assess_tool_output",
                    return_value={"action": "warn", "blocked": False, "reason": "suspicious"}):
            result = d._gate_tool_output("flagged content", "test")
        assert "flagged" in result.lower()
        d.audit.append.assert_called()

    def test_audit_action(self, tmp_path):
        d = _make_dispatcher(tmp_path)
        with patch("BUGBOUNTY_AGENT.chat.dispatch.assess_tool_output",
                    return_value={"action": "audit", "blocked": False, "reason": "sensitive"}):
            result = d._gate_tool_output("audited content", "test")
        assert "flagged" in result.lower()


# ------------------------------------------------------------------
# _summarize_tool_output
# ------------------------------------------------------------------

class TestSummarizeToolOutput:
    def test_short_output(self, tmp_path):
        d = _make_dispatcher(tmp_path)
        assert d._summarize_tool_output("short", "tool") == "short"

    def test_long_output_truncated(self, tmp_path):
        d = _make_dispatcher(tmp_path)
        long_text = "x" * 3000
        result = d._summarize_tool_output(long_text, "tool")
        assert "truncated" in result.lower()
        assert len(result) < 2100


# ------------------------------------------------------------------
# _require_scope / _require_engagement
# ------------------------------------------------------------------

class TestPreconditions:
    def test_require_scope_none(self, tmp_path):
        d = _make_dispatcher(tmp_path, manifest=None)
        assert d._require_scope() is not None

    def test_require_scope_ok(self, tmp_path):
        d = _make_dispatcher(tmp_path, manifest=MagicMock(), policy=MagicMock())
        d._policy = MagicMock()
        assert d._require_scope() is None

    def test_require_engagement_no_scope(self, tmp_path):
        d = _make_dispatcher(tmp_path, manifest=None, engagement_id=None)
        assert d._require_engagement() is not None

    def test_require_engagement_no_eid(self, tmp_path):
        d = _make_dispatcher(tmp_path, manifest=MagicMock(), policy=MagicMock(), engagement_id=None)
        d._policy = MagicMock()
        assert "No active engagement" in (d._require_engagement() or "")

    def test_require_engagement_ok(self, tmp_path):
        d = _make_dispatcher(tmp_path, manifest=MagicMock(), policy=MagicMock())
        d._policy = MagicMock()
        assert d._require_engagement() is None


# ------------------------------------------------------------------
# dispatch: exception handling
# ------------------------------------------------------------------

class TestDispatchError:
    def test_tool_exception_audited(self, tmp_path):
        manifest = MagicMock()
        policy = MagicMock()
        d = _make_dispatcher(tmp_path, manifest=manifest, policy=policy)
        # Make show_scope raise
        with patch("BUGBOUNTY_AGENT.chat.dispatch.assess_tool_output",
                    side_effect=RuntimeError("boom")):
            with patch("BUGBOUNTY_AGENT.chat.context.scope_summary", return_value="ok"):
                result = d.dispatch("show_scope", {})
        assert "Tool error" in result
        # Audit should have been called for the error
        calls = [c[0][0] for c in d.audit.append.call_args_list]
        assert "chat_tool_error" in calls


# ------------------------------------------------------------------
# _session_id and _eid properties
# ------------------------------------------------------------------

class TestProperties:
    def test_session_id(self, tmp_path):
        d = _make_dispatcher(tmp_path)
        assert d._session_id == "sess-1"

    def test_eid(self, tmp_path):
        d = _make_dispatcher(tmp_path, engagement_id="eng-42")
        assert d._eid == "eng-42"

    def test_eid_assert_none(self, tmp_path):
        d = _make_dispatcher(tmp_path, engagement_id=None)
        with pytest.raises(AssertionError):
            _ = d._eid
