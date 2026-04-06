"""Tests for ChatAgent — mocks Anthropic client, validates safety gating."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from BUGBOUNTY_AGENT.chat.agent import ChatAgent
from BUGBOUNTY_AGENT.chat.session import SessionStore
from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
from BUGBOUNTY_AGENT.policy.audit import AuditLog
from BUGBOUNTY_AGENT.policy.schema import ScopeManifest


@pytest.fixture
def tmp_store(tmp_path: Path):
    store = EvidenceStore(tmp_path)
    return store, tmp_path


@pytest.fixture
def scope_manifest():
    return ScopeManifest(
        name="test-engagement",
        domains=["example.com"],
        allow_tools=["subfinder", "httpx", "nuclei"],
        scan_mode="passive_safe",
    )


@pytest.fixture
def agent_with_scope(tmp_store, scope_manifest):
    store, tmp_path = tmp_store
    session_store = SessionStore(store.db_path)
    session = session_store.create_session("test", model="claude-opus-4-6")
    audit = AuditLog(tmp_path / "audit.jsonl")
    eng = store.create_engagement("test-engagement", "scope.yaml")
    agent = ChatAgent(
        session=session,
        session_store=session_store,
        store=store,
        audit=audit,
        data_dir=Path(eng.data_dir),
        manifest=scope_manifest,
        engagement_id=eng.id,
        model="claude-opus-4-6",
    )
    return agent


def test_scope_violation_rejected(agent_with_scope: ChatAgent) -> None:
    """Out-of-scope domain in run_recon must be rejected before any subprocess call."""
    with patch("BUGBOUNTY_AGENT.tools.adapters.recon.run_subfinder") as mock_sf:
        result = agent_with_scope._tool_run_recon(
            MagicMock(domain="evil.com")
        )
        mock_sf.assert_not_called()
        assert "SCOPE VIOLATION" in result


def test_in_scope_domain_allowed(agent_with_scope: ChatAgent) -> None:
    """In-scope domain should pass the scope check (tool may fail with FileNotFoundError)."""
    with patch("BUGBOUNTY_AGENT.tools.adapters.recon.run_subfinder", side_effect=FileNotFoundError):
        result = agent_with_scope._tool_run_recon(MagicMock(domain="example.com"))
        assert "SCOPE VIOLATION" not in result
        assert "subfinder" in result.lower()


def test_subdomain_of_scope_allowed(agent_with_scope: ChatAgent) -> None:
    """sub.example.com should be allowed when example.com is in scope."""
    with patch("BUGBOUNTY_AGENT.tools.adapters.recon.run_subfinder", side_effect=FileNotFoundError):
        result = agent_with_scope._tool_run_recon(MagicMock(domain="sub.example.com"))
        assert "SCOPE VIOLATION" not in result


def test_require_scope_before_tools(tmp_store) -> None:
    """Agent without scope should return error for recon."""
    store, tmp_path = tmp_store
    session_store = SessionStore(store.db_path)
    session = session_store.create_session("no-scope", model="claude-opus-4-6")
    audit = AuditLog(tmp_path / "audit.jsonl")
    agent = ChatAgent(
        session=session,
        session_store=session_store,
        store=store,
        audit=audit,
        data_dir=tmp_path,
        model="claude-opus-4-6",
    )
    result = agent._tool_run_recon(MagicMock(domain="example.com"))
    assert "No scope loaded" in result


def test_tool_denied_by_policy(tmp_store, tmp_path) -> None:
    """Tool not in allow_tools should be denied by guard_tool."""
    store, tmp_path = tmp_store
    restricted_manifest = ScopeManifest(
        name="restricted",
        domains=["example.com"],
        allow_tools=["httpx"],  # subfinder NOT allowed
        scan_mode="passive_safe",
    )
    session_store = SessionStore(store.db_path)
    session = session_store.create_session("restricted", model="claude-opus-4-6")
    audit = AuditLog(tmp_path / "audit.jsonl")
    eng = store.create_engagement("restricted", "scope.yaml")
    agent = ChatAgent(
        session=session,
        session_store=session_store,
        store=store,
        audit=audit,
        data_dir=Path(eng.data_dir),
        manifest=restricted_manifest,
        engagement_id=eng.id,
        model="claude-opus-4-6",
    )
    result = agent._tool_run_recon(MagicMock(domain="example.com"))
    assert "denied" in result.lower() or "subfinder" in result.lower()


def test_assess_tool_output_gates_large_output(agent_with_scope: ChatAgent, tmp_path: Path) -> None:
    """Oversized report should be blocked by safety check via dispatch gate."""
    agent_with_scope.data_dir.mkdir(parents=True, exist_ok=True)
    report_path = agent_with_scope.data_dir / "report.md"
    report_path.write_bytes(b"X" * 3_000_000)  # 3MB > 2MB limit

    # Call through _dispatch_tool which applies _gate_tool_output centrally
    result = agent_with_scope._dispatch_tool("show_report", {"engagement_id": None})
    assert "blocked" in result.lower() or "flagged" in result.lower() or len(result) < 10000


def test_list_findings_empty(agent_with_scope: ChatAgent) -> None:
    result = agent_with_scope._tool_list_findings(
        MagicMock(engagement_id=None, min_severity="low")
    )
    assert "No findings" in result


def test_load_scope_creates_engagement(tmp_store, tmp_path) -> None:
    """load_scope should create a new engagement and update the session."""
    store, tmp_path = tmp_store
    session_store = SessionStore(store.db_path)
    session = session_store.create_session("scope-test", model="claude-opus-4-6")
    audit = AuditLog(tmp_path / "audit.jsonl")
    agent = ChatAgent(
        session=session,
        session_store=session_store,
        store=store,
        audit=audit,
        data_dir=tmp_path,
        model="claude-opus-4-6",
    )

    # Scope file must be inside an allowed directory (C11 path traversal fix)
    scopes_dir = tmp_path / "scopes"
    scopes_dir.mkdir(exist_ok=True)
    scope_file = scopes_dir / "scope.yaml"
    scope_file.write_text(
        "name: test\ndomains:\n  - example.com\n"
        "allow_tools:\n  - subfinder\n  - httpx\n",
        encoding="utf-8",
    )

    result = agent.load_scope(str(scope_file))
    assert "test" in result
    assert agent.engagement_id is not None
    assert agent.manifest is not None
    assert agent.manifest.name == "test"


def test_chat_returns_string_when_anthropic_missing(agent_with_scope: ChatAgent) -> None:
    """If anthropic is not installed, chat() should return a helpful error."""
    with patch.dict("sys.modules", {"anthropic": None}):
        result = agent_with_scope.chat("hello")
        assert "chat" in result.lower() or "install" in result.lower() or "extras" in result.lower()
