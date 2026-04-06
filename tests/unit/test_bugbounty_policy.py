"""Policy engine and scope manifest tests."""

from pathlib import Path

from BUGBOUNTY_AGENT.policy.audit import AuditLog
from BUGBOUNTY_AGENT.policy.engine import PolicyEngine
from BUGBOUNTY_AGENT.policy.guards import guard_tool
from BUGBOUNTY_AGENT.policy.schema import ScopeManifest, url_in_scope


def test_url_in_scope_basic():
    m = ScopeManifest(name="t", domains=["example.com"], hosts=[])
    assert url_in_scope(m, "https://sub.example.com/path")
    assert not url_in_scope(m, "https://evil.com")


def test_kill_switch(tmp_path: Path):
    ks = tmp_path / "kill"
    m = ScopeManifest(name="t", domains=["example.com"], kill_switch_file=str(ks))
    eng = PolicyEngine(m)
    assert eng.allow_tool("subfinder").allowed
    ks.write_text("stop", encoding="utf-8")
    assert not eng.allow_tool("subfinder").allowed


def test_guard_tool_denies_and_audits(tmp_path: Path):
    m = ScopeManifest(name="t", domains=["example.com"], allow_tools=["httpx"])
    eng = PolicyEngine(m)
    log = AuditLog(tmp_path / "audit.jsonl")
    steps: list[str] = []
    assert not guard_tool(eng, log, "e1", "subfinder", steps)
    assert any("tool_denied:subfinder:" in s for s in steps)
    lines = log.path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    assert "tool_denied" in lines[0]


def test_audit_append(tmp_path: Path):
    log = AuditLog(tmp_path / "a.jsonl")
    h = log.append("test", {"x": 1})
    assert len(h) == 64  # full SHA-256 hex digest (no longer truncated)
    lines = (tmp_path / "a.jsonl").read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
