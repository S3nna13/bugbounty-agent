"""Orchestrator respects tool allowlist."""

from pathlib import Path

from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
from BUGBOUNTY_AGENT.orchestrator.graph import run_graph
from BUGBOUNTY_AGENT.policy.audit import AuditLog
from BUGBOUNTY_AGENT.policy.schema import ScopeManifest


def test_subfinder_denied_when_not_in_allow_tools(tmp_path: Path):
    manifest = ScopeManifest(
        name="deny-test",
        domains=["example.com"],
        hosts=[],
        allow_tools=[],
    )
    store = EvidenceStore(tmp_path)
    audit = AuditLog(tmp_path / "audit.jsonl")
    eng = store.create_engagement("deny-test", "inline")
    state = run_graph(
        manifest=manifest,
        scope_path="inline",
        store=store,
        audit=audit,
        engagement_id=eng.id,
        data_dir=Path(eng.data_dir),
        base_dir=tmp_path,
        code_path=None,
    )
    steps = state.get("steps") or []
    assert any(s.startswith("tool_denied:subfinder:") for s in steps)
