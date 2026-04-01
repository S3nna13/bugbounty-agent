from pathlib import Path
from BUGBOUNTY_AGENT.agents.brain import EngagementBrain
from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
from BUGBOUNTY_AGENT.policy.audit import AuditLog
from BUGBOUNTY_AGENT.policy.schema import ScopeManifest, RateLimits

def _make_brain(tmp_path: Path) -> EngagementBrain:
    manifest = ScopeManifest(
        name="test", domains=[], allow_tools=[],
        rate_limits=RateLimits(), autonomous_mode=True,
        max_agent_iterations=2, time_budget_sec=30,
    )
    store = EvidenceStore(tmp_path)
    eng = store.create_engagement("test", "scope.yaml")
    audit = AuditLog(tmp_path / "audit.jsonl")
    return EngagementBrain(manifest=manifest, store=store, audit=audit,
                           engagement_id=eng.id, data_dir=tmp_path)

def test_brain_run_completes_empty_scope(tmp_path: Path):
    brain = _make_brain(tmp_path)
    brain.run()

def test_brain_respects_iteration_cap(tmp_path: Path):
    brain = _make_brain(tmp_path)
    brain.run()
    assert brain.iterations <= 2

def test_brain_audits_run_start(tmp_path: Path):
    brain = _make_brain(tmp_path)
    brain.run()
    log = (tmp_path / "audit.jsonl").read_text()
    assert "autonomous_run_start" in log
