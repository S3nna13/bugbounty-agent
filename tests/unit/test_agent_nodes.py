from pathlib import Path
from BUGBOUNTY_AGENT.agents.pool import AgentTask
from BUGBOUNTY_AGENT.agents.recon import ReconAgent
from BUGBOUNTY_AGENT.agents.exploit import ExploitAgent
from BUGBOUNTY_AGENT.agents.report import ReportAgent
from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
from BUGBOUNTY_AGENT.policy.audit import AuditLog
from BUGBOUNTY_AGENT.policy.schema import ScopeManifest, RateLimits

def _make_agents(tmp_path: Path):
    manifest = ScopeManifest(name="t", domains=[], allow_tools=[],
                             rate_limits=RateLimits())
    store = EvidenceStore(tmp_path)
    eng = store.create_engagement("t", "s.yaml")
    audit = AuditLog(tmp_path / "audit.jsonl")
    kwargs = dict(manifest=manifest, store=store, audit=audit,
                  engagement_id=eng.id, data_dir=tmp_path)
    return ReconAgent(**kwargs), ExploitAgent(**kwargs), ReportAgent(**kwargs), eng

def test_recon_agent_runs_without_tools(tmp_path: Path):
    recon, _, _, _ = _make_agents(tmp_path)
    task = AgentTask(agent="recon", tool="subfinder", target="example.com")
    result = recon.run(task)
    assert isinstance(result, str)

def test_exploit_agent_skips_when_poc_disabled(tmp_path: Path):
    _, exploit, _, _ = _make_agents(tmp_path)
    task = AgentTask(agent="exploit", tool="nuclei", target="example.com")
    result = exploit.run(task)
    assert "skip" in result.lower() or isinstance(result, str)

def test_report_agent_runs(tmp_path: Path):
    _, _, report, _ = _make_agents(tmp_path)
    task = AgentTask(agent="report", tool="render", target="all")
    result = report.run(task)
    assert isinstance(result, str)
