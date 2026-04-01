from __future__ import annotations
import time
from dataclasses import dataclass, field
from pathlib import Path
from BUGBOUNTY_AGENT.agents.pool import AgentPool, AgentTask
from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
from BUGBOUNTY_AGENT.policy.audit import AuditLog
from BUGBOUNTY_AGENT.policy.engine import PolicyEngine
from BUGBOUNTY_AGENT.policy.schema import ScopeManifest

@dataclass
class EngagementBrain:
    manifest: ScopeManifest
    store: EvidenceStore
    audit: AuditLog
    engagement_id: str
    data_dir: Path
    iterations: int = field(default=0, init=False)
    _pool: AgentPool = field(default_factory=AgentPool, init=False)
    _policy: PolicyEngine = field(default=None, init=False)  # type: ignore

    def __post_init__(self) -> None:
        self._policy = PolicyEngine(self.manifest)
        self._register_agents()

    def _register_agents(self) -> None:
        from BUGBOUNTY_AGENT.agents.recon import ReconAgent
        from BUGBOUNTY_AGENT.agents.exploit import ExploitAgent
        from BUGBOUNTY_AGENT.agents.report import ReportAgent
        recon = ReconAgent(manifest=self.manifest, store=self.store,
                           audit=self.audit, engagement_id=self.engagement_id,
                           data_dir=self.data_dir)
        exploit = ExploitAgent(manifest=self.manifest, store=self.store,
                               audit=self.audit, engagement_id=self.engagement_id,
                               data_dir=self.data_dir)
        report = ReportAgent(manifest=self.manifest, store=self.store,
                             audit=self.audit, engagement_id=self.engagement_id,
                             data_dir=self.data_dir)
        self._pool.register("recon", recon.run)
        self._pool.register("exploit", exploit.run)
        self._pool.register("report", report.run)

    def _build_plan(self) -> list[AgentTask]:
        tasks: list[AgentTask] = []
        for domain in self.manifest.domains:
            d = self._policy.allow_target_host(domain)
            if not d.allowed:
                continue
            tasks.append(AgentTask(agent="recon", tool="subfinder", target=domain))
            if self.manifest.allow_poc_generation:
                tasks.append(AgentTask(agent="exploit", tool="nuclei", target=domain))
        if tasks:
            tasks.append(AgentTask(agent="report", tool="render", target="all"))
        return tasks

    def run(self) -> None:
        self.audit.append("autonomous_run_start",
                          {"engagement_id": self.engagement_id,
                           "max_iterations": self.manifest.max_agent_iterations})
        deadline = time.time() + self.manifest.time_budget_sec
        while self.iterations < self.manifest.max_agent_iterations:
            if time.time() > deadline:
                self.audit.append("autonomous_run_timeout",
                                  {"engagement_id": self.engagement_id})
                break
            tasks = self._build_plan()
            if not tasks:
                break
            self._pool.dispatch_parallel(tasks)
            self.iterations += 1
            break  # one planning cycle for base implementation
        self.audit.append("autonomous_run_complete",
                          {"engagement_id": self.engagement_id,
                           "iterations": self.iterations})
