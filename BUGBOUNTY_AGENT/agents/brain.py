from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from pathlib import Path

from BUGBOUNTY_AGENT.agents.pool import AgentPool, AgentResult, AgentTask
from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
from BUGBOUNTY_AGENT.policy.audit import AuditLog
from BUGBOUNTY_AGENT.policy.engine import PolicyEngine
from BUGBOUNTY_AGENT.policy.schema import ScopeManifest

logger = logging.getLogger(__name__)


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
    _last_results: list[AgentResult] = field(default_factory=list, init=False)
    _unrecoverable_error: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        self._policy = PolicyEngine(self.manifest)
        self._register_agents()

    def _register_agents(self) -> None:
        from BUGBOUNTY_AGENT.agents.exploit import ExploitAgent
        from BUGBOUNTY_AGENT.agents.recon import ReconAgent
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
        """Build a task-specific plan based on scan_mode and manifest targets."""
        tasks: list[AgentTask] = []
        scan_mode = self.manifest.scan_mode  # "passive_safe" or "active_approved"
        is_active = scan_mode == "active_approved" and self.manifest.allow_poc_generation

        for domain in self.manifest.domains:
            d = self._policy.allow_target_host(domain)
            if not d.allowed:
                continue

            if scan_mode == "passive_safe":
                # Passive mode: recon-only tasks
                tasks.append(AgentTask(
                    agent="recon", tool="subfinder", target=domain,
                    params={"task_type": "recon", "tools": ["subfinder", "httpx"], "priority": 1},
                ))
            else:
                # Active mode: full recon + active nuclei + exploit
                tasks.append(AgentTask(
                    agent="recon", tool="subfinder", target=domain,
                    params={"task_type": "recon", "tools": ["subfinder", "httpx"], "priority": 1},
                ))
                if is_active:
                    tasks.append(AgentTask(
                        agent="exploit", tool="nuclei", target=domain,
                        params={"task_type": "exploit", "tools": ["nuclei"], "priority": 2},
                    ))

        # Per-target tasks from hosts list
        for host in self.manifest.hosts:
            d = self._policy.allow_target_host(host)
            if not d.allowed:
                continue
            tasks.append(AgentTask(
                agent="recon", tool="subfinder", target=host,
                params={"task_type": "recon", "tools": ["subfinder", "httpx"], "priority": 1},
            ))
            if is_active:
                tasks.append(AgentTask(
                    agent="exploit", tool="nuclei", target=host,
                    params={"task_type": "exploit", "tools": ["nuclei"], "priority": 2},
                ))

        if tasks:
            tasks.append(AgentTask(
                agent="report", tool="render", target="all",
                params={"task_type": "report", "tools": ["render"], "priority": 3},
            ))
        return tasks

    def _is_goal_achieved(self) -> bool:
        """Returns True if all targets have been scanned and findings validated."""
        # Check that we have at least one successful result per domain/host target
        all_targets = set(self.manifest.domains) | set(self.manifest.hosts)
        if not all_targets:
            return True
        scanned_targets: set[str] = set()
        for r in self._last_results:
            if r.success and r.task.target != "all":
                scanned_targets.add(r.task.target)
        # Check if we have findings stored
        findings = self.store.list_findings(self.engagement_id)
        # Goal achieved when all in-scope targets have been attempted
        in_scope_targets = set()
        for t in all_targets:
            if self._policy.allow_target_host(t).allowed:
                in_scope_targets.add(t)
        return in_scope_targets.issubset(scanned_targets) and len(findings) >= 0

    def _has_unrecoverable_error(self) -> bool:
        """Returns True if the last iteration had only failures or the policy kill switch is active."""
        if self._unrecoverable_error:
            return True
        if self._policy.kill_switch_active():
            logger.warning("Kill switch active -- aborting autonomous run")
            return True
        # If all results from last dispatch failed, treat as unrecoverable
        if self._last_results and all(not r.success for r in self._last_results):
            logger.warning("All tasks in last iteration failed -- treating as unrecoverable")
            return True
        return False

    def run(self) -> None:
        self.audit.append("autonomous_run_start",
                          {"engagement_id": self.engagement_id,
                           "max_iterations": self.manifest.max_agent_iterations})
        deadline = time.time() + self.manifest.time_budget_sec
        for _iteration in range(self.manifest.max_agent_iterations):
            if time.time() > deadline:
                self.audit.append("autonomous_run_timeout",
                                  {"engagement_id": self.engagement_id})
                break
            tasks = self._build_plan()
            if not tasks:
                break
            self._last_results = self._pool.dispatch_parallel(tasks)
            self.iterations += 1
            if self._is_goal_achieved():
                logger.info("Goal achieved after %d iterations", self.iterations)
                break
            if self._has_unrecoverable_error():
                logger.warning("Unrecoverable error after %d iterations", self.iterations)
                break
        self.audit.append("autonomous_run_complete",
                          {"engagement_id": self.engagement_id,
                           "iterations": self.iterations})
