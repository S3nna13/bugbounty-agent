from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from BUGBOUNTY_AGENT.agents.pool import AgentTask
from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
from BUGBOUNTY_AGENT.policy.audit import AuditLog
from BUGBOUNTY_AGENT.policy.engine import PolicyEngine
from BUGBOUNTY_AGENT.policy.guards import guard_tool
from BUGBOUNTY_AGENT.policy.schema import ScopeManifest


@dataclass
class ReconAgent:
    manifest: ScopeManifest
    store: EvidenceStore
    audit: AuditLog
    engagement_id: str
    data_dir: Path

    def run(self, task: AgentTask) -> str:
        policy = PolicyEngine(self.manifest)
        steps: list[str] = []
        if not guard_tool(policy, self.audit, self.engagement_id, task.tool, steps):
            return f"recon_blocked:{task.tool}"
        d = policy.allow_target_host(task.target)
        if not d.allowed:
            return f"recon_out_of_scope:{task.target}"
        wd = self.data_dir / "recon" / re.sub(r"[^a-zA-Z0-9_-]", "_", task.target)
        wd.mkdir(parents=True, exist_ok=True)
        self.audit.append("agent_recon_start",
                          {"tool": task.tool, "target": task.target,
                           "engagement_id": self.engagement_id})
        try:
            if task.tool == "subfinder":
                from BUGBOUNTY_AGENT.tools.adapters.recon import run_subfinder
                r = run_subfinder(task.target, wd)
                return f"recon_ok:{task.target}:exit={r.exit_code}"
        except FileNotFoundError:
            return f"recon_skip:{task.tool}_not_found"
        except Exception as e:
            return f"recon_error:{e}"
        return f"recon_noop:{task.tool}"
