"""PolicyEngine — approve/deny tool invocations."""

from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel

from BUGBOUNTY_AGENT.policy.schema import ScopeManifest, host_in_scope, url_in_scope


class PolicyDecision(BaseModel):
    allowed: bool
    reason: str


class PolicyEngine:
    def __init__(self, manifest: ScopeManifest) -> None:
        self.manifest = manifest

    def kill_switch_active(self) -> bool:
        if not self.manifest.kill_switch_file:
            return False
        return Path(self.manifest.kill_switch_file).exists()

    def allow_tool(self, tool_name: str) -> PolicyDecision:
        if self.kill_switch_active():
            return PolicyDecision(allowed=False, reason="kill_switch_file_present")
        t = tool_name.lower().strip()
        allowed = {x.lower() for x in self.manifest.allow_tools}
        if t not in allowed:
            return PolicyDecision(allowed=False, reason=f"tool_not_in_allowlist:{t}")
        return PolicyDecision(allowed=True, reason="ok")

    def allow_target_url(self, url: str) -> PolicyDecision:
        if self.kill_switch_active():
            return PolicyDecision(allowed=False, reason="kill_switch_file_present")
        if not url_in_scope(self.manifest, url):
            return PolicyDecision(allowed=False, reason="target_out_of_scope")
        return PolicyDecision(allowed=True, reason="ok")

    def allow_target_host(self, host: str) -> PolicyDecision:
        if self.kill_switch_active():
            return PolicyDecision(allowed=False, reason="kill_switch_file_present")
        if not host_in_scope(self.manifest, host):
            return PolicyDecision(allowed=False, reason="target_out_of_scope")
        return PolicyDecision(allowed=True, reason="ok")
