"""PolicyEngine — approve/deny tool invocations."""

from __future__ import annotations

import logging
from pathlib import Path

from pydantic import BaseModel

from BUGBOUNTY_AGENT.policy.schema import ScopeManifest, host_in_scope, url_in_scope

logger = logging.getLogger(__name__)


class PolicyDecision(BaseModel):
    allowed: bool
    reason: str


class PolicyEngine:
    def __init__(self, manifest: ScopeManifest) -> None:
        self.manifest = manifest

    def kill_switch_active(self) -> bool:
        """Read kill-switch file atomically — avoids TOCTOU race."""
        if not self.manifest.kill_switch_file:
            return False
        try:
            Path(self.manifest.kill_switch_file).read_text(encoding="utf-8")
            return True
        except FileNotFoundError:
            return False
        except OSError as exc:
            logger.warning("Error reading kill-switch file %s: %s", self.manifest.kill_switch_file, exc)
            # If we cannot determine state, assume active for safety
            return True

    def allow_tool(self, tool_name: str) -> PolicyDecision:
        if self.kill_switch_active():
            return PolicyDecision(allowed=False, reason="kill_switch_file_present")
        t = tool_name.lower().strip()
        allowed = {x.lower() for x in self.manifest.allow_tools}
        if t not in allowed:
            return PolicyDecision(allowed=False, reason=f"tool_not_in_allowlist:{t}")
        return PolicyDecision(allowed=True, reason="ok")

    def check_target(self, target: str) -> PolicyDecision:
        """Unified target check: tries URL scope first, falls back to host scope."""
        if self.kill_switch_active():
            return PolicyDecision(allowed=False, reason="kill_switch_file_present")
        # If it looks like a URL, use URL scope check (but not bare CIDRs like 10.0.0.0/24)
        if target.startswith(("http://", "https://", "ws://", "wss://")):
            return self.allow_target_url(target)
        return self.allow_target_host(target)

    def allow_target_url(self, url: str) -> PolicyDecision:
        if self.kill_switch_active():
            return PolicyDecision(allowed=False, reason="kill_switch_file_present")
        try:
            in_scope = url_in_scope(self.manifest, url)
        except (ValueError, TypeError) as exc:
            logger.warning("url_in_scope check failed for %r: %s", url, exc)
            return PolicyDecision(allowed=False, reason=f"scope_check_error:{exc}")
        if not in_scope:
            return PolicyDecision(allowed=False, reason="target_out_of_scope")
        return PolicyDecision(allowed=True, reason="ok")

    def allow_target_host(self, host: str) -> PolicyDecision:
        if self.kill_switch_active():
            return PolicyDecision(allowed=False, reason="kill_switch_file_present")
        try:
            in_scope = host_in_scope(self.manifest, host)
        except (ValueError, TypeError) as exc:
            logger.warning("host_in_scope check failed for %r: %s", host, exc)
            return PolicyDecision(allowed=False, reason=f"scope_check_error:{exc}")
        if not in_scope:
            return PolicyDecision(allowed=False, reason="target_out_of_scope")
        return PolicyDecision(allowed=True, reason="ok")
