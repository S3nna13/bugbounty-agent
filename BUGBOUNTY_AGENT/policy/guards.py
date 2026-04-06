"""Policy guards — deny-by-default tool invocation checks with audit."""

from __future__ import annotations

import logging

from BUGBOUNTY_AGENT.policy.audit import AuditLog
from BUGBOUNTY_AGENT.policy.engine import PolicyEngine

logger = logging.getLogger(__name__)


def guard_tool(
    policy: PolicyEngine,
    audit: AuditLog,
    engagement_id: str,
    tool_name: str,
    steps: list[str],
    *,
    target: str | None = None,
    host: str | None = None,
    domain: str | None = None,
) -> bool:
    """Return True if *tool_name* may run; append step and audit on deny.

    Also validates the target/host/domain against the policy engine's scope
    check when any of those keyword arguments are provided.
    """
    # 1. Check if the tool itself is allowed
    d = policy.allow_tool(tool_name)
    if not d.allowed:
        steps.append(f"tool_denied:{tool_name}:{d.reason}")
        audit.append(
            "tool_denied",
            {"tool": tool_name, "reason": d.reason, "engagement_id": engagement_id},
        )
        return False

    # 2. Validate target scope — use the first non-None value
    scope_target = next((v for v in (target, host, domain) if v is not None), None)
    if scope_target is not None:
        if not scope_target.strip():
            reason = f"empty_target_rejected:{tool_name}"
            steps.append(reason)
            audit.append(
                "target_denied",
                {
                    "tool": tool_name,
                    "target": repr(scope_target),
                    "reason": "empty_target",
                    "engagement_id": engagement_id,
                },
            )
            return False
        try:
            td = policy.check_target(scope_target)
        except Exception as exc:
            logger.warning("Scope check raised for target %r: %s", scope_target, exc)
            reason = f"scope_check_error:{scope_target}:{exc}"
            steps.append(reason)
            audit.append(
                "target_denied",
                {
                    "tool": tool_name,
                    "target": scope_target,
                    "reason": f"scope_check_error:{exc}",
                    "engagement_id": engagement_id,
                },
            )
            return False
        if not td.allowed:
            reason = f"target_denied:{scope_target}:{td.reason}"
            steps.append(reason)
            audit.append(
                "target_denied",
                {
                    "tool": tool_name,
                    "target": scope_target,
                    "reason": td.reason,
                    "engagement_id": engagement_id,
                },
            )
            return False
    else:
        # No target provided at all — log but allow through
        logger.debug("guard_tool called for %s without target/host/domain", tool_name)

    return True
