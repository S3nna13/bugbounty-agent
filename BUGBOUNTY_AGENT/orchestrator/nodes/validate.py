"""Validate node: ensure required fields and re-check scope on findings."""

from __future__ import annotations

import logging
from collections.abc import Callable

from BUGBOUNTY_AGENT.orchestrator.nodes.state import (
    GraphState,
    RunContext,
    _findings_lock,
)

logger = logging.getLogger(__name__)


def node_validate(state: GraphState, *, _ctx: RunContext | None = None) -> GraphState:
    """Validate findings: ensure required fields and re-check scope.

    When called from build_graph the _ctx is bound via a closure (see make_validate_node).
    The bare signature is kept for backward compatibility.
    """
    if _ctx is None:
        # No context available -- fall back to pass-through (legacy callers)
        return state
    cleaned: list = []
    removed = 0
    with _findings_lock:
        for f in list(_ctx.findings):
            # Required field check
            if not f.title or not f.description or not f.severity_guess:
                logger.warning(
                    "Dropping finding %s: missing required field (title=%r, description=%r, severity=%r)",
                    f.id, f.title, f.description, f.severity_guess,
                )
                removed += 1
                continue
            # Re-check target host against scope if present in raw data
            target_host = f.raw.get("host") or f.raw.get("target") or ""
            if target_host:
                decision = _ctx.policy.allow_target_host(target_host)
                if not decision.allowed:
                    logger.warning(
                        "Dropping finding %s: target host %r out of scope (%s)",
                        f.id, target_host, decision.reason,
                    )
                    removed += 1
                    continue
            cleaned.append(f)
        _ctx.findings[:] = cleaned
    steps = list(state.get("steps") or [])
    if removed:
        steps.append(f"validate_removed:{removed}")
    steps.append(f"validate_ok:kept={len(cleaned)}")
    return {"steps": steps}


def make_validate_node(ctx: RunContext) -> Callable[[GraphState], GraphState]:
    """Return a validate node that has access to RunContext."""
    def _node(state: GraphState) -> GraphState:
        return node_validate(state, _ctx=ctx)
    return _node
