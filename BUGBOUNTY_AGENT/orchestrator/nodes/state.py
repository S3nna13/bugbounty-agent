"""Shared state definitions and helpers for orchestrator graph nodes."""

from __future__ import annotations

import logging
import operator
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, TypedDict

from BUGBOUNTY_AGENT.evidence.models import FindingRecord
from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
from BUGBOUNTY_AGENT.policy.audit import AuditLog
from BUGBOUNTY_AGENT.policy.engine import PolicyEngine
from BUGBOUNTY_AGENT.policy.schema import ScopeManifest

logger = logging.getLogger(__name__)

# Lock protecting ctx.findings from concurrent append in parallel graph mode
_findings_lock = threading.Lock()


class GraphState(TypedDict, total=False):
    scope_path: str
    engagement_id: str
    data_dir: str
    code_path: str | None
    # Annotated with operator.add so parallel branches can both append to steps
    # without LangGraph raising InvalidUpdateError
    steps: Annotated[list[str], operator.add]
    error: str | None
    report_path: str | None


@dataclass
class RunContext:
    base_dir: Path
    manifest: ScopeManifest
    policy: PolicyEngine
    audit: AuditLog
    store: EvidenceStore
    engagement_id: str
    data_dir: Path
    findings: list[FindingRecord] = field(default_factory=list)
    approve_active_scan: bool = False


def _audit(ctx: RunContext, event: str, payload: dict) -> None:
    ctx.audit.append(event, {**payload, "engagement_id": ctx.engagement_id})


def _rate_limit_int(manifest: ScopeManifest) -> int:
    r = manifest.rate_limits.requests_per_second
    return max(1, min(500, int(round(r))))
