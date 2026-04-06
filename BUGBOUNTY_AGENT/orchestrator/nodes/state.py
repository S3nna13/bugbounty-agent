"""Shared state definitions and helpers for orchestrator graph nodes."""

from __future__ import annotations

import logging
import operator
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, Any, TypedDict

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
class ToolBindings:
    run_subfinder: Any
    run_httpx: Any
    run_dnsx: Any
    run_katana: Any
    merge_katana_urls: Any
    run_gau: Any
    run_arjun: Any
    run_gowitness: Any
    run_nuclei: Any
    run_dalfox: Any
    run_sqlmap: Any
    run_graphql_cop: Any
    detect_graphql_endpoints: Any
    run_zap_passive_spider: Any
    run_semgrep: Any
    run_trivy_fs: Any
    run_gitleaks: Any
    run_commix: Any = None
    run_tplmap: Any = None
    run_crlfuzz: Any = None
    run_corsy: Any = None
    run_jwt_tool: Any = None
    run_smuggler: Any = None
    run_ssrfmap: Any = None
    run_ffuf: Any = None
    run_nikto: Any = None
    run_retire: Any = None
    run_whatweb: Any = None
    run_s3scanner: Any = None
    run_linkfinder: Any = None
    run_testssl: Any = None
    run_xsstrike: Any = None
    run_trufflehog: Any = None


def _default_tool_bindings() -> ToolBindings:
    from BUGBOUNTY_AGENT.orchestrator import graph as graph_mod

    return ToolBindings(
        run_subfinder=graph_mod.run_subfinder,
        run_httpx=graph_mod.run_httpx,
        run_dnsx=graph_mod.run_dnsx,
        run_katana=graph_mod.run_katana,
        merge_katana_urls=graph_mod.merge_katana_urls,
        run_gau=graph_mod.run_gau,
        run_arjun=graph_mod.run_arjun,
        run_gowitness=graph_mod.run_gowitness,
        run_nuclei=graph_mod.run_nuclei,
        run_dalfox=graph_mod.run_dalfox,
        run_sqlmap=graph_mod.run_sqlmap,
        run_graphql_cop=graph_mod.run_graphql_cop,
        detect_graphql_endpoints=graph_mod.detect_graphql_endpoints,
        run_zap_passive_spider=graph_mod.run_zap_passive_spider,
        run_semgrep=graph_mod.run_semgrep,
        run_trivy_fs=graph_mod.run_trivy_fs,
        run_gitleaks=graph_mod.run_gitleaks,
        run_commix=graph_mod.run_commix,
        run_tplmap=graph_mod.run_tplmap,
        run_crlfuzz=graph_mod.run_crlfuzz,
        run_corsy=graph_mod.run_corsy,
        run_jwt_tool=graph_mod.run_jwt_tool,
        run_smuggler=graph_mod.run_smuggler,
        run_ssrfmap=graph_mod.run_ssrfmap,
        run_ffuf=graph_mod.run_ffuf,
        run_nikto=graph_mod.run_nikto,
        run_retire=graph_mod.run_retire,
        run_whatweb=graph_mod.run_whatweb,
        run_s3scanner=graph_mod.run_s3scanner,
        run_linkfinder=graph_mod.run_linkfinder,
        run_testssl=graph_mod.run_testssl,
        run_xsstrike=graph_mod.run_xsstrike,
        run_trufflehog=graph_mod.run_trufflehog,
    )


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
    tool_bindings_factory: Any = field(default=_default_tool_bindings, repr=False)

    def tools(self) -> ToolBindings:
        return self.tool_bindings_factory()


def _audit(ctx: RunContext, event: str, payload: dict) -> None:
    ctx.audit.append(event, {**payload, "engagement_id": ctx.engagement_id})


def _rate_limit_int(manifest: ScopeManifest) -> int:
    r = manifest.rate_limits.requests_per_second
    return max(1, min(500, int(round(r))))


def _persist_findings(ctx: RunContext, findings: list[FindingRecord]) -> None:
    """Append findings to in-memory context and persist them immediately.

    Early persistence ensures partial results survive timeouts or later-node
    failures. The report node can still replace the canonical set after
    enrichment and deduplication.
    """
    if not findings:
        return
    with _findings_lock:
        ctx.findings.extend(findings)
        for finding in findings:
            ctx.store.add_finding(finding)
