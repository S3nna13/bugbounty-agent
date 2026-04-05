"""LangGraph orchestration for an engagement (MVP linear DAG)."""

from __future__ import annotations

import concurrent.futures
import logging
from pathlib import Path
from typing import Any

from langgraph.graph import END, START, StateGraph

from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
from BUGBOUNTY_AGENT.orchestrator.nodes import (  # noqa: F401 — re-exported
    GraphState,
    RunContext,
    make_dynamic_node,
    make_recon_node,
    make_report_node,
    make_sast_node,
    make_scan_node,
    make_validate_node,
)
from BUGBOUNTY_AGENT.orchestrator.nodes.state import (  # noqa: F401
    _audit,
    _findings_lock,
    _rate_limit_int,
)
from BUGBOUNTY_AGENT.policy.audit import AuditLog
from BUGBOUNTY_AGENT.policy.engine import PolicyEngine
from BUGBOUNTY_AGENT.policy.schema import ScopeManifest

# Tool adapter imports — kept here so existing tests can mock.patch them at
# "BUGBOUNTY_AGENT.orchestrator.graph.<tool_func>".  Node modules resolve
# these via sys.modules at call time to pick up any test patches.
from BUGBOUNTY_AGENT.tools.adapters.crawl import merge_katana_urls, run_katana  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.dns import run_dnsx  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.graphql import (  # noqa: F401
    detect_graphql_endpoints,
    run_graphql_cop,
)
from BUGBOUNTY_AGENT.tools.adapters.param_discovery import run_arjun  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.recon import run_httpx, run_subfinder  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.scan import run_nuclei, run_semgrep, run_trivy_fs  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.screenshot import run_gowitness  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.secrets import run_gitleaks, run_trufflehog  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.sqli import run_sqlmap  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.url_enum import run_gau  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.xss import run_dalfox  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.zap_scan import run_zap_passive_spider  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.commix import run_commix  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.ssti import run_tplmap  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.crlf import run_crlfuzz  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.cors import run_corsy  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.jwt import run_jwt_tool  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.smuggling import run_smuggler  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.ssrf import run_ssrfmap  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.fuzz import run_ffuf  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.nikto import run_nikto  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.js_sca import run_retire  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.techfp import run_whatweb  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.cloud import run_s3scanner  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.js_analysis import run_linkfinder  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.tls import run_testssl  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.xsstrike import run_xsstrike  # noqa: F401
from BUGBOUNTY_AGENT.tools.runner import terminate_active_tools

logger = logging.getLogger(__name__)


# Re-export node_validate for backward compatibility
from BUGBOUNTY_AGENT.orchestrator.nodes.validate import node_validate  # noqa: E402, F401


def node_merge(state: GraphState) -> GraphState:
    """Merge node for parallel recon+sast branches.

    Returns only the steps key — LangGraph merges Annotated[list, operator.add]
    fields automatically. Returning non-annotated fields from a fan-in node
    would raise InvalidUpdateError.
    """
    return {"steps": state.get("steps") or []}


def build_graph(ctx: RunContext) -> Any:
    """Sequential graph (default). validate -> recon -> sast -> scan -> dynamic -> report."""
    g = StateGraph(GraphState)
    g.add_node("validate", make_validate_node(ctx))
    g.add_node("recon", make_recon_node(ctx))
    g.add_node("sast", make_sast_node(ctx))
    g.add_node("scan", make_scan_node(ctx))
    g.add_node("dynamic", make_dynamic_node(ctx))
    g.add_node("report", make_report_node(ctx))
    g.add_edge(START, "validate")
    g.add_edge("validate", "recon")
    g.add_edge("recon", "sast")
    g.add_edge("sast", "scan")
    g.add_edge("scan", "dynamic")
    g.add_edge("dynamic", "report")
    g.add_edge("report", END)
    return g.compile()


def build_graph_parallel(ctx: RunContext) -> Any:
    """Parallel graph: recon and SAST run concurrently, then merge before scan.

    validate -> [recon || sast] -> merge -> scan -> dynamic -> report

    Selected in run_graph() when manifest.rate_limits.max_concurrent_tools >= 2.
    This can reduce total engagement time by ~30-50% when code_path is provided.
    """
    g = StateGraph(GraphState)
    g.add_node("validate", make_validate_node(ctx))
    g.add_node("recon", make_recon_node(ctx))
    g.add_node("sast", make_sast_node(ctx))
    g.add_node("merge", node_merge)
    g.add_node("scan", make_scan_node(ctx))
    g.add_node("dynamic", make_dynamic_node(ctx))
    g.add_node("report", make_report_node(ctx))
    g.add_edge(START, "validate")
    g.add_edge("validate", "recon")   # fan-out
    g.add_edge("validate", "sast")    # fan-out (parallel)
    g.add_edge("recon", "merge")      # fan-in
    g.add_edge("sast", "merge")       # fan-in
    g.add_edge("merge", "scan")
    g.add_edge("scan", "dynamic")
    g.add_edge("dynamic", "report")
    g.add_edge("report", END)
    return g.compile()


def run_graph(
    *,
    manifest: ScopeManifest,
    scope_path: str,
    store: EvidenceStore,
    audit: AuditLog,
    engagement_id: str,
    data_dir: Path,
    base_dir: Path,
    code_path: str | None = None,
    approve_active_scan: bool = False,
) -> GraphState:
    if manifest.engagement_profile == "api":
        audit.append(
            "api_profile",
            {
                "openapi_url": manifest.openapi_url,
                "openapi_path": manifest.openapi_path,
            },
        )
    policy = PolicyEngine(manifest)
    ctx = RunContext(
        base_dir=base_dir,
        manifest=manifest,
        policy=policy,
        audit=audit,
        store=store,
        engagement_id=engagement_id,
        data_dir=data_dir,
        approve_active_scan=approve_active_scan,
    )
    # Use parallel graph when max_concurrent_tools >= 2 and code_path provided
    # (parallel is most beneficial when both recon and SAST have work to do)
    use_parallel = (
        manifest.rate_limits.max_concurrent_tools >= 2
        and code_path is not None
    )
    app = build_graph_parallel(ctx) if use_parallel else build_graph(ctx)
    init: GraphState = {
        "scope_path": scope_path,
        "engagement_id": engagement_id,
        "data_dir": str(data_dir),
        "code_path": code_path,
        "steps": [],
    }
    timeout = manifest.max_engagement_runtime_seconds

    def _invoke() -> GraphState:
        return app.invoke(init)

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        fut = pool.submit(_invoke)
        try:
            return fut.result(timeout=timeout)
        except concurrent.futures.TimeoutError:
            terminated = terminate_active_tools()
            fut.cancel()
            # Attempt to shut down the pool immediately, cancelling pending work
            pool.shutdown(wait=False, cancel_futures=True)
            audit.append(
                "engagement_timeout",
                {
                    "seconds": timeout,
                    "engagement_id": engagement_id,
                    "terminated_tool_processes": terminated,
                },
            )
            return {
                **init,
                "steps": (init.get("steps") or [])
                + [f"engagement_timeout_after_{timeout}s"],
                "error": f"engagement_exceeded_max_runtime_seconds:{timeout}",
            }
