"""LangGraph orchestration for an engagement (MVP linear DAG)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import TypedDict

from langgraph.graph import END, START, StateGraph

from BUGBOUNTY_AGENT.evidence.models import FindingRecord
from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
from BUGBOUNTY_AGENT.orchestrator.parsers import parse_nuclei_jsonl
from BUGBOUNTY_AGENT.policy.audit import AuditLog
from BUGBOUNTY_AGENT.policy.engine import PolicyEngine
from BUGBOUNTY_AGENT.policy.schema import ScopeManifest
from BUGBOUNTY_AGENT.reporting.report import render_report
from BUGBOUNTY_AGENT.tools.adapters.recon import run_httpx, run_subfinder
from BUGBOUNTY_AGENT.tools.adapters.scan import run_nuclei, run_semgrep, run_trivy_fs


class GraphState(TypedDict, total=False):
    scope_path: str
    engagement_id: str
    data_dir: str
    code_path: str | None
    steps: list[str]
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


def _audit(ctx: RunContext, event: str, payload: dict) -> None:
    ctx.audit.append(event, {**payload, "engagement_id": ctx.engagement_id})


def node_validate(state: GraphState) -> GraphState:
    return state


def make_recon_node(ctx: RunContext):
    def _node(state: GraphState) -> GraphState:
        steps = list(state.get("steps") or [])
        manifest = ctx.manifest
        for domain in manifest.domains:
            d = ctx.policy.allow_target_host(domain)
            if not d.allowed:
                steps.append(f"skip_domain_policy:{domain}:{d.reason}")
                continue
            wd = ctx.data_dir / "recon" / domain.replace(".", "_")
            wd.mkdir(parents=True, exist_ok=True)
            try:
                r = run_subfinder(domain, wd)
                ctx.store.add_tool_run(
                    ctx.engagement_id,
                    "subfinder",
                    " ".join(r.argv)[:500],
                    r.exit_code,
                    r.stdout_path,
                    r.stderr_path,
                    r.duration_ms,
                )
                hosts_file = wd / "subfinder.txt"
                if hosts_file.exists() and hosts_file.stat().st_size > 0:
                    hr = run_httpx(hosts_file, wd)
                    ctx.store.add_tool_run(
                        ctx.engagement_id,
                        "httpx",
                        " ".join(hr.argv)[:500],
                        hr.exit_code,
                        hr.stdout_path,
                        hr.stderr_path,
                        hr.duration_ms,
                    )
                    out_urls = wd / "httpx.txt"
                    if out_urls.exists():
                        merged = ctx.data_dir / "urls.txt"
                        merged.write_bytes(out_urls.read_bytes())
                steps.append(f"recon_ok:{domain}")
            except FileNotFoundError as e:
                steps.append(f"recon_skip:{domain}:{e}")
        state["steps"] = steps
        return state

    return _node


def make_scan_node(ctx: RunContext):
    def _node(state: GraphState) -> GraphState:
        steps = list(state.get("steps") or [])
        manifest = ctx.manifest
        urls = ctx.data_dir / "urls.txt"
        if not urls.exists():
            steps.append("nuclei_skip:no_urls")
            state["steps"] = steps
            return state
        wd = ctx.data_dir / "nuclei"
        wd.mkdir(parents=True, exist_ok=True)
        try:
            r = run_nuclei(
                urls,
                wd,
                tags=manifest.nuclei_tags_allowlist or None,
                severities=manifest.nuclei_severities,
            )
            ctx.store.add_tool_run(
                ctx.engagement_id,
                "nuclei",
                " ".join(r.argv)[:500],
                r.exit_code,
                r.stdout_path,
                r.stderr_path,
                r.duration_ms,
            )
            nj = wd / "nuclei.jsonl"
            ctx.findings.extend(parse_nuclei_jsonl(nj, ctx.engagement_id))
            steps.append("nuclei_ok")
        except FileNotFoundError as e:
            steps.append(f"nuclei_skip:{e}")
        state["steps"] = steps
        return state

    return _node


def make_sast_node(ctx: RunContext):
    def _node(state: GraphState) -> GraphState:
        steps = list(state.get("steps") or [])
        code = state.get("code_path")
        if not code:
            steps.append("sast_skip:no_code_path")
            state["steps"] = steps
            return state
        cp = Path(code)
        if not cp.exists():
            steps.append("sast_skip:path_missing")
            state["steps"] = steps
            return state
        wd = ctx.data_dir / "sast"
        wd.mkdir(parents=True, exist_ok=True)
        try:
            sr = run_semgrep(cp, wd)
            ctx.store.add_tool_run(
                ctx.engagement_id,
                "semgrep",
                " ".join(sr.argv)[:500],
                sr.exit_code,
                sr.stdout_path,
                sr.stderr_path,
                sr.duration_ms,
            )
        except FileNotFoundError as e:
            steps.append(f"semgrep_skip:{e}")
        try:
            tr = run_trivy_fs(cp, wd)
            ctx.store.add_tool_run(
                ctx.engagement_id,
                "trivy",
                " ".join(tr.argv)[:500],
                tr.exit_code,
                tr.stdout_path,
                tr.stderr_path,
                tr.duration_ms,
            )
        except FileNotFoundError as e:
            steps.append(f"trivy_skip:{e}")
        steps.append("sast_attempted")
        state["steps"] = steps
        return state

    return _node


def make_report_node(ctx: RunContext):
    def _node(state: GraphState) -> GraphState:
        for f in ctx.findings:
            ctx.store.add_finding(f)
        report_p = ctx.data_dir / "report.md"
        render_report(ctx.manifest.name, ctx.store.list_findings(ctx.engagement_id), report_p)
        _audit(ctx, "report_written", {"path": str(report_p)})
        state["report_path"] = str(report_p)
        return state

    return _node


def build_graph(ctx: RunContext):
    g = StateGraph(GraphState)
    g.add_node("validate", node_validate)
    g.add_node("recon", make_recon_node(ctx))
    g.add_node("sast", make_sast_node(ctx))
    g.add_node("scan", make_scan_node(ctx))
    g.add_node("report", make_report_node(ctx))
    g.add_edge(START, "validate")
    g.add_edge("validate", "recon")
    g.add_edge("recon", "sast")
    g.add_edge("sast", "scan")
    g.add_edge("scan", "report")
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
) -> GraphState:
    policy = PolicyEngine(manifest)
    ctx = RunContext(
        base_dir=base_dir,
        manifest=manifest,
        policy=policy,
        audit=audit,
        store=store,
        engagement_id=engagement_id,
        data_dir=data_dir,
    )
    app = build_graph(ctx)
    init: GraphState = {
        "scope_path": scope_path,
        "engagement_id": engagement_id,
        "data_dir": str(data_dir),
        "code_path": code_path,
        "steps": [],
    }
    return app.invoke(init)
