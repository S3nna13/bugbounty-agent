"""LangGraph orchestration for an engagement (MVP linear DAG)."""

from __future__ import annotations

import concurrent.futures
import operator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, TypedDict

from langgraph.graph import END, START, StateGraph

from BUGBOUNTY_AGENT.evidence.models import FindingRecord
from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
from BUGBOUNTY_AGENT.ingest.sarif import sarif_results_to_findings
from BUGBOUNTY_AGENT.orchestrator.parsers import parse_dnsx_jsonl, parse_naabu_jsonl, parse_nuclei_jsonl
from BUGBOUNTY_AGENT.orchestrator.zap_alerts import parse_zap_summary_json
from BUGBOUNTY_AGENT.policy.audit import AuditLog
from BUGBOUNTY_AGENT.policy.engine import PolicyEngine
from BUGBOUNTY_AGENT.policy.guards import guard_tool
from BUGBOUNTY_AGENT.policy.nuclei_params import nuclei_effective_options
from BUGBOUNTY_AGENT.policy.schema import ScopeManifest
from BUGBOUNTY_AGENT.reporting.report import render_report
from BUGBOUNTY_AGENT.tools.adapters.crawl import merge_katana_urls, run_katana
from BUGBOUNTY_AGENT.tools.adapters.dns import run_dnsx
from BUGBOUNTY_AGENT.tools.adapters.url_enum import run_gau
from BUGBOUNTY_AGENT.tools.adapters.param_discovery import run_arjun
from BUGBOUNTY_AGENT.tools.adapters.screenshot import run_gowitness
from BUGBOUNTY_AGENT.tools.adapters.recon import run_httpx, run_subfinder
from BUGBOUNTY_AGENT.tools.adapters.scan import run_nuclei, run_semgrep, run_trivy_fs
from BUGBOUNTY_AGENT.tools.adapters.secrets import run_gitleaks
from BUGBOUNTY_AGENT.tools.adapters.xss import run_dalfox
from BUGBOUNTY_AGENT.tools.adapters.sqli import run_sqlmap
from BUGBOUNTY_AGENT.tools.adapters.graphql import run_graphql_cop, detect_graphql_endpoints
from BUGBOUNTY_AGENT.tools.adapters.zap_scan import run_zap_passive_spider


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


def node_validate(state: GraphState) -> GraphState:
    return state


def make_recon_node(ctx: RunContext):
    def _node(state: GraphState) -> GraphState:
        steps = list(state.get("steps") or [])
        manifest = ctx.manifest
        rl = _rate_limit_int(manifest)
        for domain in manifest.domains:
            d = ctx.policy.allow_target_host(domain)
            if not d.allowed:
                steps.append(f"skip_domain_policy:{domain}:{d.reason}")
                continue
            wd = ctx.data_dir / "recon" / domain.replace(".", "_")
            wd.mkdir(parents=True, exist_ok=True)
            if not guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "subfinder", steps):
                continue
            try:
                r = run_subfinder(domain, wd, rate_limit=rl)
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
                    if not guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "httpx", steps):
                        continue
                    hr = run_httpx(hosts_file, wd, rate_limit=rl)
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

                    # dnsx — resolve DNS records, detect subdomain takeover candidates
                    if guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "dnsx", steps):
                        try:
                            dr = run_dnsx(hosts_file, wd, rate_limit=rl)
                            ctx.store.add_tool_run(
                                ctx.engagement_id,
                                "dnsx",
                                " ".join(dr.argv)[:500],
                                dr.exit_code,
                                dr.stdout_path,
                                dr.stderr_path,
                                dr.duration_ms,
                            )
                            dnsx_out = wd / "dnsx.jsonl"
                            ctx.findings.extend(parse_dnsx_jsonl(dnsx_out, ctx.engagement_id))
                            steps.append("dnsx_ok")
                        except FileNotFoundError as de:
                            steps.append(f"dnsx_skip:{de}")

                    # katana — deep crawl to extend URL list for nuclei
                    if out_urls.exists() and guard_tool(
                        ctx.policy, ctx.audit, ctx.engagement_id, "katana", steps
                    ):
                        try:
                            kr = run_katana(out_urls, wd, rate_limit=rl)
                            ctx.store.add_tool_run(
                                ctx.engagement_id,
                                "katana",
                                " ".join(kr.argv)[:500],
                                kr.exit_code,
                                kr.stdout_path,
                                kr.stderr_path,
                                kr.duration_ms,
                            )
                            new_urls = merge_katana_urls(wd / "katana.jsonl", ctx.data_dir / "urls.txt")
                            steps.append(f"katana_ok:{new_urls}_new_urls")
                        except FileNotFoundError as ke:
                            steps.append(f"katana_skip:{ke}")

                    # gau — historical URL enumeration (Wayback, AlienVault, CommonCrawl, URLScan)
                    if out_urls.exists() and guard_tool(
                        ctx.policy, ctx.audit, ctx.engagement_id, "gau", steps
                    ):
                        try:
                            gr = run_gau(domain, wd)
                            ctx.store.add_tool_run(
                                ctx.engagement_id, "gau",
                                " ".join(gr.argv)[:500],
                                gr.exit_code, gr.stdout_path, gr.stderr_path, gr.duration_ms,
                            )
                            steps.append("gau_ok")
                        except FileNotFoundError as e:
                            steps.append(f"gau_skip:{e}")

                    # arjun — parameter discovery on crawled URLs
                    if out_urls.exists() and guard_tool(
                        ctx.policy, ctx.audit, ctx.engagement_id, "arjun", steps
                    ):
                        try:
                            ar = run_arjun(out_urls, wd, rate_limit=rl)
                            ctx.store.add_tool_run(
                                ctx.engagement_id, "arjun",
                                " ".join(ar.argv)[:500],
                                ar.exit_code, ar.stdout_path, ar.stderr_path, ar.duration_ms,
                            )
                            steps.append("arjun_ok")
                        except FileNotFoundError as e:
                            steps.append(f"arjun_skip:{e}")

                    # gowitness — screenshot all discovered URLs for visual recon
                    if out_urls.exists() and guard_tool(
                        ctx.policy, ctx.audit, ctx.engagement_id, "gowitness", steps
                    ):
                        try:
                            gwr = run_gowitness(out_urls, wd)
                            ctx.store.add_tool_run(
                                ctx.engagement_id, "gowitness",
                                " ".join(gwr.argv)[:500],
                                gwr.exit_code, gwr.stdout_path, gwr.stderr_path, gwr.duration_ms,
                            )
                            steps.append("gowitness_ok")
                        except FileNotFoundError as e:
                            steps.append(f"gowitness_skip:{e}")

                steps.append(f"recon_ok:{domain}")
            except FileNotFoundError as e:
                steps.append(f"recon_skip:{domain}:{e}")
        # Return only changed keys so parallel fan-out doesn't trigger
        # InvalidUpdateError on un-annotated fields (scope_path, etc.).
        return {"steps": steps}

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
        opts = nuclei_effective_options(manifest, ctx.approve_active_scan)
        for n in opts.notes:
            steps.append(f"nuclei_note:{n}")
        if (
            manifest.scan_mode == "active_approved"
            and ctx.approve_active_scan
        ):
            _audit(
                ctx,
                "active_scan_approved",
                {
                    "scope_mode": manifest.scan_mode,
                    "approval_ref": manifest.approval_ref,
                },
            )
        elif manifest.scan_mode == "active_approved" and not ctx.approve_active_scan:
            _audit(
                ctx,
                "active_scan_using_passive_defaults",
                {"reason": "cli_flag_missing"},
            )
        wd = ctx.data_dir / "nuclei"
        wd.mkdir(parents=True, exist_ok=True)
        if not guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "nuclei", steps):
            state["steps"] = steps
            return state
        rl = _rate_limit_int(manifest)
        nt = list(manifest.nuclei_tags_allowlist) if manifest.nuclei_tags_allowlist else []
        if manifest.engagement_profile == "api":
            nt = list(dict.fromkeys([*nt, "api"]))
        tags_arg = nt or None
        try:
            r = run_nuclei(
                urls,
                wd,
                rate_limit=rl,
                tags=tags_arg,
                severities=opts.severities,
                exclude_tags=opts.exclude_tags or None,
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

        # Dalfox XSS — only when xss_enabled and active_approved
        if (manifest.xss_enabled
                and manifest.scan_mode == "active_approved"
                and ctx.approve_active_scan
                and urls.exists()
                and guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "dalfox", steps)):
            wd_xss = ctx.data_dir / "dalfox"
            wd_xss.mkdir(parents=True, exist_ok=True)
            try:
                dr = run_dalfox(urls, wd_xss)
                ctx.store.add_tool_run(
                    ctx.engagement_id, "dalfox",
                    " ".join(dr.argv)[:500],
                    dr.exit_code, dr.stdout_path, dr.stderr_path, dr.duration_ms,
                )
                steps.append("dalfox_ok")
            except FileNotFoundError as e:
                steps.append(f"dalfox_skip:{e}")

        # sqlmap SQLi — only when sqli_enabled and active_approved
        if (manifest.sqli_enabled
                and manifest.scan_mode == "active_approved"
                and ctx.approve_active_scan
                and urls.exists()
                and guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "sqlmap", steps)):
            wd_sqli = ctx.data_dir / "sqlmap"
            wd_sqli.mkdir(parents=True, exist_ok=True)
            try:
                sr = run_sqlmap(urls, wd_sqli, level=manifest.sqli_level, risk=manifest.sqli_level)
                ctx.store.add_tool_run(
                    ctx.engagement_id, "sqlmap",
                    " ".join(sr.argv)[:500],
                    sr.exit_code, sr.stdout_path, sr.stderr_path, sr.duration_ms,
                )
                steps.append("sqlmap_ok")
            except FileNotFoundError as e:
                steps.append(f"sqlmap_skip:{e}")

        # graphql-cop — auto-detect GraphQL endpoints, run when graphql_enabled
        if (manifest.graphql_enabled
                and urls.exists()
                and guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "graphql-cop", steps)):
            all_urls = urls.read_text(encoding="utf-8", errors="replace").splitlines()
            gql_endpoints = detect_graphql_endpoints([u.strip() for u in all_urls if u.strip()])
            for ep in gql_endpoints[:5]:  # cap at 5 to avoid time blowout
                wd_gql = ctx.data_dir / "graphql"
                wd_gql.mkdir(parents=True, exist_ok=True)
                try:
                    gr = run_graphql_cop(ep, wd_gql)
                    ctx.store.add_tool_run(
                        ctx.engagement_id, "graphql-cop",
                        " ".join(gr.argv)[:500],
                        gr.exit_code, gr.stdout_path, gr.stderr_path, gr.duration_ms,
                    )
                    steps.append(f"graphql_cop_ok:{ep}")
                except FileNotFoundError as e:
                    steps.append(f"graphql_cop_skip:{e}")
                    break

        state["steps"] = steps
        return state

    return _node


def make_sast_node(ctx: RunContext):
    def _node(state: GraphState) -> GraphState:
        steps = list(state.get("steps") or [])
        code = state.get("code_path")
        if not code:
            steps.append("sast_skip:no_code_path")
            return {"steps": steps}
        cp = Path(code)
        if not cp.exists():
            steps.append("sast_skip:path_missing")
            return {"steps": steps}
        wd = ctx.data_dir / "sast"
        wd.mkdir(parents=True, exist_ok=True)
        if guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "semgrep", steps):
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
                sf = wd / "semgrep.sarif"
                ctx.findings.extend(
                    sarif_results_to_findings(sf, ctx.engagement_id, "semgrep")
                )
            except FileNotFoundError as e:
                steps.append(f"semgrep_skip:{e}")
        if guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "trivy", steps):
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
                tf = wd / "trivy.sarif"
                ctx.findings.extend(
                    sarif_results_to_findings(tf, ctx.engagement_id, "trivy")
                )
            except FileNotFoundError as e:
                steps.append(f"trivy_skip:{e}")
        if guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "gitleaks", steps):
            try:
                gr = run_gitleaks(cp, wd)
                ctx.store.add_tool_run(
                    ctx.engagement_id,
                    "gitleaks",
                    " ".join(gr.argv)[:500],
                    gr.exit_code,
                    gr.stdout_path,
                    gr.stderr_path,
                    gr.duration_ms,
                )
                gf = wd / "gitleaks.sarif"
                ctx.findings.extend(
                    sarif_results_to_findings(gf, ctx.engagement_id, "gitleaks")
                )
            except FileNotFoundError as e:
                steps.append(f"gitleaks_skip:{e}")
        if guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "trufflehog", steps):
            try:
                from BUGBOUNTY_AGENT.tools.adapters.secrets import run_trufflehog
                thr = run_trufflehog(cp, wd)
                ctx.store.add_tool_run(
                    ctx.engagement_id, "trufflehog",
                    " ".join(thr.argv)[:500],
                    thr.exit_code, thr.stdout_path, thr.stderr_path, thr.duration_ms,
                )
                steps.append("trufflehog_ok")
            except FileNotFoundError as e:
                steps.append(f"trufflehog_skip:{e}")
        steps.append("sast_attempted")
        return {"steps": steps}

    return _node


def make_dynamic_node(ctx: RunContext):
    """ZAP passive spider + alerts (optional; requires ZAP_PROXY and first http URL)."""

    def _node(state: GraphState) -> GraphState:
        steps = list(state.get("steps") or [])
        urls = ctx.data_dir / "urls.txt"
        if not urls.exists():
            steps.append("zap_skip:no_urls")
            state["steps"] = steps
            return state
        first = ""
        for line in urls.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if line.lower().startswith("http"):
                first = line
                break
        if not first:
            steps.append("zap_skip:no_http_url")
            state["steps"] = steps
            return state
        if not guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "zap", steps):
            state["steps"] = steps
            return state
        wd = ctx.data_dir / "zap"
        wd.mkdir(parents=True, exist_ok=True)
        try:
            r = run_zap_passive_spider(first, wd)
            ctx.store.add_tool_run(
                ctx.engagement_id,
                "zap",
                " ".join(r.argv)[:500],
                r.exit_code,
                r.stdout_path,
                r.stderr_path,
                r.duration_ms,
            )
            zp = Path(r.stdout_path)
            ctx.findings.extend(parse_zap_summary_json(zp, ctx.engagement_id))
            steps.append("zap_ok" if r.exit_code == 0 else f"zap_exit:{r.exit_code}")
        except OSError as e:
            steps.append(f"zap_skip:{e}")
        state["steps"] = steps
        return state

    return _node


def make_report_node(ctx: RunContext):
    def _node(state: GraphState) -> GraphState:
        findings = list(ctx.findings)

        # ML enrichment — extracts CWEs, scores vuln likelihood (no-ops if transformers missing)
        try:
            from BUGBOUNTY_AGENT.ml.triage import enrich_finding_with_ml
            findings = [enrich_finding_with_ml(f) for f in findings]
        except Exception:
            pass

        # Deduplication — exact hash first, then semantic if sentence-transformers installed
        try:
            from BUGBOUNTY_AGENT.ml.dedup import deduplicate_findings
            findings = deduplicate_findings(findings)
        except Exception:
            pass

        # Optional threat intel enrichment (requires manifest flags + API keys)
        if ctx.manifest.threat_intel_enabled:
            try:
                from BUGBOUNTY_AGENT.tools.adapters.threat_intel import enrich_finding
                enriched = []
                for f in findings:
                    enriched.append(
                        enrich_finding(f, ctx.policy, ctx.audit, ctx.engagement_id)
                    )
                findings = enriched
            except Exception:
                pass  # Never fail report generation due to threat intel errors

        # CVE intelligence enrichment (NVD + EPSS + CISA KEV)
        if ctx.manifest.nvd_enabled or ctx.manifest.epss_enabled or ctx.manifest.kev_enabled:
            try:
                from BUGBOUNTY_AGENT.intel.engine import CVEIntelEngine
                intel_engine = CVEIntelEngine(
                    kev_enabled=ctx.manifest.kev_enabled,
                    epss_enabled=ctx.manifest.epss_enabled,
                    nvd_enabled=ctx.manifest.nvd_enabled,
                )
                findings = intel_engine.bulk_enrich(findings)
            except Exception:
                pass  # Never fail report generation due to intel errors

        for f in findings:
            ctx.store.add_finding(f)
        report_p = ctx.data_dir / "report.md"
        render_report(ctx.manifest.name, ctx.store.list_findings(ctx.engagement_id), report_p)
        _audit(ctx, "report_written", {"path": str(report_p)})
        state["report_path"] = str(report_p)
        return state

    return _node


def node_merge(state: GraphState) -> GraphState:
    """Merge node for parallel recon+sast branches.

    LangGraph fan-in: both branches write to 'steps'. This node is a
    no-op pass-through — LangGraph merges list fields automatically when
    using TypedDict state and parallel edges.
    """
    return state


def build_graph(ctx: RunContext):
    """Sequential graph (default). validate → recon → sast → scan → dynamic → report."""
    g = StateGraph(GraphState)
    g.add_node("validate", node_validate)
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


def build_graph_parallel(ctx: RunContext):
    """Parallel graph: recon and SAST run concurrently, then merge before scan.

    validate → [recon ∥ sast] → merge → scan → dynamic → report

    Selected in run_graph() when manifest.rate_limits.max_concurrent_tools >= 2.
    This can reduce total engagement time by ~30-50% when code_path is provided.
    """
    g = StateGraph(GraphState)
    g.add_node("validate", node_validate)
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
            audit.append(
                "engagement_timeout",
                {"seconds": timeout, "engagement_id": engagement_id},
            )
            return {
                **init,
                "steps": (init.get("steps") or [])
                + [f"engagement_timeout_after_{timeout}s"],
                "error": f"engagement_exceeded_max_runtime_seconds:{timeout}",
            }
