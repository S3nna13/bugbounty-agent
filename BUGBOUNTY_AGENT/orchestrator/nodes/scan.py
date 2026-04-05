"""Scan nodes: nuclei, dalfox, sqlmap, graphql-cop, and ZAP passive spider."""

from __future__ import annotations

import logging
from collections.abc import Callable
from pathlib import Path

from BUGBOUNTY_AGENT.orchestrator.nodes.state import (
    GraphState,
    RunContext,
    _audit,
    _persist_findings,
    _rate_limit_int,
)
from BUGBOUNTY_AGENT.orchestrator.parsers import parse_nuclei_jsonl
from BUGBOUNTY_AGENT.orchestrator.zap_alerts import parse_zap_summary_json
from BUGBOUNTY_AGENT.policy.guards import guard_tool
from BUGBOUNTY_AGENT.policy.nuclei_params import nuclei_effective_options

logger = logging.getLogger(__name__)


def make_scan_node(ctx: RunContext) -> Callable[[GraphState], GraphState]:
    def _node(state: GraphState) -> GraphState:
        tools = ctx.tools()
        run_nuclei = tools.run_nuclei
        run_dalfox = tools.run_dalfox
        run_sqlmap = tools.run_sqlmap
        run_graphql_cop = tools.run_graphql_cop
        detect_graphql_endpoints = tools.detect_graphql_endpoints

        steps = list(state.get("steps") or [])
        manifest = ctx.manifest
        urls = ctx.data_dir / "urls.txt"
        if not urls.exists():
            steps.append("nuclei_skip:no_urls")
            return {"steps": steps}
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
            return {"steps": steps}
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
            _persist_findings(ctx, parse_nuclei_jsonl(nj, ctx.engagement_id))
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
                sr = run_sqlmap(urls, wd_sqli, level=manifest.sqli_level, risk=manifest.sqli_risk)
                ctx.store.add_tool_run(
                    ctx.engagement_id, "sqlmap",
                    " ".join(sr.argv)[:500],
                    sr.exit_code, sr.stdout_path, sr.stderr_path, sr.duration_ms,
                )
                steps.append("sqlmap_ok")
            except FileNotFoundError as e:
                steps.append(f"sqlmap_skip:{e}")

        # graphql-cop — auto-detect GraphQL endpoints, run when graphql_enabled
        if manifest.graphql_enabled and urls.exists():
            all_urls = urls.read_text(encoding="utf-8", errors="replace").splitlines()
            gql_endpoints = detect_graphql_endpoints([u.strip() for u in all_urls if u.strip()])
            for ep in gql_endpoints[:5]:  # cap at 5 to avoid time blowout
                if not guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "graphql-cop", steps, target=ep):
                    steps.append(f"graphql_cop_oos:{ep}")
                    continue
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

        # --- v6 tool expansions ---

        # Commix — command injection (active_approved only)
        if (manifest.cmdi_enabled
                and manifest.scan_mode == "active_approved"
                and ctx.approve_active_scan
                and urls.exists()
                and guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "commix", steps)):
            wd_cmdi = ctx.data_dir / "commix"
            wd_cmdi.mkdir(parents=True, exist_ok=True)
            try:
                # Run against first few URLs with parameters
                for url_line in urls.read_text(encoding="utf-8", errors="replace").splitlines()[:5]:
                    url_line = url_line.strip()
                    if "?" in url_line and guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "commix", steps, target=url_line):
                        cr = tools.run_commix(url_line, wd_cmdi)
                        ctx.store.add_tool_run(ctx.engagement_id, "commix", " ".join(cr.argv)[:500], cr.exit_code, cr.stdout_path, cr.stderr_path, cr.duration_ms)
                steps.append("commix_ok")
            except FileNotFoundError as e:
                steps.append(f"commix_skip:{e}")

        # tplmap — SSTI (active_approved only)
        if (manifest.ssti_enabled
                and manifest.scan_mode == "active_approved"
                and ctx.approve_active_scan
                and urls.exists()
                and guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "tplmap", steps)):
            wd_ssti = ctx.data_dir / "tplmap"
            wd_ssti.mkdir(parents=True, exist_ok=True)
            try:
                for url_line in urls.read_text(encoding="utf-8", errors="replace").splitlines()[:5]:
                    url_line = url_line.strip()
                    if "?" in url_line and guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "tplmap", steps, target=url_line):
                        tr = tools.run_tplmap(url_line, wd_ssti)
                        ctx.store.add_tool_run(ctx.engagement_id, "tplmap", " ".join(tr.argv)[:500], tr.exit_code, tr.stdout_path, tr.stderr_path, tr.duration_ms)
                steps.append("tplmap_ok")
            except FileNotFoundError as e:
                steps.append(f"tplmap_skip:{e}")

        # CRLFuzz — CRLF injection
        if (manifest.crlf_enabled
                and urls.exists()
                and guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "crlfuzz", steps)):
            wd_crlf = ctx.data_dir / "crlfuzz"
            wd_crlf.mkdir(parents=True, exist_ok=True)
            try:
                cr = tools.run_crlfuzz(urls, wd_crlf)
                ctx.store.add_tool_run(ctx.engagement_id, "crlfuzz", " ".join(cr.argv)[:500], cr.exit_code, cr.stdout_path, cr.stderr_path, cr.duration_ms)
                steps.append("crlfuzz_ok")
            except FileNotFoundError as e:
                steps.append(f"crlfuzz_skip:{e}")

        # Corsy — CORS misconfiguration
        if (manifest.cors_enabled
                and urls.exists()
                and guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "corsy", steps)):
            wd_cors = ctx.data_dir / "corsy"
            wd_cors.mkdir(parents=True, exist_ok=True)
            try:
                cr = tools.run_corsy(urls, wd_cors)
                ctx.store.add_tool_run(ctx.engagement_id, "corsy", " ".join(cr.argv)[:500], cr.exit_code, cr.stdout_path, cr.stderr_path, cr.duration_ms)
                steps.append("corsy_ok")
            except FileNotFoundError as e:
                steps.append(f"corsy_skip:{e}")

        # XSStrike — advanced XSS (active_approved, uses xss_enabled flag)
        if (manifest.xss_enabled
                and manifest.scan_mode == "active_approved"
                and ctx.approve_active_scan
                and urls.exists()
                and guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "xsstrike", steps)):
            wd_xss2 = ctx.data_dir / "xsstrike"
            wd_xss2.mkdir(parents=True, exist_ok=True)
            try:
                for url_line in urls.read_text(encoding="utf-8", errors="replace").splitlines()[:3]:
                    url_line = url_line.strip()
                    if url_line and guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "xsstrike", steps, target=url_line):
                        xr = tools.run_xsstrike(url_line, wd_xss2)
                        ctx.store.add_tool_run(ctx.engagement_id, "xsstrike", " ".join(xr.argv)[:500], xr.exit_code, xr.stdout_path, xr.stderr_path, xr.duration_ms)
                steps.append("xsstrike_ok")
            except FileNotFoundError as e:
                steps.append(f"xsstrike_skip:{e}")

        return {"steps": steps}

    return _node


def make_dynamic_node(ctx: RunContext) -> Callable[[GraphState], GraphState]:
    """ZAP passive spider + alerts (optional; requires ZAP_PROXY and first http URL)."""

    def _node(state: GraphState) -> GraphState:
        run_zap_passive_spider = ctx.tools().run_zap_passive_spider

        steps = list(state.get("steps") or [])
        urls = ctx.data_dir / "urls.txt"
        if not urls.exists():
            steps.append("zap_skip:no_urls")
            return {"steps": steps}
        first = ""
        for line in urls.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if line.lower().startswith("http"):
                first = line
                break
        if not first:
            steps.append("zap_skip:no_http_url")
            return {"steps": steps}
        if not guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "zap", steps, target=first):
            return {"steps": steps}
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
            _persist_findings(ctx, parse_zap_summary_json(zp, ctx.engagement_id))
            steps.append("zap_ok" if r.exit_code == 0 else f"zap_exit:{r.exit_code}")
        except OSError as e:
            steps.append(f"zap_skip:{e}")
        return {"steps": steps}

    return _node
