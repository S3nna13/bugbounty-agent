"""Scan nodes: nuclei, dalfox, sqlmap, graphql-cop, and ZAP passive spider."""

from __future__ import annotations

import logging
from collections.abc import Callable
from pathlib import Path
from urllib.parse import urlparse

from BUGBOUNTY_AGENT.orchestrator.nodes.state import (
    GraphState,
    RunContext,
    _audit,
    _persist_findings,
    _rate_limit_int,
)
from BUGBOUNTY_AGENT.orchestrator.parsers import (
    parse_commix_stdout,
    parse_corsy_json,
    parse_crlfuzz_txt,
    parse_ffuf_json,
    parse_nikto_json,
    parse_nuclei_jsonl,
    parse_testssl_json,
)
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
                ran = False
                # Run against first few URLs with parameters
                for url_line in urls.read_text(encoding="utf-8", errors="replace").splitlines()[:5]:
                    url_line = url_line.strip()
                    if "?" in url_line and guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "commix", steps, target=url_line):
                        cr = tools.run_commix(url_line, wd_cmdi)
                        ctx.store.add_tool_run(ctx.engagement_id, "commix", " ".join(cr.argv)[:500], cr.exit_code, cr.stdout_path, cr.stderr_path, cr.duration_ms)
                        _persist_findings(ctx, parse_commix_stdout(wd_cmdi / "commix.stdout", ctx.engagement_id))
                        ran = True
                steps.append("commix_ok" if ran else "commix_skip:no_matching_urls")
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
                ran = False
                for url_line in urls.read_text(encoding="utf-8", errors="replace").splitlines()[:5]:
                    url_line = url_line.strip()
                    if "?" in url_line and guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "tplmap", steps, target=url_line):
                        tr = tools.run_tplmap(url_line, wd_ssti)
                        ctx.store.add_tool_run(ctx.engagement_id, "tplmap", " ".join(tr.argv)[:500], tr.exit_code, tr.stdout_path, tr.stderr_path, tr.duration_ms)
                        ran = True
                steps.append("tplmap_ok" if ran else "tplmap_skip:no_matching_urls")
            except FileNotFoundError as e:
                steps.append(f"tplmap_skip:{e}")

        # CRLFuzz — CRLF injection (active_approved only — sends injection payloads)
        if (manifest.crlf_enabled
                and manifest.scan_mode == "active_approved"
                and ctx.approve_active_scan
                and urls.exists()
                and guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "crlfuzz", steps)):
            wd_crlf = ctx.data_dir / "crlfuzz"
            wd_crlf.mkdir(parents=True, exist_ok=True)
            try:
                cr = tools.run_crlfuzz(urls, wd_crlf)
                ctx.store.add_tool_run(ctx.engagement_id, "crlfuzz", " ".join(cr.argv)[:500], cr.exit_code, cr.stdout_path, cr.stderr_path, cr.duration_ms)
                _persist_findings(ctx, parse_crlfuzz_txt(wd_crlf / "crlfuzz.txt", ctx.engagement_id))
                steps.append("crlfuzz_ok")
            except FileNotFoundError as e:
                steps.append(f"crlfuzz_skip:{e}")

        # Corsy — CORS misconfiguration (active_approved only — sends injection payloads)
        if (manifest.cors_enabled
                and manifest.scan_mode == "active_approved"
                and ctx.approve_active_scan
                and urls.exists()
                and guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "corsy", steps)):
            wd_cors = ctx.data_dir / "corsy"
            wd_cors.mkdir(parents=True, exist_ok=True)
            try:
                cr = tools.run_corsy(urls, wd_cors)
                ctx.store.add_tool_run(ctx.engagement_id, "corsy", " ".join(cr.argv)[:500], cr.exit_code, cr.stdout_path, cr.stderr_path, cr.duration_ms)
                _persist_findings(ctx, parse_corsy_json(wd_cors / "corsy.json", ctx.engagement_id))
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
                ran = False
                for url_line in urls.read_text(encoding="utf-8", errors="replace").splitlines()[:3]:
                    url_line = url_line.strip()
                    if url_line and guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "xsstrike", steps, target=url_line):
                        xr = tools.run_xsstrike(url_line, wd_xss2)
                        ctx.store.add_tool_run(ctx.engagement_id, "xsstrike", " ".join(xr.argv)[:500], xr.exit_code, xr.stdout_path, xr.stderr_path, xr.duration_ms)
                        ran = True
                steps.append("xsstrike_ok" if ran else "xsstrike_skip:no_matching_urls")
            except FileNotFoundError as e:
                steps.append(f"xsstrike_skip:{e}")

        # --- Remaining v6 tool expansions ---

        # Smuggler — HTTP request smuggling (active_approved only)
        if (manifest.smuggling_enabled
                and manifest.scan_mode == "active_approved"
                and ctx.approve_active_scan
                and urls.exists()
                and guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "smuggler", steps)):
            wd_smug = ctx.data_dir / "smuggler"
            wd_smug.mkdir(parents=True, exist_ok=True)
            try:
                ran = False
                for url_line in urls.read_text(encoding="utf-8", errors="replace").splitlines()[:3]:
                    url_line = url_line.strip()
                    if url_line and guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "smuggler", steps, target=url_line):
                        sr = tools.run_smuggler(url_line, wd_smug)
                        ctx.store.add_tool_run(ctx.engagement_id, "smuggler", " ".join(sr.argv)[:500], sr.exit_code, sr.stdout_path, sr.stderr_path, sr.duration_ms)
                        ran = True
                steps.append("smuggler_ok" if ran else "smuggler_skip:no_matching_urls")
            except FileNotFoundError as e:
                steps.append(f"smuggler_skip:{e}")

        # SSRFmap — SSRF testing (active_approved only)
        if (manifest.ssrf_enabled
                and manifest.scan_mode == "active_approved"
                and ctx.approve_active_scan
                and urls.exists()
                and guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "ssrfmap", steps)):
            wd_ssrf = ctx.data_dir / "ssrfmap"
            wd_ssrf.mkdir(parents=True, exist_ok=True)
            try:
                ran = False
                for url_line in urls.read_text(encoding="utf-8", errors="replace").splitlines()[:3]:
                    url_line = url_line.strip()
                    if "?" in url_line and guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "ssrfmap", steps, target=url_line):
                        sr = tools.run_ssrfmap(url_line, wd_ssrf)
                        ctx.store.add_tool_run(ctx.engagement_id, "ssrfmap", " ".join(sr.argv)[:500], sr.exit_code, sr.stdout_path, sr.stderr_path, sr.duration_ms)
                        ran = True
                steps.append("ssrfmap_ok" if ran else "ssrfmap_skip:no_matching_urls")
            except FileNotFoundError as e:
                steps.append(f"ssrfmap_skip:{e}")

        # ffuf — content discovery
        if (manifest.fuzz_enabled
                and urls.exists()
                and guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "ffuf", steps)):
            wd_fuzz = ctx.data_dir / "ffuf"
            wd_fuzz.mkdir(parents=True, exist_ok=True)
            try:
                # Use first URL as base for fuzzing
                first_url = ""
                for line in urls.read_text(encoding="utf-8", errors="replace").splitlines():
                    line = line.strip()
                    if line.startswith("http"):
                        first_url = line
                        break
                if first_url:
                    fuzz_url = first_url.rstrip("/") + "/FUZZ"
                    wordlist = ctx.data_dir / "wordlist.txt"
                    if wordlist.exists():
                        fr = tools.run_ffuf(fuzz_url, wordlist, wd_fuzz, rate_limit=_rate_limit_int(manifest))
                        ctx.store.add_tool_run(ctx.engagement_id, "ffuf", " ".join(fr.argv)[:500], fr.exit_code, fr.stdout_path, fr.stderr_path, fr.duration_ms)
                        _persist_findings(ctx, parse_ffuf_json(wd_fuzz / "ffuf.json", ctx.engagement_id))
                        steps.append("ffuf_ok")
                    else:
                        steps.append("ffuf_skip:no_wordlist")
                else:
                    steps.append("ffuf_skip:no_http_url")
            except FileNotFoundError as e:
                steps.append(f"ffuf_skip:{e}")

        # Nikto — web server scanning
        if (manifest.nikto_enabled
                and urls.exists()
                and guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "nikto", steps)):
            wd_nikto = ctx.data_dir / "nikto"
            wd_nikto.mkdir(parents=True, exist_ok=True)
            try:
                first_url = ""
                for line in urls.read_text(encoding="utf-8", errors="replace").splitlines():
                    line = line.strip()
                    if line.startswith("http"):
                        first_url = line
                        break
                if first_url and guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "nikto", steps, target=first_url):
                    nr = tools.run_nikto(first_url, wd_nikto)
                    ctx.store.add_tool_run(ctx.engagement_id, "nikto", " ".join(nr.argv)[:500], nr.exit_code, nr.stdout_path, nr.stderr_path, nr.duration_ms)
                    _persist_findings(ctx, parse_nikto_json(wd_nikto / "nikto.json", ctx.engagement_id))
                    steps.append("nikto_ok")
                else:
                    steps.append("nikto_skip:no_http_url")
            except FileNotFoundError as e:
                steps.append(f"nikto_skip:{e}")

        # JWT Tool — JWT testing (requires JWTs found in scan output)
        if (manifest.jwt_enabled
                and guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "jwt_tool", steps)):
            wd_jwt = ctx.data_dir / "jwt_tool"
            wd_jwt.mkdir(parents=True, exist_ok=True)
            # JWT tokens would be extracted from scan results — placeholder for integration
            steps.append("jwt_tool_ready")

        # testssl.sh — TLS configuration
        if (manifest.tls_enabled
                and urls.exists()
                and guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "testssl.sh", steps)):
            wd_tls = ctx.data_dir / "testssl"
            wd_tls.mkdir(parents=True, exist_ok=True)
            try:
                first_url = ""
                for line in urls.read_text(encoding="utf-8", errors="replace").splitlines():
                    line = line.strip()
                    if line.startswith("https://"):
                        first_url = line
                        break
                if first_url:
                    parsed_url = urlparse(first_url)
                    host = parsed_url.hostname or ""
                    if parsed_url.port and parsed_url.port != 443:
                        host = f"{host}:{parsed_url.port}"
                    if host:
                        tr = tools.run_testssl(host, wd_tls)
                        ctx.store.add_tool_run(ctx.engagement_id, "testssl.sh", " ".join(tr.argv)[:500], tr.exit_code, tr.stdout_path, tr.stderr_path, tr.duration_ms)
                        _persist_findings(ctx, parse_testssl_json(wd_tls / "testssl.json", ctx.engagement_id))
                        steps.append("testssl_ok")
                else:
                    steps.append("testssl_skip:no_https_url")
            except FileNotFoundError as e:
                steps.append(f"testssl_skip:{e}")

        # WhatWeb — technology fingerprinting
        if urls.exists() and guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "whatweb", steps):
            wd_ww = ctx.data_dir / "whatweb"
            wd_ww.mkdir(parents=True, exist_ok=True)
            try:
                first_url = ""
                for line in urls.read_text(encoding="utf-8", errors="replace").splitlines():
                    line = line.strip()
                    if line.startswith("http"):
                        first_url = line
                        break
                if first_url and guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "whatweb", steps, target=first_url):
                    wr = tools.run_whatweb(first_url, wd_ww)
                    ctx.store.add_tool_run(ctx.engagement_id, "whatweb", " ".join(wr.argv)[:500], wr.exit_code, wr.stdout_path, wr.stderr_path, wr.duration_ms)
                    steps.append("whatweb_ok")
            except FileNotFoundError as e:
                steps.append(f"whatweb_skip:{e}")

        # S3Scanner — cloud bucket enumeration
        if (manifest.cloud_enum_enabled
                and guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "s3scanner", steps)):
            wd_s3 = ctx.data_dir / "s3scanner"
            wd_s3.mkdir(parents=True, exist_ok=True)
            bucket_file = ctx.data_dir / "buckets.txt"
            if bucket_file.exists():
                try:
                    sr = tools.run_s3scanner(bucket_file, wd_s3)
                    ctx.store.add_tool_run(ctx.engagement_id, "s3scanner", " ".join(sr.argv)[:500], sr.exit_code, sr.stdout_path, sr.stderr_path, sr.duration_ms)
                    steps.append("s3scanner_ok")
                except FileNotFoundError as e:
                    steps.append(f"s3scanner_skip:{e}")
            else:
                steps.append("s3scanner_skip:no_bucket_file")

        # LinkFinder — JS endpoint extraction
        if urls.exists() and guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "linkfinder", steps):
            wd_lf = ctx.data_dir / "linkfinder"
            wd_lf.mkdir(parents=True, exist_ok=True)
            try:
                for url_line in urls.read_text(encoding="utf-8", errors="replace").splitlines()[:3]:
                    url_line = url_line.strip()
                    if url_line and guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "linkfinder", steps, target=url_line):
                        lr = tools.run_linkfinder(url_line, wd_lf)
                        ctx.store.add_tool_run(ctx.engagement_id, "linkfinder", " ".join(lr.argv)[:500], lr.exit_code, lr.stdout_path, lr.stderr_path, lr.duration_ms)
                steps.append("linkfinder_ok")
            except FileNotFoundError as e:
                steps.append(f"linkfinder_skip:{e}")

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
