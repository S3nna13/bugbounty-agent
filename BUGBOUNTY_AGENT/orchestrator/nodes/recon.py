"""Recon node: subdomain enumeration, HTTP probing, DNS, crawling, and more."""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from pathlib import Path

from BUGBOUNTY_AGENT.orchestrator.nodes.state import (
    GraphState,
    RunContext,
    _persist_findings,
    _rate_limit_int,
)
from BUGBOUNTY_AGENT.orchestrator.parsers import parse_dnsx_jsonl
from BUGBOUNTY_AGENT.policy.guards import guard_tool
from BUGBOUNTY_AGENT.policy.schema import host_in_scope

logger = logging.getLogger(__name__)


def make_recon_node(ctx: RunContext) -> Callable[[GraphState], GraphState]:
    def _node(state: GraphState) -> GraphState:
        tools = ctx.tools()
        run_subfinder = tools.run_subfinder
        run_httpx = tools.run_httpx
        run_dnsx = tools.run_dnsx
        run_katana = tools.run_katana
        run_gau = tools.run_gau
        run_arjun = tools.run_arjun
        run_gowitness = tools.run_gowitness
        merge_katana_urls = tools.merge_katana_urls

        steps = list(state.get("steps") or [])
        manifest = ctx.manifest
        rl = _rate_limit_int(manifest)
        for domain in manifest.domains:
            d = ctx.policy.allow_target_host(domain)
            if not d.allowed:
                steps.append(f"skip_domain_policy:{domain}:{d.reason}")
                continue
            wd = ctx.data_dir / "recon" / re.sub(r"[^a-zA-Z0-9_-]", "_", domain)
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
                    # Re-validate subfinder output against scope policy
                    raw_hosts = hosts_file.read_text(encoding="utf-8", errors="replace").splitlines()
                    in_scope_hosts = []
                    for sub in raw_hosts:
                        sub = sub.strip()
                        if not sub:
                            continue
                        if host_in_scope(ctx.manifest, sub):
                            in_scope_hosts.append(sub)
                        else:
                            logger.warning("Dropping out-of-scope subdomain from subfinder: %s", sub)
                            steps.append(f"subfinder_oos_drop:{sub}")
                    # Rewrite hosts file with only in-scope subdomains
                    hosts_file.write_text("\n".join(in_scope_hosts) + "\n" if in_scope_hosts else "", encoding="utf-8")
                    if not in_scope_hosts:
                        steps.append(f"subfinder_all_oos:{domain}")
                        continue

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
                        # Append to domain-namespaced file to avoid overwrite race
                        domain_urls = ctx.data_dir / f"urls_{domain.replace('.', '_')}.txt"
                        domain_urls.write_bytes(out_urls.read_bytes())
                        # Append to merged urls.txt and deduplicate
                        merged = ctx.data_dir / "urls.txt"
                        with open(merged, "a", encoding="utf-8") as fh:
                            fh.write(out_urls.read_text(encoding="utf-8", errors="replace"))
                        # Deduplicate while preserving order
                        existing = merged.read_text(encoding="utf-8", errors="replace").splitlines()
                        seen: set[str] = set()
                        deduped: list[str] = []
                        for u in existing:
                            u_stripped = u.strip()
                            if u_stripped and u_stripped not in seen:
                                seen.add(u_stripped)
                                deduped.append(u_stripped)
                        merged.write_text("\n".join(deduped) + "\n" if deduped else "", encoding="utf-8")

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
                            _persist_findings(
                                ctx, parse_dnsx_jsonl(dnsx_out, ctx.engagement_id)
                            )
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
                            # Scope-filter gau output before merging into URL pipeline
                            from BUGBOUNTY_AGENT.policy.schema import url_in_scope as _url_in_scope
                            gau_out_path = Path(gr.stdout_path) if gr.stdout_path else None
                            if gau_out_path and gau_out_path.is_file():
                                raw_gau = gau_out_path.read_text(
                                    encoding="utf-8", errors="replace"
                                ).splitlines()
                                in_scope_urls = []
                                dropped = 0
                                for u in raw_gau:
                                    u = u.strip()
                                    if not u:
                                        continue
                                    if _url_in_scope(ctx.manifest, u):
                                        in_scope_urls.append(u)
                                    else:
                                        dropped += 1
                                if dropped:
                                    steps.append(f"gau_oos_dropped:{dropped}")
                                    logger.warning(
                                        "Dropped %d out-of-scope URLs from gau output", dropped
                                    )
                                # Merge in-scope gau URLs into urls.txt
                                if in_scope_urls:
                                    merged = ctx.data_dir / "urls.txt"
                                    with open(merged, "a", encoding="utf-8") as fh:
                                        fh.write("\n".join(in_scope_urls) + "\n")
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
