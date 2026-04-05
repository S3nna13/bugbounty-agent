"""SAST node: semgrep, trivy, gitleaks, trufflehog static analysis."""

from __future__ import annotations

import logging
import sys
import types
from collections.abc import Callable
from pathlib import Path

from BUGBOUNTY_AGENT.ingest.sarif import sarif_results_to_findings
from BUGBOUNTY_AGENT.orchestrator.nodes.state import (
    GraphState,
    RunContext,
    _findings_lock,
)
from BUGBOUNTY_AGENT.policy.guards import guard_tool

logger = logging.getLogger(__name__)


def _graph_mod() -> types.ModuleType:
    """Late-bound reference to the graph module so mock.patch targets work."""
    return sys.modules["BUGBOUNTY_AGENT.orchestrator.graph"]


def make_sast_node(ctx: RunContext) -> Callable[[GraphState], GraphState]:
    def _node(state: GraphState) -> GraphState:
        # Resolve tool functions through graph module for test-patch compatibility
        _g = _graph_mod()
        run_semgrep = _g.run_semgrep
        run_trivy_fs = _g.run_trivy_fs
        run_gitleaks = _g.run_gitleaks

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
                with _findings_lock:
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
                with _findings_lock:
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
                with _findings_lock:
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
