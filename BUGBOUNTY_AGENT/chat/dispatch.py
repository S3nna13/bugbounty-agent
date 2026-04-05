"""Tool dispatch logic extracted from ChatAgent.

ToolDispatcher routes tool_use blocks to Python functions, validates inputs,
gates output through safety checks, and audits every dispatch.
"""

from __future__ import annotations

import traceback
from pathlib import Path
from typing import Any

from BUGBOUNTY_AGENT.chat.tools import TOOL_INPUT_MODELS
from BUGBOUNTY_AGENT.evidence.models import FindingRecord
from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
from BUGBOUNTY_AGENT.policy.audit import AuditLog
from BUGBOUNTY_AGENT.policy.engine import PolicyEngine
from BUGBOUNTY_AGENT.policy.guards import guard_tool
from BUGBOUNTY_AGENT.policy.schema import ScopeManifest
from BUGBOUNTY_AGENT.safety.redteam import assess_tool_output


class ToolDispatcher:
    """Routes tool_use blocks to the appropriate Python functions.

    Every tool that invokes external tools is gated through guard_tool().
    """

    def __init__(
        self,
        *,
        store: EvidenceStore,
        audit: AuditLog,
        manifest: ScopeManifest | None,
        policy_engine: PolicyEngine | None,
        engagement_id: str | None,
        data_dir: Path,
        scope_path: str | None,
        active_scan_approved: bool,
        session_id_fn: Any,
    ) -> None:
        self.store = store
        self.audit = audit
        self.manifest = manifest
        self._policy = policy_engine
        self.engagement_id = engagement_id
        self.data_dir = data_dir
        self._scope_path = scope_path
        self._active_scan_approved = active_scan_approved
        # Callable that returns the current session id
        self._session_id_fn = session_id_fn

    @property
    def _session_id(self) -> str:
        return self._session_id_fn()  # type: ignore[no-any-return]

    @property
    def _eid(self) -> str:
        """Return engagement_id, asserting it is set."""
        assert self.engagement_id is not None, "engagement_id required"
        return self.engagement_id

    # ------------------------------------------------------------------
    # Main dispatch
    # ------------------------------------------------------------------

    def dispatch(self, tool_name: str, tool_input: dict[str, Any], *, load_scope_fn: Any = None) -> str:
        """Route a tool_use block to the appropriate Python function.

        Returns a string result for inclusion in the tool_result message.
        ``load_scope_fn`` is called for the ``load_scope`` tool so the
        parent ChatAgent handles scope loading directly.
        """
        self.audit.append(
            "chat_tool_dispatch",
            {
                "session_id": self._session_id,
                "tool": tool_name,
                "engagement_id": self.engagement_id,
            },
        )

        # Validate input model
        model_cls = TOOL_INPUT_MODELS.get(tool_name)
        if model_cls is None:
            return f"Unknown tool: {tool_name}"
        try:
            validated = model_cls.model_validate(tool_input)
        except Exception as exc:
            return f"Invalid tool input: {exc}"

        try:
            if tool_name == "load_scope":
                result = load_scope_fn(validated.scope_yaml)  # type: ignore[union-attr]
            elif tool_name == "show_scope":
                from BUGBOUNTY_AGENT.chat.context import scope_summary
                result = scope_summary(self.manifest)
            elif tool_name == "show_report":
                result = self._tool_show_report(validated)
            elif tool_name == "list_findings":
                result = self._tool_list_findings(validated)
            elif tool_name == "query_findings":
                result = self._tool_query_findings(validated)
            elif tool_name == "run_recon":
                result = self._tool_run_recon(validated)
            elif tool_name == "run_nuclei":
                result = self._tool_run_nuclei(validated)
            elif tool_name == "run_full_engagement":
                result = self._tool_run_full_engagement(validated)
            else:
                return f"Tool '{tool_name}' registered but not yet dispatched."

            # Centralised safety gate on all tool output
            return self._gate_tool_output(result, tool_name)

        except Exception:
            err = traceback.format_exc()
            self.audit.append(
                "chat_tool_error",
                {"session_id": self._session_id, "tool": tool_name, "error": err[:500]},
            )
            return f"Tool error: {err[:300]}"

    # ------------------------------------------------------------------
    # Output helpers
    # ------------------------------------------------------------------

    def _gate_tool_output(self, output: str, tool_name: str) -> str:
        """Run assess_tool_output and block/redact/flag as appropriate."""
        check = assess_tool_output(output)
        action = check.get("action", "allow")
        if action == "block" or check.get("blocked"):
            self.audit.append(
                "tool_output_blocked",
                {"reason": check.get("reason"), "tool": tool_name},
            )
            return f"[Tool output blocked: {check.get('reason', 'policy violation')}]"
        if action in ("audit", "warn"):
            self.audit.append(
                "tool_output_flagged",
                {"reason": check.get("reason"), "action": action, "tool": tool_name},
            )
            return (
                f"[Tool output flagged: {check.get('reason')}. "
                f"Output length: {len(output)} bytes. "
                f"Action: {action}. Raw content withheld from context.]"
            )
        return output

    def _summarize_tool_output(self, output: str, tool_name: str) -> str:
        """Truncate large tool outputs to 2000 chars with a summary marker."""
        if len(output) > 2000:
            return f"[{tool_name} output truncated at 2000 chars]\n{output[:2000]}..."
        return output

    # ------------------------------------------------------------------
    # Precondition helpers
    # ------------------------------------------------------------------

    def _require_scope(self) -> str | None:
        """Return error string if no scope loaded, else None."""
        if self.manifest is None or self._policy is None:
            return "No scope loaded. Use load_scope first."
        return None

    def _require_engagement(self) -> str | None:
        """Return error string if no active engagement, else None."""
        err = self._require_scope()
        if err:
            return err
        if self.engagement_id is None:
            return "No active engagement. Use load_scope first."
        return None

    # ------------------------------------------------------------------
    # Individual tool implementations
    # ------------------------------------------------------------------

    def _tool_show_report(self, args: Any) -> str:
        err = self._require_engagement()
        if err:
            return err
        report_path = self.data_dir / "report.md"
        if not report_path.exists():
            return "No report found. Run a full engagement first."
        content = report_path.read_text(encoding="utf-8")
        # Gate output through safety check
        check = assess_tool_output(content)
        action = check.get("action", "allow")
        if action == "block" or check.get("blocked"):
            self.audit.append("tool_output_blocked", {"reason": check.get("reason"), "tool": "show_report"})
            return f"[Tool output blocked: {check.get('reason', 'policy violation')}]"
        if action in ("audit", "warn"):
            self.audit.append("tool_output_flagged", {"reason": check.get("reason"), "action": action})
            # Redact sensitive portion but allow summary through
            return f"[Output flagged: {check.get('reason')}] " + content[:500]
        return content[:8000]  # Truncate for context window

    def _tool_list_findings(self, args: Any) -> str:
        err = self._require_engagement()
        if err:
            return err
        eid = self._eid
        findings: list[FindingRecord] = self.store.list_findings(eid)
        if not findings:
            return "No findings recorded yet."

        sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, None: 5}
        min_sev = args.min_severity.lower() if args.min_severity else "low"
        min_rank = sev_order.get(min_sev, 3)

        filtered = [
            f for f in findings
            if sev_order.get(f.severity_guess, 4) <= min_rank
        ]

        lines = [f"**{len(filtered)} finding(s)** (min severity: {min_sev})\n"]
        lines.append("| # | Title | Severity | CWEs | Status |")
        lines.append("|---|-------|----------|------|--------|")
        for i, f in enumerate(filtered, 1):
            cwes = ", ".join(f.cwe_ids) if f.cwe_ids else "-"
            lines.append(
                f"| {i} | {f.title[:60]} | {f.severity_guess or '-'} | {cwes} | {f.status} |"
            )
        return "\n".join(lines)

    def _tool_query_findings(self, args: Any) -> str:
        from BUGBOUNTY_AGENT.rag.retrieve import retrieve

        results = retrieve(args.query, top_k=args.top_k)
        if not results:
            return "No relevant knowledge base entries found."

        lines = [f"**RAG results for:** {args.query}\n"]
        for sid, text in results:
            check = assess_tool_output(text)
            if check["blocked"]:
                continue
            lines.append(f"### {sid}\n{text[:600]}\n")
        return "\n".join(lines) or "No safe results found."

    def _tool_run_recon(self, args: Any) -> str:
        err = self._require_engagement()
        if err:
            return err
        assert self.manifest is not None
        assert self._policy is not None

        # Scope check — domain must be in manifest
        domain = args.domain.strip().lower()
        if not any(domain == d.lower() or domain.endswith("." + d.lower()) for d in self.manifest.domains):
            self.audit.append(
                "chat_scope_violation",
                {
                    "session_id": self._session_id,
                    "attempted_domain": domain,
                    "allowed_domains": self.manifest.domains,
                },
            )
            return (
                f"SCOPE VIOLATION: '{domain}' is not in the allowed domains "
                f"({', '.join(self.manifest.domains)}). Cannot proceed."
            )

        steps: list[str] = []
        rl = max(1, min(500, int(round(self.manifest.rate_limits.requests_per_second))))
        wd = self.data_dir / "recon" / domain.replace(".", "_")
        wd.mkdir(parents=True, exist_ok=True)

        output_lines: list[str] = []

        # subfinder
        if not guard_tool(self._policy, self.audit, self._eid, "subfinder", steps):
            return f"Tool denied: subfinder — {steps[-1]}"

        try:
            from BUGBOUNTY_AGENT.tools.adapters.recon import run_subfinder
            r = run_subfinder(domain, wd, rate_limit=rl)
            self.store.add_tool_run(
                self._eid, "subfinder", " ".join(r.argv)[:500],
                r.exit_code, r.stdout_path, r.stderr_path, r.duration_ms,
            )
            hosts_file = wd / "subfinder.txt"
            count = len(hosts_file.read_text(encoding="utf-8").splitlines()) if hosts_file.exists() else 0
            output_lines.append(f"subfinder: {count} subdomains discovered")
        except FileNotFoundError:
            output_lines.append("subfinder: not found on PATH (skipped)")

        # httpx
        hosts_file = wd / "subfinder.txt"
        if hosts_file.exists() and hosts_file.stat().st_size > 0:
            if not guard_tool(self._policy, self.audit, self._eid, "httpx", steps):
                return f"Tool denied: httpx — {steps[-1]}"
            try:
                from BUGBOUNTY_AGENT.tools.adapters.recon import run_httpx
                hr = run_httpx(hosts_file, wd, rate_limit=rl)
                self.store.add_tool_run(
                    self._eid, "httpx", " ".join(hr.argv)[:500],
                    hr.exit_code, hr.stdout_path, hr.stderr_path, hr.duration_ms,
                )
                out_urls = wd / "httpx.txt"
                if out_urls.exists():
                    merged = self.data_dir / "urls.txt"
                    merged.write_bytes(out_urls.read_bytes())
                    url_count = len(out_urls.read_text(encoding="utf-8").splitlines())
                    output_lines.append(f"httpx: {url_count} live HTTP endpoints probed")
            except FileNotFoundError:
                output_lines.append("httpx: not found on PATH (skipped)")

        return "\n".join(output_lines) or "Recon complete (no output)."

    def _tool_run_nuclei(self, args: Any) -> str:
        err = self._require_engagement()
        if err:
            return err
        assert self.manifest is not None
        assert self._policy is not None

        urls = self.data_dir / "urls.txt"
        if not urls.exists():
            return "No URLs file found. Run recon first."

        steps: list[str] = []
        if not guard_tool(self._policy, self.audit, self._eid, "nuclei", steps):
            return f"Tool denied: nuclei — {steps[-1]}"

        from BUGBOUNTY_AGENT.policy.nuclei_params import nuclei_effective_options
        opts = nuclei_effective_options(self.manifest, approve_active_cli=self._active_scan_approved)
        rl = max(1, min(500, int(round(self.manifest.rate_limits.requests_per_second))))
        wd = self.data_dir / "nuclei"
        wd.mkdir(parents=True, exist_ok=True)

        try:
            from BUGBOUNTY_AGENT.orchestrator.parsers import parse_nuclei_jsonl
            from BUGBOUNTY_AGENT.tools.adapters.scan import run_nuclei

            r = run_nuclei(
                urls, wd, rate_limit=rl,
                tags=args.tags or (list(self.manifest.nuclei_tags_allowlist) or None),
                severities=args.severities or opts.severities,
                exclude_tags=opts.exclude_tags or None,
            )
            self.store.add_tool_run(
                self._eid, "nuclei", " ".join(r.argv)[:500],
                r.exit_code, r.stdout_path, r.stderr_path, r.duration_ms,
            )
            nj = wd / "nuclei.jsonl"
            findings = parse_nuclei_jsonl(nj, self._eid)
            for f in findings:
                self.store.add_finding(f)

            raw_output = nj.read_text(encoding="utf-8", errors="replace") if nj.exists() else ""
            check = assess_tool_output(raw_output)
            if check["blocked"]:
                return f"Nuclei output blocked by safety check: {check['reason']}"

            return f"nuclei: {len(findings)} finding(s) recorded. Severities: {[f.severity_guess for f in findings]}"
        except FileNotFoundError:
            return "nuclei: not found on PATH. Install from https://github.com/projectdiscovery/nuclei"

    def _tool_run_full_engagement(self, args: Any) -> str:
        err = self._require_engagement()
        if err:
            return err
        assert self.manifest is not None

        from BUGBOUNTY_AGENT.orchestrator.graph import run_graph

        self.audit.append(
            "chat_full_engagement_start",
            {"session_id": self._session_id, "engagement_id": self.engagement_id},
        )

        state = run_graph(
            manifest=self.manifest,
            scope_path=self._scope_path or str(Path(self.data_dir / "scope.yaml").resolve()),
            store=self.store,
            audit=self.audit,
            engagement_id=self._eid,
            data_dir=self.data_dir,
            base_dir=self.data_dir.parent,
            approve_active_scan=self._active_scan_approved,
        )

        steps = state.get("steps") or []
        report = state.get("report_path", "")
        error = state.get("error", "")

        result = f"Full engagement complete.\nSteps: {len(steps)}\nReport: {report}"
        if error:
            result += f"\nError: {error}"
        return result
