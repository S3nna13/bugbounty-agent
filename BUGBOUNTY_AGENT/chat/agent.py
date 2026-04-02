"""Claude-powered chat agent for bb-agent.

Implements the Anthropic agentic tool-use loop, mapping natural language
commands to existing scan functions. All tool dispatches are gated through
PolicyEngine and audited via AuditLog — the LLM is never a trust boundary.
"""

from __future__ import annotations

import json
import traceback
from pathlib import Path
from typing import Any

from BUGBOUNTY_AGENT.chat.session import ChatSession, SessionStore
from BUGBOUNTY_AGENT.chat.tools import TOOL_INPUT_MODELS, TOOL_SCHEMAS
from BUGBOUNTY_AGENT.evidence.models import FindingRecord
from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
from BUGBOUNTY_AGENT.policy.audit import AuditLog
from BUGBOUNTY_AGENT.policy.engine import PolicyEngine
from BUGBOUNTY_AGENT.policy.guards import guard_tool
from BUGBOUNTY_AGENT.policy.schema import ScopeManifest
from BUGBOUNTY_AGENT.safety.redteam import assess_tool_output

_DEFAULT_MODEL = "claude-opus-4-6"

_SYSTEM_TEMPLATE = """You are a bug-bounty assistant operating strictly within authorized scope.

ACTIVE SCOPE: {scope_summary}

RULES:
- You ONLY scan targets listed in the active scope manifest.
- If the user asks you to scan a domain or IP not in scope, refuse and explain why.
- Always call load_scope before any scanning if no scope is loaded.
- Be concise and security-focused. Format findings as Markdown tables when helpful.
- Never suggest or perform actions that would constitute unauthorized access.
- Active scanning (nuclei active mode) requires explicit user acknowledgment.

AVAILABLE TOOLS: {tool_list}
"""


def _scope_summary(manifest: ScopeManifest | None) -> str:
    if manifest is None:
        return "NO SCOPE LOADED — ask the user to provide a scope YAML file."
    domains = ", ".join(manifest.domains) if manifest.domains else "(none)"
    tools = ", ".join(manifest.allow_tools) if manifest.allow_tools else "(none)"
    return (
        f"Name: {manifest.name} | Domains: {domains} | "
        f"Mode: {manifest.scan_mode} | Allowed tools: {tools}"
    )


class ChatAgent:
    """Agentic Claude chat interface wrapping the existing bb-agent pipeline."""

    def __init__(
        self,
        *,
        session: ChatSession,
        session_store: SessionStore,
        store: EvidenceStore,
        audit: AuditLog,
        data_dir: Path,
        manifest: ScopeManifest | None = None,
        engagement_id: str | None = None,
        model: str = _DEFAULT_MODEL,
    ) -> None:
        self.session = session
        self.session_store = session_store
        self.store = store
        self.audit = audit
        self.data_dir = data_dir
        self._data_dir = str(data_dir)
        self.manifest = manifest
        self.engagement_id = engagement_id
        self.model = model
        self._policy: PolicyEngine | None = PolicyEngine(manifest) if manifest else None
        self._scope_path: str | None = None
        self._active_scan_approved: bool = False

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def load_scope(self, scope_yaml: str) -> str:
        """Load a ScopeManifest and create a new engagement. Returns status string."""
        # Constrain path traversal
        resolved = Path(scope_yaml).resolve()
        allowed_dirs = [
            Path.cwd() / "scopes",
            Path.home() / ".bb_agent" / "scopes",
            Path(self._data_dir) / "scopes" if hasattr(self, '_data_dir') else None,
        ]
        allowed_dirs_clean: list[Path] = [d for d in allowed_dirs if d is not None]
        if not any(str(resolved).startswith(str(d)) for d in allowed_dirs_clean):
            # Allow absolute paths that end in .yaml/.yml as a fallback but validate extension
            if resolved.suffix not in {".yaml", ".yml"}:
                raise ValueError(f"Scope file must have .yaml or .yml extension: {resolved}")
            if not resolved.exists():
                raise FileNotFoundError(f"Scope file not found: {resolved}")

        self._scope_path = str(resolved)

        try:
            self.manifest = ScopeManifest.from_yaml(scope_yaml)
        except Exception as exc:
            return f"Failed to load scope: {exc}"
        self._policy = PolicyEngine(self.manifest)
        eng = self.store.create_engagement(
            self.manifest.name, str(Path(scope_yaml).resolve())
        )
        self.engagement_id = eng.id
        self.session_store.update_engagement(self.session.id, eng.id)
        self.data_dir = Path(eng.data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.audit.append(
            "chat_scope_loaded",
            {
                "session_id": self.session.id,
                "scope": scope_yaml,
                "engagement_id": eng.id,
                "name": self.manifest.name,
            },
        )
        return (
            f"Scope loaded: {self.manifest.name}\n"
            f"Domains: {', '.join(self.manifest.domains)}\n"
            f"Engagement ID: {eng.id}\n"
            f"Allowed tools: {', '.join(self.manifest.allow_tools)}"
        )

    def chat(self, user_message: str) -> str:
        """
        Send a message, run the Anthropic agentic tool-use loop, return final text.
        Persists both user and assistant messages to the session store.
        """
        try:
            import anthropic
        except ImportError:
            return (
                "The 'chat' extras are not installed. "
                "Run: pip install 'bugbounty-agent[chat]'"
            )

        self.session_store.append_message(self.session.id, "user", user_message)

        MAX_HISTORY_TURNS = 20
        messages = self.session_store.get_messages(self.session.id)
        # Keep system message (index 0) + last MAX_HISTORY_TURNS messages
        if len(messages) > MAX_HISTORY_TURNS + 1:
            messages = messages[:1] + messages[-(MAX_HISTORY_TURNS):]

        client = anthropic.Anthropic()

        system_prompt = _SYSTEM_TEMPLATE.format(
            scope_summary=_scope_summary(self.manifest),
            tool_list=", ".join(t["name"] for t in TOOL_SCHEMAS),
        )

        self.audit.append(
            "chat_llm_call",
            {
                "session_id": self.session.id,
                "model": self.model,
                "message_count": len(messages),
            },
        )

        # Agentic loop — keep sending until end_turn
        while True:
            response = client.messages.create(
                model=self.model,
                max_tokens=4096,
                system=system_prompt,
                tools=TOOL_SCHEMAS,
                messages=messages,
            )

            self.audit.append(
                "chat_llm_response",
                {
                    "session_id": self.session.id,
                    "stop_reason": response.stop_reason,
                    "input_tokens": response.usage.input_tokens,
                    "output_tokens": response.usage.output_tokens,
                },
            )

            if response.stop_reason == "end_turn":
                # Extract text from response
                text = ""
                for block in response.content:
                    if hasattr(block, "text"):
                        text = block.text
                        break
                self.session_store.append_message(self.session.id, "assistant", text)
                return text

            if response.stop_reason == "tool_use":
                # Build assistant message with all content blocks
                assistant_content = []
                tool_results = []

                for block in response.content:
                    if block.type == "text":
                        assistant_content.append({"type": "text", "text": block.text})
                    elif block.type == "tool_use":
                        assistant_content.append(
                            {
                                "type": "tool_use",
                                "id": block.id,
                                "name": block.name,
                                "input": block.input,
                            }
                        )
                        result = self._dispatch_tool(block.name, block.input)
                        result = self._summarize_tool_output(result, block.name)
                        tool_results.append(
                            {
                                "type": "tool_result",
                                "tool_use_id": block.id,
                                "content": result,
                            }
                        )

                messages.append({"role": "assistant", "content": assistant_content})
                messages.append({"role": "user", "content": tool_results})
            else:
                # Unexpected stop reason — return whatever text we have
                text = ""
                for block in response.content:
                    if hasattr(block, "text"):
                        text += block.text
                self.session_store.append_message(self.session.id, "assistant", text)
                return text

    # ------------------------------------------------------------------
    # Tool dispatch
    # ------------------------------------------------------------------

    def _dispatch_tool(self, tool_name: str, tool_input: dict[str, Any]) -> str:
        """
        Route a tool_use block to the appropriate Python function.
        Returns a string result for inclusion in the tool_result message.
        Every tool that invokes external tools is gated through guard_tool().
        """
        self.audit.append(
            "chat_tool_dispatch",
            {
                "session_id": self.session.id,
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
                result = self.load_scope(validated.scope_yaml)  # type: ignore[attr-defined]
            elif tool_name == "show_scope":
                result = _scope_summary(self.manifest)
            elif tool_name == "show_report":
                result = self._tool_show_report(validated)  # type: ignore[arg-type]
            elif tool_name == "list_findings":
                result = self._tool_list_findings(validated)  # type: ignore[arg-type]
            elif tool_name == "query_findings":
                result = self._tool_query_findings(validated)  # type: ignore[arg-type]
            elif tool_name == "run_recon":
                result = self._tool_run_recon(validated)  # type: ignore[arg-type]
            elif tool_name == "run_nuclei":
                result = self._tool_run_nuclei(validated)  # type: ignore[arg-type]
            elif tool_name == "run_full_engagement":
                result = self._tool_run_full_engagement(validated)  # type: ignore[arg-type]
            else:
                return f"Tool '{tool_name}' registered but not yet dispatched."

            # Centralised safety gate on all tool output
            return self._gate_tool_output(result, tool_name)

        except Exception:
            err = traceback.format_exc()
            self.audit.append(
                "chat_tool_error",
                {"session_id": self.session.id, "tool": tool_name, "error": err[:500]},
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
            return f"[Output flagged ({action}): {check.get('reason')}]\n{output[:500]}"
        return output

    def _summarize_tool_output(self, output: str, tool_name: str) -> str:
        """Truncate large tool outputs to 2000 chars with a summary marker."""
        if len(output) > 2000:
            return f"[{tool_name} output truncated at 2000 chars]\n{output[:2000]}..."
        return output

    # ------------------------------------------------------------------
    # Individual tool implementations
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

    def _tool_show_report(self, args: Any) -> str:
        err = self._require_engagement()
        if err:
            return err
        eid = args.engagement_id or self.engagement_id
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
        eid = args.engagement_id or self.engagement_id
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
                    "session_id": self.session.id,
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
        if not guard_tool(self._policy, self.audit, self.engagement_id, "subfinder", steps):
            return f"Tool denied: subfinder — {steps[-1]}"

        try:
            from BUGBOUNTY_AGENT.tools.adapters.recon import run_subfinder
            r = run_subfinder(domain, wd, rate_limit=rl)
            self.store.add_tool_run(
                self.engagement_id, "subfinder", " ".join(r.argv)[:500],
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
            if not guard_tool(self._policy, self.audit, self.engagement_id, "httpx", steps):
                return f"Tool denied: httpx — {steps[-1]}"
            try:
                from BUGBOUNTY_AGENT.tools.adapters.recon import run_httpx
                hr = run_httpx(hosts_file, wd, rate_limit=rl)
                self.store.add_tool_run(
                    self.engagement_id, "httpx", " ".join(hr.argv)[:500],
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
        if not guard_tool(self._policy, self.audit, self.engagement_id, "nuclei", steps):
            return f"Tool denied: nuclei — {steps[-1]}"

        from BUGBOUNTY_AGENT.policy.nuclei_params import nuclei_effective_options
        opts = nuclei_effective_options(self.manifest, approve_active_cli=False)
        rl = max(1, min(500, int(round(self.manifest.rate_limits.requests_per_second))))
        wd = self.data_dir / "nuclei"
        wd.mkdir(parents=True, exist_ok=True)

        try:
            from BUGBOUNTY_AGENT.tools.adapters.scan import run_nuclei
            from BUGBOUNTY_AGENT.orchestrator.parsers import parse_nuclei_jsonl

            r = run_nuclei(
                urls, wd, rate_limit=rl,
                tags=args.tags or (list(self.manifest.nuclei_tags_allowlist) or None),
                severities=args.severities or opts.severities,
                exclude_tags=opts.exclude_tags or None,
            )
            self.store.add_tool_run(
                self.engagement_id, "nuclei", " ".join(r.argv)[:500],
                r.exit_code, r.stdout_path, r.stderr_path, r.duration_ms,
            )
            nj = wd / "nuclei.jsonl"
            findings = parse_nuclei_jsonl(nj, self.engagement_id)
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
            {"session_id": self.session.id, "engagement_id": self.engagement_id},
        )

        state = run_graph(
            manifest=self.manifest,
            scope_path=self._scope_path or str(Path(self.data_dir / "scope.yaml").resolve()),
            store=self.store,
            audit=self.audit,
            engagement_id=self.engagement_id,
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
