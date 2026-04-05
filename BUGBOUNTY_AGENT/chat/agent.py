"""Claude-powered chat agent for bb-agent.

Implements the Anthropic agentic tool-use loop, mapping natural language
commands to existing scan functions. All tool dispatches are gated through
PolicyEngine and audited via AuditLog — the LLM is never a trust boundary.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from BUGBOUNTY_AGENT.chat.context import ChatContext, scope_summary
from BUGBOUNTY_AGENT.chat.dispatch import ToolDispatcher
from BUGBOUNTY_AGENT.chat.session import ChatSession, SessionStore
from BUGBOUNTY_AGENT.chat.tools import TOOL_SCHEMAS
from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
from BUGBOUNTY_AGENT.policy.audit import AuditLog
from BUGBOUNTY_AGENT.policy.engine import PolicyEngine
from BUGBOUNTY_AGENT.policy.schema import ScopeManifest

_DEFAULT_MODEL = "claude-opus-4-6"
MAX_AGENT_TURNS = 25

# Backward-compat re-exports for anything that imported from agent.py
_scope_summary = scope_summary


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

        # Composed helpers
        self._context = ChatContext(
            data_dir=data_dir,
            session_store=session_store,
        )
        self._dispatcher = ToolDispatcher(
            store=store,
            audit=audit,
            manifest=manifest,
            policy_engine=self._policy,
            engagement_id=engagement_id,
            data_dir=data_dir,
            scope_path=None,
            active_scan_approved=False,
            session_id_fn=lambda: self.session.id,
        )

    # ------------------------------------------------------------------
    # Internal: keep dispatcher in sync with agent state
    # ------------------------------------------------------------------

    def _sync_dispatcher(self) -> None:
        """Push mutable agent state into the dispatcher."""
        self._dispatcher.manifest = self.manifest
        self._dispatcher._policy = self._policy
        self._dispatcher.engagement_id = self.engagement_id
        self._dispatcher.data_dir = self.data_dir
        self._dispatcher._scope_path = self._scope_path
        self._dispatcher._active_scan_approved = self._active_scan_approved

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def load_scope(self, scope_yaml: str) -> str:
        """Load a ScopeManifest and create a new engagement. Returns status string."""
        try:
            # Reject symlinks to prevent scope-file hijacking
            raw_path = Path(scope_yaml)
            if raw_path.is_symlink():
                raise ValueError(f"Scope file must not be a symlink (security policy): {scope_yaml}")

            resolved = raw_path.resolve()
            # Jail scope files to current working directory or data_dir
            allowed_roots = [Path.cwd().resolve(), self.data_dir.resolve()]
            if not any(str(resolved).startswith(str(root)) for root in allowed_roots):
                raise ValueError(
                    f"Scope file must be under the working directory or data directory: {scope_yaml}"
                )
            manifest, policy, eng_id, s_path, new_data_dir = (
                self._context.load_scope(
                    scope_yaml,
                    store=self.store,
                    audit=self.audit,
                    session_id=self.session.id,
                    current_data_dir=self.data_dir,
                )
            )
        except Exception as exc:
            return f"Failed to load scope: {exc}"

        # Update agent state
        self.manifest = manifest
        self._policy = policy
        self.engagement_id = eng_id
        self._scope_path = s_path
        self.data_dir = new_data_dir
        self._sync_dispatcher()

        return (
            f"Scope loaded: {self.manifest.name}\n"
            f"Domains: {', '.join(self.manifest.domains)}\n"
            f"Engagement ID: {eng_id}\n"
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
        self._sync_dispatcher()

        messages = self._context.get_truncated_messages(self.session.id)

        client = anthropic.Anthropic()

        system_prompt = self._context.build_system_prompt(self.manifest)

        self.audit.append(
            "chat_llm_call",
            {
                "session_id": self.session.id,
                "model": self.model,
                "message_count": len(messages),
            },
        )

        # Agentic loop — keep sending until end_turn (capped at MAX_AGENT_TURNS)
        iterations = 0
        while iterations < MAX_AGENT_TURNS:
            iterations += 1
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
                        result = self._dispatcher.dispatch(
                            block.name, block.input, load_scope_fn=self.load_scope
                        )
                        result = self._dispatcher._summarize_tool_output(
                            result, block.name
                        )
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

        # Loop exhausted — hit iteration limit
        limit_msg = (
            f"Agentic loop reached the maximum iteration limit ({MAX_AGENT_TURNS}). "
            "Stopping to prevent runaway execution."
        )
        self.session_store.append_message(self.session.id, "assistant", limit_msg)
        self.audit.append(
            "chat_loop_limit_reached",
            {"session_id": self.session.id, "iterations": MAX_AGENT_TURNS},
        )
        return limit_msg

    # ------------------------------------------------------------------
    # Backward-compatible delegation to ToolDispatcher
    # ------------------------------------------------------------------
    # Tests and REPL code call these directly on the agent instance.

    def _dispatch_tool(self, tool_name: str, tool_input: dict[str, Any]) -> str:
        self._sync_dispatcher()
        return self._dispatcher.dispatch(
            tool_name, tool_input, load_scope_fn=self.load_scope
        )

    def _gate_tool_output(self, output: str, tool_name: str) -> str:
        return self._dispatcher._gate_tool_output(output, tool_name)

    def _summarize_tool_output(self, output: str, tool_name: str) -> str:
        return self._dispatcher._summarize_tool_output(output, tool_name)

    def _require_scope(self) -> str | None:
        self._sync_dispatcher()
        return self._dispatcher._require_scope()

    def _require_engagement(self) -> str | None:
        self._sync_dispatcher()
        return self._dispatcher._require_engagement()

    def _tool_show_report(self, args: Any) -> str:
        self._sync_dispatcher()
        return self._dispatcher._tool_show_report(args)

    def _tool_list_findings(self, args: Any) -> str:
        self._sync_dispatcher()
        return self._dispatcher._tool_list_findings(args)

    def _tool_query_findings(self, args: Any) -> str:
        self._sync_dispatcher()
        return self._dispatcher._tool_query_findings(args)

    def _tool_run_recon(self, args: Any) -> str:
        self._sync_dispatcher()
        return self._dispatcher._tool_run_recon(args)

    def _tool_run_nuclei(self, args: Any) -> str:
        self._sync_dispatcher()
        return self._dispatcher._tool_run_nuclei(args)

    def _tool_run_full_engagement(self, args: Any) -> str:
        self._sync_dispatcher()
        return self._dispatcher._tool_run_full_engagement(args)
