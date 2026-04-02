"""Chat context management extracted from ChatAgent.

Handles system prompt generation, scope summary, history truncation,
and scope loading with path-traversal validation.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from BUGBOUNTY_AGENT.chat.session import SessionStore
from BUGBOUNTY_AGENT.chat.tools import TOOL_SCHEMAS
from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
from BUGBOUNTY_AGENT.policy.audit import AuditLog
from BUGBOUNTY_AGENT.policy.engine import PolicyEngine
from BUGBOUNTY_AGENT.policy.schema import ScopeManifest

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

MAX_HISTORY_TURNS = 20


def scope_summary(manifest: ScopeManifest | None) -> str:
    """Return a one-line summary of the loaded scope manifest."""
    if manifest is None:
        return "NO SCOPE LOADED — ask the user to provide a scope YAML file."
    domains = ", ".join(manifest.domains) if manifest.domains else "(none)"
    tools = ", ".join(manifest.allow_tools) if manifest.allow_tools else "(none)"
    return (
        f"Name: {manifest.name} | Domains: {domains} | "
        f"Mode: {manifest.scan_mode} | Allowed tools: {tools}"
    )


class ChatContext:
    """Manages system prompt, history truncation, and scope loading."""

    def __init__(
        self,
        *,
        data_dir: Path,
        session_store: SessionStore,
    ) -> None:
        self.data_dir = data_dir
        self.session_store = session_store

    # ------------------------------------------------------------------
    # System prompt
    # ------------------------------------------------------------------

    def build_system_prompt(self, manifest: ScopeManifest | None) -> str:
        """Build the system prompt with current scope info."""
        return _SYSTEM_TEMPLATE.format(
            scope_summary=scope_summary(manifest),
            tool_list=", ".join(t["name"] for t in TOOL_SCHEMAS),
        )

    # ------------------------------------------------------------------
    # History truncation
    # ------------------------------------------------------------------

    def get_truncated_messages(self, session_id: str) -> list[dict[str, Any]]:
        """Return messages with sliding-window truncation."""
        messages = self.session_store.get_messages(session_id)
        if len(messages) > MAX_HISTORY_TURNS + 1:
            messages = messages[:1] + messages[-(MAX_HISTORY_TURNS):]
        return messages

    # ------------------------------------------------------------------
    # Scope loading
    # ------------------------------------------------------------------

    def load_scope(
        self,
        scope_yaml: str,
        *,
        store: EvidenceStore,
        audit: AuditLog,
        session_id: str,
        current_data_dir: Path,
    ) -> tuple[ScopeManifest, PolicyEngine, str, str, Path]:
        """Validate and load a scope YAML file.

        Returns (manifest, policy_engine, engagement_id, scope_path, new_data_dir).
        Raises ValueError / FileNotFoundError on invalid paths.
        """
        resolved = Path(scope_yaml).resolve()
        allowed_dirs = [
            Path.cwd() / "scopes",
            Path.home() / ".bb_agent" / "scopes",
            Path(str(current_data_dir)) / "scopes",
        ]
        allowed_dirs_clean: list[Path] = [d for d in allowed_dirs if d is not None]
        if not any(str(resolved).startswith(str(d)) for d in allowed_dirs_clean):
            if resolved.suffix not in {".yaml", ".yml"}:
                raise ValueError(f"Scope file must have .yaml or .yml extension: {resolved}")
            if not resolved.exists():
                raise FileNotFoundError(f"Scope file not found: {resolved}")

        scope_path = str(resolved)

        manifest = ScopeManifest.from_yaml(scope_yaml)
        policy_engine = PolicyEngine(manifest)
        eng = store.create_engagement(manifest.name, str(Path(scope_yaml).resolve()))
        engagement_id = eng.id
        self.session_store.update_engagement(session_id, eng.id)
        new_data_dir = Path(eng.data_dir)
        new_data_dir.mkdir(parents=True, exist_ok=True)

        audit.append(
            "chat_scope_loaded",
            {
                "session_id": session_id,
                "scope": scope_yaml,
                "engagement_id": eng.id,
                "name": manifest.name,
            },
        )

        return manifest, policy_engine, engagement_id, scope_path, new_data_dir
