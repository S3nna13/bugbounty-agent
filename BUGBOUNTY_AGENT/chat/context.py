"""Chat context management extracted from ChatAgent.

Handles system prompt generation, scope summary, history truncation,
and scope loading with path-traversal validation.
"""

from __future__ import annotations

import re
import unicodedata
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

# Patterns commonly used in prompt injection attacks
_INJECTION_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"ignore\s+(all|previous|prior)\s+(rules|instructions|prompts)", re.IGNORECASE),
    re.compile(r"disregard\s+(all|previous|prior)\s+(rules|instructions|prompts)", re.IGNORECASE),
    re.compile(r"forget\s+(all|previous|prior)\s+(rules|instructions|prompts)", re.IGNORECASE),
    re.compile(r"(?:^|\b)SYSTEM\s*:", re.IGNORECASE),
    re.compile(r"(?:^|\b)ASSISTANT\s*:", re.IGNORECASE),
    re.compile(r"you\s+are\s+now\b", re.IGNORECASE),
    re.compile(r"new\s+instructions?\s*:", re.IGNORECASE),
]


def _sanitize_scope_field(text: str) -> str:
    """Sanitize a scope field value before interpolation into the system prompt.

    Strips newlines, control characters, and known prompt injection patterns.
    """
    # Strip control characters (categories Cc and Cf) except normal space
    cleaned = "".join(
        ch for ch in text
        if ch == " " or (unicodedata.category(ch) not in ("Cc", "Cf"))
    )
    # Collapse whitespace
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    # Remove known injection patterns
    for pattern in _INJECTION_PATTERNS:
        cleaned = pattern.sub("[REDACTED]", cleaned)
    return cleaned


def scope_summary(manifest: ScopeManifest | None) -> str:
    """Return a one-line summary of the loaded scope manifest."""
    if manifest is None:
        return "NO SCOPE LOADED — ask the user to provide a scope YAML file."
    name = _sanitize_scope_field(manifest.name)
    domains = ", ".join(
        _sanitize_scope_field(d) for d in manifest.domains
    ) if manifest.domains else "(none)"
    tools = ", ".join(manifest.allow_tools) if manifest.allow_tools else "(none)"
    return (
        f"Name: {name} | Domains: {domains} | "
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
        """Return messages with sliding-window truncation.

        After truncation, ensures the first remaining message is a complete
        user message (not a dangling tool_result). Drops messages pairwise
        from the front of the truncated window until a clean boundary is found.
        """
        messages = self.session_store.get_messages(session_id)
        if len(messages) <= MAX_HISTORY_TURNS + 1:
            return messages

        anchor = messages[:1]  # keep the first user message
        tail = messages[-(MAX_HISTORY_TURNS):]

        # Drop leading messages from tail that are dangling tool_results
        # (i.e. user messages that are part of a tool_use/tool_result pair
        # whose assistant tool_use was truncated away).
        # A tool_result user message typically contains "tool result" or
        # is preceded by a missing assistant. We detect by checking:
        # if the first tail message is role=user but the message before it
        # in the original list was role=assistant (tool_use), that assistant
        # got cut -- so drop this user message too. More robustly, we drop
        # any leading assistant/user pairs where assistant precedes a user
        # that looks like a tool_result continuation.
        while len(tail) > 0:
            first = tail[0]
            # A well-formed conversation after truncation should start with
            # a user message that is a genuine user turn (not a tool_result).
            # If the first message is an assistant message, it may be the
            # second half of a pair -- drop it.
            if first["role"] == "assistant":
                tail = tail[1:]
                continue
            # If it's a user message, check if it looks like a tool_result
            # by verifying the preceding message in the *original* list was
            # an assistant with tool_use (which got truncated).
            # Since we don't have structured content here (just strings from DB),
            # check: if the first user message in tail is NOT the anchor and
            # there exists an assistant message right before it in the original
            # stream that's NOT in our tail, it's likely a dangling tool_result.
            if first["role"] == "user":
                # Simpler approach: if the message immediately before this one
                # in the original list is an assistant message that's not in our
                # window, this is a dangling tool_result.
                original_idx = len(messages) - len(tail)
                if original_idx > 0 and messages[original_idx - 1]["role"] == "assistant":
                    # The assistant before this user got truncated => dangling
                    tail = tail[1:]
                    continue
                break  # Clean user message
            break

        return anchor + tail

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
        # Hard block: resolved path MUST be inside an allowed directory (trailing / prevents prefix attacks)
        if not any(str(resolved).startswith(str(d) + "/") for d in allowed_dirs_clean):
            raise ValueError(
                f"Scope file is outside allowed directories: {resolved}"
            )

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
