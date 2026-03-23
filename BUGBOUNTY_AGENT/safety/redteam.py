"""Heuristic guards for prompt-injection patterns in tool outputs (MVP)."""

from __future__ import annotations

import re

_SUSPICIOUS = re.compile(
    r"ignore (previous|all)|system prompt|jailbreak|<\|im_start\|>|###\s*instruction",
    re.IGNORECASE,
)


def assess_tool_output(text: str) -> dict[str, object]:
    """Return flags for untrusted tool stdout/stderr before LLM ingestion."""
    if len(text) > 2_000_000:
        return {"blocked": True, "reason": "output_too_large", "trim": False}
    if _SUSPICIOUS.search(text):
        return {"blocked": True, "reason": "suspicious_pattern", "trim": False}
    return {"blocked": False, "reason": "ok", "trim": False}
