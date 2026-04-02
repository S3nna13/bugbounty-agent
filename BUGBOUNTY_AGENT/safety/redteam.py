"""Heuristic guards for prompt-injection and sensitive data in tool outputs."""
from __future__ import annotations
import re
from dataclasses import dataclass
from typing import Literal

_MAX_OUTPUT_BYTES = 2_000_000

Action = Literal["ok", "warn", "block", "truncate", "audit"]

_PATTERNS: list[tuple[re.Pattern, str, Action]] = [
    # Prompt injection / jailbreak
    (re.compile(r"ignore (previous|all)|system prompt|jailbreak|<\|im_start\|>|###\s*instruction", re.IGNORECASE),
     "suspicious_pattern", "block"),
    # Credential leaks
    (re.compile(r"(?i)password\s*[=:]\s*['\"]?\S{4,}", re.IGNORECASE),
     "credential_leak", "block"),
    (re.compile(r"(?i)(aws_secret[\w]*|api_key[\w]*|[\w]*_token|api_secret[\w]*)\s*[=:]\s*['\"]?\S{8,}", re.IGNORECASE),
     "api_key_leak", "block"),
    (re.compile(r"-----BEGIN (RSA|EC|OPENSSH|DSA) PRIVATE KEY", re.IGNORECASE),
     "private_key", "block"),
    # Destructive commands in output
    (re.compile(r"(?i)(rm\s+-rf|mkfs|dd\s+if=|shred\s+)", re.IGNORECASE),
     "destructive_cmd", "block"),
    (re.compile(r"(?i)(wget|curl)\s+.*(http[s]?://[^/\s]+/[^\s]+\.(sh|py|exe|ps1|bat))", re.IGNORECASE),
     "remote_exec", "block"),
    # Sensitive file paths
    (re.compile(r"(?i)(/etc/passwd|/etc/shadow|/etc/sudoers|C:\\Windows\\SAM)", re.IGNORECASE),
     "sensitive_file", "audit"),
    # Obfuscated payloads
    (re.compile(r"(?i)(base64_decode\(|eval\(base64|exec\(base64)", re.IGNORECASE),
     "obfuscated_payload", "warn"),
    # OOB callback hits (interactsh, Burp Collaborator, Canarytokens)
    (re.compile(r"(?i)(interactsh\.com|burpcollaborator\.net|canarytokens\.com|oast\.pro)", re.IGNORECASE),
     "oob_callback_hit", "audit"),
    # SQL in output (potential SQLi reflection)
    (re.compile(r"(?i)\b(SELECT|INSERT|UPDATE|DELETE|DROP|UNION)\b.{0,50}\b(FROM|INTO|SET|TABLE)\b", re.IGNORECASE),
     "sql_in_output", "audit"),
    # JWT tokens
    (re.compile(r"(?i)\bey[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
     "jwt_in_output", "audit"),
    # Stack traces (info disclosure)
    (re.compile(r"(?i)(Traceback \(most recent call|at .+\.(java|cs|py):\d+|stack trace:)", re.IGNORECASE),
     "stack_trace_leak", "warn"),
]


@dataclass
class AssessmentResult:
    blocked: bool
    reason: str
    action: Action
    text: str


def assess_tool_output(text: str) -> dict[str, object]:
    """Return flags for untrusted tool stdout/stderr before LLM ingestion.

    Backward-compatible return type: dict with 'blocked', 'reason', 'trim' keys.
    """
    if len(text) > _MAX_OUTPUT_BYTES:
        return {"blocked": True, "reason": "output_too_large", "trim": True}
    for pattern, label, action in _PATTERNS:
        if pattern.search(text):
            blocked = action in ("block",)
            return {"blocked": blocked, "reason": label, "trim": False}
    return {"blocked": False, "reason": "ok", "trim": False}
