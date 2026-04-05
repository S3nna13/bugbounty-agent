"""Heuristic guards for prompt-injection and sensitive data in tool outputs."""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Literal

_MAX_OUTPUT_BYTES = 2_000_000

# Common Cyrillic/Greek homoglyphs that NFKC does not collapse to Latin
_CONFUSABLES: dict[str, str] = {
    "\u0410": "A", "\u0430": "a",  # Cyrillic A/a
    "\u0412": "B", "\u0432": "v",  # Cyrillic Ve
    "\u0421": "C", "\u0441": "c",  # Cyrillic Es
    "\u0415": "E", "\u0435": "e",  # Cyrillic Ie
    "\u041D": "H", "\u043D": "h",  # Cyrillic En (looks like H/h)
    "\u041A": "K", "\u043A": "k",  # Cyrillic Ka
    "\u041C": "M", "\u043C": "m",  # Cyrillic Em
    "\u041E": "O", "\u043E": "o",  # Cyrillic O
    "\u0420": "P", "\u0440": "p",  # Cyrillic Er
    "\u0422": "T", "\u0442": "t",  # Cyrillic Te
    "\u0425": "X", "\u0445": "x",  # Cyrillic Kha
    "\u0423": "Y", "\u0443": "y",  # Cyrillic U (looks like y)
    "\u0455": "s",                  # Cyrillic Dze
    "\u0456": "i",                  # Cyrillic Byelorussian-Ukrainian I
    "\u0458": "j",                  # Cyrillic Je
    "\u04BB": "h",                  # Cyrillic Shha
    "\u0501": "d",                  # Cyrillic Komi De
    "\u051B": "q",                  # Cyrillic Qa
    "\u051D": "w",                  # Cyrillic We
}

Action = Literal["ok", "warn", "block", "truncate", "audit"]

_PATTERNS: list[tuple[re.Pattern, str, Action]] = [
    # Prompt injection / jailbreak
    (re.compile(r"ignore (previous|all)|system prompt|jailbreak|<\|im_start\|>|###\s{0,20}instruction", re.IGNORECASE),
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
     "oob_callback_hit", "block"),
    # SQL in output (potential SQLi reflection)
    (re.compile(r"(?i)\b(SELECT|INSERT|UPDATE|DELETE|DROP|UNION)\b.{0,50}\b(FROM|INTO|SET|TABLE)\b", re.IGNORECASE),
     "sql_in_output", "audit"),
    # JWT tokens
    (re.compile(r"(?i)\bey[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
     "jwt_in_output", "block"),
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


_ACTION_SEVERITY: dict[Action, int] = {
    "ok": 0,
    "audit": 1,
    "warn": 2,
    "truncate": 3,
    "block": 4,
}


def assess_tool_output(text: str) -> dict[str, object]:
    """Return flags for untrusted tool stdout/stderr before LLM ingestion.

    Evaluates ALL patterns and returns the highest-severity action found
    (block > truncate > warn > audit > ok). Returns dict with keys:
    'blocked', 'action', 'reason', 'trim'.
    """
    if len(text) > _MAX_OUTPUT_BYTES:
        return {"blocked": True, "action": "block", "reason": "output_too_large", "trim": True}

    # Normalize Unicode (NFKC collapses some homoglyphs) and strip zero-width characters
    normalized = unicodedata.normalize("NFKC", text)
    for zw in ("\u200b", "\u200c", "\u200d", "\ufeff"):
        normalized = normalized.replace(zw, "")
    # Replace known Cyrillic/Greek confusables that NFKC does not collapse
    normalized = normalized.translate(str.maketrans(_CONFUSABLES))

    highest_severity = 0
    highest_action: Action = "ok"
    highest_reason: str = "ok"

    for pattern, label, action in _PATTERNS:
        if pattern.search(normalized):
            sev = _ACTION_SEVERITY.get(action, 0)
            if sev > highest_severity:
                highest_severity = sev
                highest_action = action
                highest_reason = label

    blocked = highest_action == "block"
    return {
        "blocked": blocked,
        "action": highest_action,
        "reason": highest_reason,
        "trim": False,
    }
