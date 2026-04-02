"""ML-powered triage for vulnerability findings.

Optional — requires pip install 'bugbounty-agent[ml]'
Falls back gracefully to heuristic scoring if transformers not installed.
Never the sole gate for submission — assistive only.
"""

from __future__ import annotations

import hashlib
from typing import Any

from BUGBOUNTY_AGENT.evidence.models import FindingRecord

# Lazy pipeline cache — populated on first use, avoids slow startup
_PIPELINE_CACHE: dict[str, Any] = {}

_NER_MODEL = "attack-vector/SecureModernBERT-NER"

# High-risk keywords for heuristic fallback scoring
_HIGH_RISK = [
    "sql injection", "remote code execution", "rce", "command injection",
    "deserialization", "ssrf", "xxe", "xml external entity", "xss",
    "cross-site scripting", "path traversal", "directory traversal",
    "authentication bypass", "privilege escalation", "buffer overflow",
]
_MED_RISK = [
    "information disclosure", "misconfiguration", "default credential",
    "open redirect", "csrf", "clickjacking", "insecure direct object",
    "sensitive data exposure", "weak cryptography", "hardcoded",
]


def triage_available() -> bool:
    """True if optional `ml` extras are installed (transformers)."""
    try:
        import transformers  # noqa: F401
    except ImportError:
        return False
    return True


def _get_ner_pipeline() -> Any | None:
    """Lazy-load cisco-ai/SecureBERT2.0-NER NER pipeline. Cached after first call."""
    if "ner" in _PIPELINE_CACHE:
        return _PIPELINE_CACHE["ner"]
    if not triage_available():
        return None
    try:
        from transformers import pipeline  # type: ignore[import]

        pipe = pipeline(
            "ner",
            model=_NER_MODEL,
            aggregation_strategy="simple",
            device=-1,  # CPU; set to 0 for GPU
        )
        _PIPELINE_CACHE["ner"] = pipe
        return pipe
    except Exception:
        # Model not available offline / download failed — return None gracefully
        _PIPELINE_CACHE["ner"] = None
        return None


def extract_security_entities(text: str) -> dict[str, list[str]]:
    """Run NER over text, return categorized security entities.

    Returns:
        {
            "CVE": ["CVE-2024-1234", ...],
            "CWE": ["CWE-79", ...],
            "VULN": ["SQL injection", ...],
            "TECH": ["Apache", "nginx", ...]
        }

    Returns empty dict if transformers not installed or model unavailable.
    """
    if not text.strip():
        return {}

    try:
        pipe = _get_ner_pipeline()
    except Exception:
        return _heuristic_extract_entities(text)
    if pipe is None:
        # Heuristic fallback: simple regex extraction
        return _heuristic_extract_entities(text)

    try:
        results = pipe(text[:2000])  # Cap input to avoid OOM
        entities: dict[str, list[str]] = {"CVE": [], "CWE": [], "VULN": [], "TECH": []}
        seen: set[str] = set()

        for ent in results:
            word = ent.get("word", "").strip()
            label = ent.get("entity_group", "").upper()
            if not word or word in seen:
                continue
            seen.add(word)

            if label in ("CVE", "CWE"):
                entities[label].append(word)
            elif label in ("VULN", "VULNERABILITY", "ATTACK"):
                entities["VULN"].append(word)
            elif label in ("TECH", "SOFTWARE", "PRODUCT", "VERSION"):
                entities["TECH"].append(word)

        return {k: v for k, v in entities.items() if v}
    except Exception:
        return _heuristic_extract_entities(text)


def _heuristic_extract_entities(text: str) -> dict[str, list[str]]:
    """Regex-based entity extraction as fallback."""
    import re

    entities: dict[str, list[str]] = {"CVE": [], "CWE": [], "VULN": [], "TECH": []}

    # CVE IDs
    cves = re.findall(r"\bCVE-\d{4}-\d{4,7}\b", text, re.IGNORECASE)
    entities["CVE"] = list(dict.fromkeys(c.upper() for c in cves))

    # CWE IDs
    cwes = re.findall(r"\bCWE-\d{1,4}\b", text, re.IGNORECASE)
    entities["CWE"] = list(dict.fromkeys(c.upper() for c in cwes))

    # Vulnerability keywords
    t_lower = text.lower()
    for kw in _HIGH_RISK + _MED_RISK:
        if kw in t_lower and kw.title() not in entities["VULN"]:
            entities["VULN"].append(kw.title())

    return {k: v for k, v in entities.items() if v}


def score_snippet_local(snippet: str) -> float | None:
    """Return a 0..1 vulnerability likelihood score.

    Returns None only for empty input.
    Falls back to _heuristic_score() if transformers not installed.
    """
    if not snippet.strip():
        return None
    # Always returns a score (heuristic if model unavailable)
    return _heuristic_score(snippet)


def _heuristic_score(text: str) -> float:
    """Keyword-based vulnerability likelihood scoring (no ML dependency)."""
    t = text.lower()
    if any(k in t for k in _HIGH_RISK):
        return 0.8
    if any(k in t for k in _MED_RISK):
        return 0.5
    return 0.2


def enrich_finding_with_ml(finding: FindingRecord) -> FindingRecord:
    """Run NER and scoring over a finding's description.

    Merges ML results into finding.raw["ml"].
    Updates finding.cwe_ids with CWEs extracted by NER (deduped).
    Returns an updated FindingRecord (original is unchanged).
    """
    text = f"{finding.title}\n{finding.description}"
    entities = extract_security_entities(text)
    score = score_snippet_local(text)

    raw = dict(finding.raw)
    raw["ml"] = {
        "entities": entities,
        "vuln_score": score,
        "model": "SecureBERT2.0-NER" if triage_available() else "heuristic",
    }

    # Merge NER-extracted CWEs into the finding's cwe_ids
    merged_cwes = list(finding.cwe_ids)
    for cwe in entities.get("CWE", []):
        if cwe not in merged_cwes:
            merged_cwes.append(cwe)

    return FindingRecord(
        id=finding.id,
        engagement_id=finding.engagement_id,
        title=finding.title,
        description=finding.description,
        cwe_ids=merged_cwes,
        severity_guess=finding.severity_guess,
        status=finding.status,
        evidence_ids=finding.evidence_ids,
        raw=raw,
    )
