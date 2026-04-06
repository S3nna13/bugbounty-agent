"""ML-powered triage for vulnerability findings.

Optional — requires pip install 'bugbounty-agent[ml]'
Falls back gracefully to heuristic scoring if transformers not installed.
Never the sole gate for submission — assistive only.
"""

from __future__ import annotations

import logging
import threading
from typing import Any

from BUGBOUNTY_AGENT.evidence.models import FindingRecord

logger = logging.getLogger(__name__)

# Lazy pipeline cache — populated on first use, avoids slow startup
_PIPELINE_CACHE: dict[str, Any] = {}
_PIPELINE_LOCK = threading.Lock()

_NER_MODEL = "attack-vector/SecureModernBERT-NER"

# Weighted keywords for continuous heuristic scoring.
# (keyword, weight) — critical terms get higher weights.
_WEIGHTED_KEYWORDS: list[tuple[str, float]] = [
    # Critical / high-impact — weight 0.9-1.0
    ("rce", 1.0),
    ("remote code execution", 1.0),
    ("sql injection", 0.9),
    ("sqli", 0.9),
    ("command injection", 0.9),
    ("deserialization", 0.9),
    ("ssrf", 0.8),
    ("xxe", 0.9),
    ("xml external entity", 0.9),
    ("authentication bypass", 0.8),
    ("privilege escalation", 0.8),
    ("buffer overflow", 1.0),
    ("lfi", 0.8),
    ("rfi", 0.8),
    # High — weight 0.7
    ("xss", 0.7),
    ("cross-site scripting", 0.7),
    ("idor", 0.7),
    ("path traversal", 0.7),
    ("directory traversal", 0.7),
    # Medium — weight 0.3-0.5
    ("csrf", 0.5),
    ("information disclosure", 0.4),
    ("dos", 0.4),
    ("misconfiguration", 0.4),
    ("default credential", 0.5),
    ("open redirect", 0.3),
    ("clickjacking", 0.3),
    ("insecure direct object", 0.4),
    ("sensitive data exposure", 0.5),
    ("weak cryptography", 0.4),
    ("hardcoded", 0.4),
]

# Legacy flat lists kept for NER heuristic extraction
_HIGH_RISK = [kw for kw, w in _WEIGHTED_KEYWORDS if w >= 0.7]
_MED_RISK = [kw for kw, w in _WEIGHTED_KEYWORDS if w < 0.7]


def triage_available() -> bool:
    """True if optional `ml` extras are installed (transformers)."""
    try:
        import transformers  # noqa: F401
    except ImportError:
        return False
    return True


def _get_ner_pipeline() -> Any | None:
    """Lazy-load NER pipeline (thread-safe). Cached after first call."""
    if "ner" in _PIPELINE_CACHE:
        return _PIPELINE_CACHE["ner"]
    with _PIPELINE_LOCK:
        if "ner" in _PIPELINE_CACHE:  # double-check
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
        except Exception as exc:
            # Model not available offline / download failed — return None gracefully
            # Don't cache on failure — let it retry next call
            logger.warning("NER pipeline load failed (will retry next call): %s", exc)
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
    """Return a 0..1 entity_density score based on NER entity detection.

    This is NOT a calibrated vulnerability probability. It measures how densely
    security-related NER entities appear in the text (entity density), not the
    likelihood that the snippet describes a real vulnerability.

    Returns None only for empty input.
    Uses the NER pipeline model if available, falls back to heuristic.
    """
    if not snippet.strip():
        return None

    # Try ML model first
    pipe = _get_ner_pipeline()
    if pipe is not None:
        try:
            results = pipe(snippet[:2000])
            if results:
                # Score based on number and confidence of security entities detected
                confidences = [ent.get("score", 0.0) for ent in results]
                avg_conf = sum(confidences) / len(confidences)
                # Scale: more entities + higher confidence = higher score
                entity_factor = min(1.0, len(results) / 5.0)
                return min(1.0, avg_conf * 0.6 + entity_factor * 0.4)
            # Model returned no entities — fall through to heuristic
        except Exception as exc:
            logger.warning(
                "score_snippet_local model call failed, falling back to heuristic: %s",
                exc,
            )

    # Heuristic fallback
    return _heuristic_score(snippet)


def _heuristic_score(text: str) -> float:
    """Continuous keyword-based vulnerability likelihood scoring (no ML dependency).

    Produces a float in [0.0, 1.0] based on sum of weighted keyword hits,
    normalized so that ~3.0 cumulative weight saturates the score.
    """
    lower = text.lower()
    hits = sum(weight for kw, weight in _WEIGHTED_KEYWORDS if kw in lower)
    return min(1.0, hits / 3.0)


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
        "entity_density": score,
        "model": _NER_MODEL if triage_available() else "heuristic",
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
