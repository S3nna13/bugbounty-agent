from __future__ import annotations

import hashlib
import json
from pathlib import Path

from BUGBOUNTY_AGENT.evidence.models import FindingRecord
from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
from BUGBOUNTY_AGENT.logging import get_logger
from BUGBOUNTY_AGENT.platforms.adapter import ReportStatus

log = get_logger(__name__)

_MAX_TEXT_LENGTH = 10_000

_VALID_LABELS: frozenset[str] = frozenset(s.value for s in ReportStatus)


def _validate_sample(sample: dict) -> bool:
    """Return True if the sample has a non-empty text field."""
    text = sample.get("text")
    return isinstance(text, str) and bool(text.strip())


class TrainingDataCollector:
    def __init__(self, *, store: EvidenceStore, engagement_id: str,
                 threshold: int = 500, platform: str = "unknown") -> None:
        self._store = store
        self._engagement_id = engagement_id
        self._threshold = threshold
        self._platform = platform

    def record_feedback(self, finding: FindingRecord, status: ReportStatus) -> None:
        label = status.value
        if label not in _VALID_LABELS:
            raise ValueError(
                f"Invalid training label {label!r}. "
                f"Allowed: {sorted(_VALID_LABELS)}"
            )

        text = f"{finding.title}\n\n{finding.description}"
        if len(text) > _MAX_TEXT_LENGTH:
            text = text[:_MAX_TEXT_LENGTH]

        self._store.add_training_sample(
            engagement_id=self._engagement_id,
            finding_id=finding.id,
            text=text,
            label=label,
            severity=finding.severity_guess or "unknown",
            platform=self._platform,
        )

    def threshold_reached(self) -> bool:
        return self._store.count_training_samples() >= self._threshold

    def export_jsonl(self, out_path: Path) -> int:
        samples = self._store.list_training_samples()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        written = 0
        skipped = 0
        with out_path.open("w", encoding="utf-8") as f:
            for s in samples:
                if not _validate_sample(s):
                    skipped += 1
                    continue
                text = s["text"]
                checksum = hashlib.sha256(text.encode()).hexdigest()
                f.write(json.dumps({
                    "text": text, "label": s["label"],
                    "severity": s["severity"], "platform": s["platform"],
                    "sha256": checksum,
                }) + "\n")
                written += 1
        if skipped:
            log.warning("training_export_skipped_invalid", skipped=skipped, total=len(samples))
        return written
