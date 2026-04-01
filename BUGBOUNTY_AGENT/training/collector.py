from __future__ import annotations
import json
from pathlib import Path
from BUGBOUNTY_AGENT.evidence.models import FindingRecord
from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
from BUGBOUNTY_AGENT.platforms.adapter import ReportStatus

class TrainingDataCollector:
    def __init__(self, *, store: EvidenceStore, engagement_id: str,
                 threshold: int = 500, platform: str = "unknown") -> None:
        self._store = store
        self._engagement_id = engagement_id
        self._threshold = threshold
        self._platform = platform

    def record_feedback(self, finding: FindingRecord, status: ReportStatus) -> None:
        self._store.add_training_sample(
            engagement_id=self._engagement_id,
            finding_id=finding.id,
            text=f"{finding.title}\n\n{finding.description}",
            label=status.value,
            severity=finding.severity_guess or "unknown",
            platform=self._platform,
        )

    def threshold_reached(self) -> bool:
        return self._store.count_training_samples() >= self._threshold

    def export_jsonl(self, out_path: Path) -> int:
        samples = self._store.list_training_samples()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with out_path.open("w", encoding="utf-8") as f:
            for s in samples:
                f.write(json.dumps({
                    "text": s["text"], "label": s["label"],
                    "severity": s["severity"], "platform": s["platform"],
                }) + "\n")
        return len(samples)
