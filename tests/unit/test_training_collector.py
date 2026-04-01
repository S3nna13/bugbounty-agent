from pathlib import Path
from BUGBOUNTY_AGENT.training.collector import TrainingDataCollector
from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
from BUGBOUNTY_AGENT.evidence.models import FindingRecord
from BUGBOUNTY_AGENT.platforms.adapter import ReportStatus

def _finding(fid: str, title: str = "XSS") -> FindingRecord:
    return FindingRecord(id=fid, engagement_id="eng1", title=title,
                         description=f"{title} vulnerability", cwe_ids=[],
                         severity_guess="high", status="new",
                         evidence_ids=[], raw={})

def test_collect_accepted_feedback(tmp_path: Path):
    store = EvidenceStore(tmp_path)
    eng = store.create_engagement("t", "s.yaml")
    collector = TrainingDataCollector(store=store, engagement_id=eng.id,
                                      threshold=2, platform="hackerone")
    collector.record_feedback(_finding("f1"), ReportStatus.ACCEPTED)
    assert store.count_training_samples() == 1

def test_threshold_not_reached(tmp_path: Path):
    store = EvidenceStore(tmp_path)
    eng = store.create_engagement("t", "s.yaml")
    collector = TrainingDataCollector(store=store, engagement_id=eng.id,
                                      threshold=5, platform="hackerone")
    collector.record_feedback(_finding("f1"), ReportStatus.ACCEPTED)
    assert not collector.threshold_reached()

def test_threshold_reached(tmp_path: Path):
    store = EvidenceStore(tmp_path)
    eng = store.create_engagement("t", "s.yaml")
    collector = TrainingDataCollector(store=store, engagement_id=eng.id,
                                      threshold=2, platform="hackerone")
    collector.record_feedback(_finding("f1"), ReportStatus.ACCEPTED)
    collector.record_feedback(_finding("f2"), ReportStatus.DUPLICATE)
    assert collector.threshold_reached()

def test_export_jsonl(tmp_path: Path):
    store = EvidenceStore(tmp_path)
    eng = store.create_engagement("t", "s.yaml")
    collector = TrainingDataCollector(store=store, engagement_id=eng.id,
                                      threshold=1, platform="hackerone")
    collector.record_feedback(_finding("f1"), ReportStatus.ACCEPTED)
    out = tmp_path / "train.jsonl"
    collector.export_jsonl(out)
    import json
    lines = out.read_text().strip().splitlines()
    assert len(lines) == 1
    row = json.loads(lines[0])
    assert row["label"] == "accepted"
    assert "text" in row
