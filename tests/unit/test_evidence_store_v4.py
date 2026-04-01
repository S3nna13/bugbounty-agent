"""EvidenceStore v4 schema extension tests."""

from pathlib import Path

from BUGBOUNTY_AGENT.evidence.store import EvidenceStore


def test_new_tables_exist(tmp_path: Path):
    store = EvidenceStore(tmp_path)
    import sqlite3
    # Find the db path — check store._db_path or store._db or look at how existing tests do it
    # You'll need to read the existing test files to find the correct attribute name
    conn = sqlite3.connect(str(list(tmp_path.glob("*.db"))[0]) if list(tmp_path.glob("*.db")) else str(tmp_path / "bb_agent.sqlite3"))
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    conn.close()
    assert "training_samples" in tables
    assert "platform_reports" in tables
    assert "agent_tasks" in tables


def test_add_training_sample(tmp_path: Path):
    store = EvidenceStore(tmp_path)
    store.add_training_sample(
        engagement_id="eng1", finding_id="f1",
        text="XSS in login", label="accepted", severity="high", platform="hackerone"
    )
    samples = store.list_training_samples()
    assert len(samples) == 1
    assert samples[0]["label"] == "accepted"
    assert samples[0]["text"] == "XSS in login"


def test_count_training_samples(tmp_path: Path):
    store = EvidenceStore(tmp_path)
    assert store.count_training_samples() == 0
    store.add_training_sample(
        engagement_id="eng1", finding_id="f1",
        text="SQLi", label="duplicate", severity="medium", platform="bugcrowd"
    )
    assert store.count_training_samples() == 1


def test_add_and_update_platform_report(tmp_path: Path):
    store = EvidenceStore(tmp_path)
    store.add_platform_report(
        engagement_id="eng1", finding_id="f1",
        platform="hackerone", program_handle="acme",
        platform_report_id="report-99", status="pending"
    )
    reports = store.list_platform_reports("eng1")
    assert len(reports) == 1
    assert reports[0]["status"] == "pending"
    store.update_platform_report_status("report-99", "accepted")
    reports2 = store.list_platform_reports("eng1")
    assert reports2[0]["status"] == "accepted"
