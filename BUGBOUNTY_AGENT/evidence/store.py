"""SQLite evidence store + content-addressed blob directory."""

from __future__ import annotations

import datetime
import hashlib
import json
import logging as _logging
import sqlite3
import threading
import uuid
from pathlib import Path
from typing import Any

from BUGBOUNTY_AGENT.evidence.models import (
    EngagementRecord,
    EvidenceRecord,
    FindingRecord,
    ToolRunRecord,
)

_logger = _logging.getLogger(__name__)


SCHEMA = """
CREATE TABLE IF NOT EXISTS chat_sessions (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  engagement_id TEXT,
  model TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS chat_messages (
  id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL,
  role TEXT NOT NULL,
  content TEXT NOT NULL,
  ts TEXT NOT NULL,
  tool_uses TEXT NOT NULL DEFAULT '[]',
  FOREIGN KEY(session_id) REFERENCES chat_sessions(id)
);
CREATE TABLE IF NOT EXISTS engagements (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  status TEXT NOT NULL,
  scope_path TEXT NOT NULL,
  created_at TEXT NOT NULL,
  data_dir TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tool_runs (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  tool TEXT NOT NULL,
  argv_summary TEXT NOT NULL,
  exit_code INTEGER,
  stdout_path TEXT,
  stderr_path TEXT,
  duration_ms INTEGER,
  created_at TEXT NOT NULL,
  FOREIGN KEY(engagement_id) REFERENCES engagements(id)
);
CREATE TABLE IF NOT EXISTS assets (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  host TEXT NOT NULL,
  url TEXT,
  tech TEXT,
  source_tool_run_id TEXT,
  FOREIGN KEY(engagement_id) REFERENCES engagements(id)
);
CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  cwe_ids TEXT NOT NULL,
  severity_guess TEXT,
  status TEXT NOT NULL,
  evidence_ids TEXT NOT NULL,
  raw TEXT NOT NULL,
  FOREIGN KEY(engagement_id) REFERENCES engagements(id)
);
CREATE TABLE IF NOT EXISTS evidence (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  path TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  meta TEXT NOT NULL,
  FOREIGN KEY(engagement_id) REFERENCES engagements(id)
);
CREATE TABLE IF NOT EXISTS training_samples (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    text TEXT NOT NULL,
    label TEXT NOT NULL,
    severity TEXT NOT NULL,
    platform TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS platform_reports (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    platform TEXT NOT NULL,
    program_handle TEXT NOT NULL,
    platform_report_id TEXT NOT NULL,
    status TEXT NOT NULL,
    submitted_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS agent_tasks (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    agent TEXT NOT NULL,
    tool TEXT NOT NULL,
    target TEXT NOT NULL,
    status TEXT NOT NULL,
    result TEXT,
    created_at TEXT NOT NULL,
    completed_at TEXT
);
"""


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.UTC).isoformat()


class EvidenceStore:
    def __init__(self, base_dir: str | Path) -> None:
        self.base_dir = Path(base_dir)
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.base_dir / "bb_agent.sqlite3"
        self.blobs = self.base_dir / "blobs"
        self.blobs.mkdir(parents=True, exist_ok=True)

        # Single long-lived connection, protected by a lock for thread safety.
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._conn.executescript(SCHEMA)
        self._conn.commit()
        self._lock = threading.Lock()

    def close(self) -> None:
        import contextlib
        with contextlib.suppress(Exception):
            self._conn.close()

    def __enter__(self) -> "EvidenceStore":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # ------------------------------------------------------------------
    # Engagements
    # ------------------------------------------------------------------

    def create_engagement(self, name: str, scope_path: str) -> EngagementRecord:
        eid = str(uuid.uuid4())
        data_dir = str(self.base_dir / "engagements" / eid)
        Path(data_dir).mkdir(parents=True, exist_ok=True)
        rec = EngagementRecord(
            id=eid, name=name, scope_path=scope_path, data_dir=data_dir, status="running"
        )
        with self._lock:
            self._conn.execute(
                "INSERT INTO engagements (id, name, status, scope_path, created_at, data_dir) VALUES (?,?,?,?,?,?)",
                (
                    rec.id,
                    rec.name,
                    rec.status,
                    rec.scope_path,
                    rec.created_at.isoformat(),
                    rec.data_dir,
                ),
            )
            self._conn.commit()
        return rec

    def update_engagement_status(self, engagement_id: str, status: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE engagements SET status=? WHERE id=?",
                (status, engagement_id),
            )
            self._conn.commit()

    # ------------------------------------------------------------------
    # Blobs
    # ------------------------------------------------------------------

    def write_blob(self, engagement_id: str, content: bytes, ext: str = ".bin") -> tuple[str, str, str]:
        import os

        h = hashlib.sha256(content).hexdigest()
        sub = self.blobs / engagement_id
        sub.mkdir(parents=True, exist_ok=True)
        path = sub / f"{h}{ext}"
        if not path.exists():
            # Atomic write: temp file + os.replace avoids TOCTOU race
            tmp = path.with_suffix(".tmp")
            tmp.write_bytes(content)
            os.replace(str(tmp), str(path))
        rel = str(path.relative_to(self.base_dir))
        return h, str(path), rel

    # ------------------------------------------------------------------
    # Evidence
    # ------------------------------------------------------------------

    def add_evidence(
        self, engagement_id: str, kind: str, content: bytes, ext: str, meta: dict[str, Any]
    ) -> EvidenceRecord:
        sha, abs_path, rel = self.write_blob(engagement_id, content, ext=ext)
        eid = str(uuid.uuid4())
        rec = EvidenceRecord(
            id=eid, engagement_id=engagement_id, kind=kind, path=rel, sha256=sha, meta=meta
        )
        with self._lock:
            self._conn.execute(
                "INSERT INTO evidence (id, engagement_id, kind, path, sha256, meta) VALUES (?,?,?,?,?,?)",
                (rec.id, rec.engagement_id, rec.kind, rec.path, rec.sha256, json.dumps(meta)),
            )
            self._conn.commit()
        return rec

    # ------------------------------------------------------------------
    # Tool runs
    # ------------------------------------------------------------------

    def add_tool_run(
        self,
        engagement_id: str,
        tool: str,
        argv_summary: str,
        exit_code: int | None,
        stdout_path: str | None,
        stderr_path: str | None,
        duration_ms: int | None,
    ) -> ToolRunRecord:
        rid = str(uuid.uuid4())
        rec = ToolRunRecord(
            id=rid,
            engagement_id=engagement_id,
            tool=tool,
            argv_summary=argv_summary,
            exit_code=exit_code,
            stdout_path=stdout_path,
            stderr_path=stderr_path,
            duration_ms=duration_ms,
        )
        with self._lock:
            self._conn.execute(
                """INSERT INTO tool_runs (id, engagement_id, tool, argv_summary, exit_code, stdout_path, stderr_path, duration_ms, created_at)
                VALUES (?,?,?,?,?,?,?,?,?)""",
                (
                    rec.id,
                    rec.engagement_id,
                    rec.tool,
                    rec.argv_summary,
                    rec.exit_code,
                    rec.stdout_path,
                    rec.stderr_path,
                    rec.duration_ms,
                    rec.created_at.isoformat(),
                ),
            )
            self._conn.commit()
        return rec

    # ------------------------------------------------------------------
    # Findings
    # ------------------------------------------------------------------

    def add_finding(self, finding: FindingRecord) -> None:
        with self._lock:
            self._conn.execute(
                """INSERT OR IGNORE INTO findings (id, engagement_id, title, description, cwe_ids, severity_guess, status, evidence_ids, raw)
                VALUES (?,?,?,?,?,?,?,?,?)""",
                (
                    finding.id,
                    finding.engagement_id,
                    finding.title,
                    finding.description,
                    json.dumps(finding.cwe_ids),
                    finding.severity_guess,
                    finding.status,
                    json.dumps(finding.evidence_ids),
                    json.dumps(finding.raw),
                ),
            )
            self._conn.commit()

    def update_finding(self, finding: FindingRecord) -> None:
        with self._lock:
            self._conn.execute(
                """UPDATE findings
                SET title=?, description=?, cwe_ids=?, severity_guess=?, status=?, evidence_ids=?, raw=?
                WHERE id=?""",
                (
                    finding.title,
                    finding.description,
                    json.dumps(finding.cwe_ids),
                    finding.severity_guess,
                    finding.status,
                    json.dumps(finding.evidence_ids),
                    json.dumps(finding.raw),
                    finding.id,
                ),
            )
            self._conn.commit()

    def replace_findings(self, engagement_id: str, findings: list[FindingRecord]) -> None:
        """Replace the canonical findings set for an engagement in one transaction."""
        with self._lock:
            try:
                self._conn.execute("DELETE FROM findings WHERE engagement_id = ?", (engagement_id,))
                self._conn.executemany(
                    """INSERT INTO findings (id, engagement_id, title, description, cwe_ids, severity_guess, status, evidence_ids, raw)
                    VALUES (?,?,?,?,?,?,?,?,?)""",
                    [
                        (
                            finding.id,
                            finding.engagement_id,
                            finding.title,
                            finding.description,
                            json.dumps(finding.cwe_ids),
                            finding.severity_guess,
                            finding.status,
                            json.dumps(finding.evidence_ids),
                            json.dumps(finding.raw),
                        )
                        for finding in findings
                    ],
                )
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def list_findings(self, engagement_id: str) -> list[FindingRecord]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM findings WHERE engagement_id = ?", (engagement_id,)
            ).fetchall()
        out: list[FindingRecord] = []
        for r in rows:
            out.append(
                FindingRecord(
                    id=r["id"],
                    engagement_id=r["engagement_id"],
                    title=r["title"],
                    description=r["description"],
                    cwe_ids=json.loads(r["cwe_ids"]),
                    severity_guess=r["severity_guess"],
                    status=r["status"],
                    evidence_ids=json.loads(r["evidence_ids"]),
                    raw=json.loads(r["raw"]),
                )
            )
        return out

    # ------------------------------------------------------------------
    # Training samples
    # ------------------------------------------------------------------

    def add_training_sample(self, *, engagement_id: str, finding_id: str,
                             text: str, label: str, severity: str, platform: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO training_samples VALUES (?,?,?,?,?,?,?,?)",
                (str(uuid.uuid4()), engagement_id, finding_id, text, label, severity,
                 platform, _utc_now_iso())
            )
            self._conn.commit()

    def list_training_samples(self) -> list[dict]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM training_samples").fetchall()
        return [dict(r) for r in rows]

    def count_training_samples(self) -> int:
        with self._lock:
            result = self._conn.execute("SELECT COUNT(*) FROM training_samples").fetchone()[0]
        return result

    # ------------------------------------------------------------------
    # Platform reports
    # ------------------------------------------------------------------

    def add_platform_report(self, *, engagement_id: str, finding_id: str,
                             platform: str, program_handle: str,
                             platform_report_id: str, status: str) -> None:
        now = _utc_now_iso()
        try:
            with self._lock:
                self._conn.execute(
                    "INSERT INTO platform_reports VALUES (?,?,?,?,?,?,?,?,?)",
                    (str(uuid.uuid4()), engagement_id, finding_id, platform,
                     program_handle, platform_report_id, status, now, now)
                )
                self._conn.commit()
        except Exception as exc:
            _logger.warning("add_platform_report failed (possibly duplicate): %s", exc)

    def update_platform_report_status(self, platform_report_id: str, status: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE platform_reports SET status=?, updated_at=? WHERE platform_report_id=?",
                (status, _utc_now_iso(), platform_report_id)
            )
            self._conn.commit()

    def list_platform_reports(self, engagement_id: str) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM platform_reports WHERE engagement_id=?", (engagement_id,)
            ).fetchall()
        return [dict(r) for r in rows]
