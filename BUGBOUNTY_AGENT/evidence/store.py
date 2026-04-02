"""SQLite evidence store + content-addressed blob directory."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from pathlib import Path
from typing import Any

from BUGBOUNTY_AGENT.evidence.models import (
    AssetRecord,
    EngagementRecord,
    EvidenceRecord,
    FindingRecord,
    ToolRunRecord,
)


import logging as _logging

_logger = _logging.getLogger(__name__)


def _connect(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    return conn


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


class EvidenceStore:
    def __init__(self, base_dir: str | Path) -> None:
        self.base_dir = Path(base_dir)
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.base_dir / "bb_agent.sqlite3"
        self.blobs = self.base_dir / "blobs"
        self.blobs.mkdir(parents=True, exist_ok=True)
        conn = _connect(self.db_path)
        try:
            conn.executescript(SCHEMA)
            conn.commit()
        finally:
            conn.close()

    def _conn(self) -> sqlite3.Connection:
        c = _connect(self.db_path)
        return c

    def create_engagement(self, name: str, scope_path: str) -> EngagementRecord:
        eid = str(uuid.uuid4())
        data_dir = str(self.base_dir / "engagements" / eid)
        Path(data_dir).mkdir(parents=True, exist_ok=True)
        rec = EngagementRecord(
            id=eid, name=name, scope_path=scope_path, data_dir=data_dir, status="running"
        )
        conn = self._conn()
        try:
            conn.execute(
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
            conn.commit()
        finally:
            conn.close()
        return rec

    def write_blob(self, engagement_id: str, content: bytes, ext: str = ".bin") -> tuple[str, str, str]:
        h = hashlib.sha256(content).hexdigest()
        sub = self.blobs / engagement_id
        sub.mkdir(parents=True, exist_ok=True)
        path = sub / f"{h}{ext}"
        if not path.exists():
            path.write_bytes(content)
        rel = str(path.relative_to(self.base_dir))
        return h, str(path), rel

    def add_evidence(
        self, engagement_id: str, kind: str, content: bytes, ext: str, meta: dict[str, Any]
    ) -> EvidenceRecord:
        sha, abs_path, _ = self.write_blob(engagement_id, content, ext=ext)
        eid = str(uuid.uuid4())
        rec = EvidenceRecord(
            id=eid, engagement_id=engagement_id, kind=kind, path=abs_path, sha256=sha, meta=meta
        )
        conn = self._conn()
        try:
            conn.execute(
                "INSERT INTO evidence (id, engagement_id, kind, path, sha256, meta) VALUES (?,?,?,?,?,?)",
                (rec.id, rec.engagement_id, rec.kind, rec.path, rec.sha256, json.dumps(meta)),
            )
            conn.commit()
        finally:
            conn.close()
        return rec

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
        conn = self._conn()
        try:
            conn.execute(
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
            conn.commit()
        finally:
            conn.close()
        return rec

    def add_finding(self, finding: FindingRecord) -> None:
        conn = self._conn()
        try:
            conn.execute(
                """INSERT INTO findings (id, engagement_id, title, description, cwe_ids, severity_guess, status, evidence_ids, raw)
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
            conn.commit()
        finally:
            conn.close()

    def list_findings(self, engagement_id: str) -> list[FindingRecord]:
        conn = self._conn()
        try:
            rows = conn.execute(
                "SELECT * FROM findings WHERE engagement_id = ?", (engagement_id,)
            ).fetchall()
        finally:
            conn.close()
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

    def add_training_sample(self, *, engagement_id: str, finding_id: str,
                             text: str, label: str, severity: str, platform: str) -> None:
        import datetime
        conn = self._conn()
        try:
            conn.execute(
                "INSERT INTO training_samples VALUES (?,?,?,?,?,?,?,?)",
                (str(uuid.uuid4()), engagement_id, finding_id, text, label, severity,
                 platform, datetime.datetime.utcnow().isoformat())
            )
            conn.commit()
        finally:
            conn.close()

    def list_training_samples(self) -> list[dict]:
        conn = self._conn()
        try:
            rows = conn.execute("SELECT * FROM training_samples").fetchall()
        finally:
            conn.close()
        return [dict(r) for r in rows]

    def count_training_samples(self) -> int:
        conn = self._conn()
        try:
            result = conn.execute("SELECT COUNT(*) FROM training_samples").fetchone()[0]
        finally:
            conn.close()
        return result

    def add_platform_report(self, *, engagement_id: str, finding_id: str,
                             platform: str, program_handle: str,
                             platform_report_id: str, status: str) -> None:
        import datetime
        now = datetime.datetime.utcnow().isoformat()
        try:
            conn = self._conn()
            try:
                conn.execute(
                    "INSERT INTO platform_reports VALUES (?,?,?,?,?,?,?,?,?)",
                    (str(uuid.uuid4()), engagement_id, finding_id, platform,
                     program_handle, platform_report_id, status, now, now)
                )
                conn.commit()
            finally:
                conn.close()
        except Exception as exc:
            _logger.warning("add_platform_report failed (possibly duplicate): %s", exc)

    def update_platform_report_status(self, platform_report_id: str, status: str) -> None:
        import datetime
        conn = self._conn()
        try:
            conn.execute(
                "UPDATE platform_reports SET status=?, updated_at=? WHERE platform_report_id=?",
                (status, datetime.datetime.utcnow().isoformat(), platform_report_id)
            )
            conn.commit()
        finally:
            conn.close()

    def list_platform_reports(self, engagement_id: str) -> list[dict]:
        conn = self._conn()
        try:
            rows = conn.execute(
                "SELECT * FROM platform_reports WHERE engagement_id=?", (engagement_id,)
            ).fetchall()
        finally:
            conn.close()
        return [dict(r) for r in rows]
