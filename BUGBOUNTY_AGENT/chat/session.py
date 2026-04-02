"""Chat session persistence — shares the EvidenceStore SQLite database."""

from __future__ import annotations

import json
import sqlite3
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CHAT_SCHEMA = """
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
"""


@dataclass
class ChatSession:
    id: str
    name: str
    model: str
    created_at: datetime
    engagement_id: str | None = None
    messages: list[dict[str, Any]] = field(default_factory=list)


def _connect(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    return conn


class SessionStore:
    """Persists chat sessions and messages in the shared EvidenceStore SQLite DB."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        conn = _connect(db_path)
        try:
            conn.executescript(CHAT_SCHEMA)
            conn.commit()
        finally:
            conn.close()

    def create_session(
        self, name: str, model: str, engagement_id: str | None = None
    ) -> ChatSession:
        sid = str(uuid.uuid4())
        now = datetime.now(timezone.utc).isoformat()
        conn = _connect(self.db_path)
        try:
            conn.execute(
                "INSERT INTO chat_sessions (id, name, engagement_id, model, created_at) VALUES (?,?,?,?,?)",
                (sid, name, engagement_id, model, now),
            )
            conn.commit()
        finally:
            conn.close()
        return ChatSession(
            id=sid,
            name=name,
            model=model,
            created_at=datetime.fromisoformat(now),
            engagement_id=engagement_id,
        )

    def load_session(self, session_id: str) -> ChatSession | None:
        conn = _connect(self.db_path)
        try:
            row = conn.execute(
                "SELECT * FROM chat_sessions WHERE id = ?", (session_id,)
            ).fetchone()
            if row is None:
                return None
            messages = self.get_messages(session_id)
            return ChatSession(
                id=row["id"],
                name=row["name"],
                model=row["model"],
                created_at=datetime.fromisoformat(row["created_at"]),
                engagement_id=row["engagement_id"],
                messages=messages,
            )
        finally:
            conn.close()

    def list_sessions(self) -> list[ChatSession]:
        conn = _connect(self.db_path)
        try:
            rows = conn.execute(
                "SELECT * FROM chat_sessions ORDER BY created_at DESC"
            ).fetchall()
        finally:
            conn.close()
        return [
            ChatSession(
                id=r["id"],
                name=r["name"],
                model=r["model"],
                created_at=datetime.fromisoformat(r["created_at"]),
                engagement_id=r["engagement_id"],
            )
            for r in rows
        ]

    def append_message(
        self,
        session_id: str,
        role: str,
        content: str,
        tool_uses: list[dict[str, Any]] | None = None,
    ) -> None:
        mid = str(uuid.uuid4())
        now = datetime.now(timezone.utc).isoformat()
        conn = _connect(self.db_path)
        try:
            conn.execute(
                "INSERT INTO chat_messages (id, session_id, role, content, ts, tool_uses) VALUES (?,?,?,?,?,?)",
                (mid, session_id, role, content, now, json.dumps(tool_uses or [])),
            )
            conn.commit()
        finally:
            conn.close()

    def get_messages(self, session_id: str) -> list[dict[str, Any]]:
        conn = _connect(self.db_path)
        try:
            rows = conn.execute(
                "SELECT role, content FROM chat_messages WHERE session_id = ? ORDER BY ts ASC",
                (session_id,),
            ).fetchall()
        finally:
            conn.close()
        return [{"role": r["role"], "content": r["content"]} for r in rows]

    def update_engagement(self, session_id: str, engagement_id: str) -> None:
        conn = _connect(self.db_path)
        try:
            conn.execute(
                "UPDATE chat_sessions SET engagement_id = ? WHERE id = ?",
                (engagement_id, session_id),
            )
            conn.commit()
        finally:
            conn.close()
