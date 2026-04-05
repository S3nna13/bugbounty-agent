"""Tests for chat session persistence (SessionStore)."""

from __future__ import annotations

from pathlib import Path

import pytest

from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
from BUGBOUNTY_AGENT.chat.session import SessionStore


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    store = EvidenceStore(tmp_path)
    return store.db_path


def test_create_session(db_path: Path) -> None:
    ss = SessionStore(db_path)
    session = ss.create_session("test-session", model="claude-opus-4-6")
    assert session.id
    assert session.name == "test-session"
    assert session.model == "claude-opus-4-6"
    assert session.engagement_id is None


def test_load_session_roundtrip(db_path: Path) -> None:
    ss = SessionStore(db_path)
    created = ss.create_session("roundtrip", model="claude-sonnet-4-6")
    loaded = ss.load_session(created.id)
    assert loaded is not None
    assert loaded.id == created.id
    assert loaded.name == "roundtrip"


def test_load_nonexistent_session(db_path: Path) -> None:
    ss = SessionStore(db_path)
    assert ss.load_session("nonexistent-id") is None


def test_append_and_get_messages(db_path: Path) -> None:
    ss = SessionStore(db_path)
    session = ss.create_session("msg-test", model="claude-opus-4-6")
    ss.append_message(session.id, "user", "Hello")
    ss.append_message(session.id, "assistant", "Hi there")
    ss.append_message(session.id, "user", "How are you?")

    messages = ss.get_messages(session.id)
    assert len(messages) == 3
    assert messages[0]["role"] == "user"
    assert messages[0]["content"] == "Hello"
    assert messages[1]["role"] == "assistant"
    assert messages[2]["content"] == "How are you?"


def test_message_ordering_preserved(db_path: Path) -> None:
    ss = SessionStore(db_path)
    session = ss.create_session("order-test", model="claude-opus-4-6")
    for i in range(5):
        ss.append_message(session.id, "user", f"message {i}")

    messages = ss.get_messages(session.id)
    contents = [m["content"] for m in messages]
    assert contents == [f"message {i}" for i in range(5)]


def test_list_sessions(db_path: Path) -> None:
    ss = SessionStore(db_path)
    ss.create_session("alpha", model="claude-opus-4-6")
    ss.create_session("beta", model="claude-opus-4-6")
    ss.create_session("gamma", model="claude-opus-4-6")

    sessions = ss.list_sessions()
    assert len(sessions) == 3
    names = {s.name for s in sessions}
    assert names == {"alpha", "beta", "gamma"}


def test_update_engagement(db_path: Path) -> None:
    ss = SessionStore(db_path)
    session = ss.create_session("eng-test", model="claude-opus-4-6")
    assert session.engagement_id is None

    ss.update_engagement(session.id, "eng-123")
    loaded = ss.load_session(session.id)
    assert loaded is not None
    assert loaded.engagement_id == "eng-123"


def test_chat_schema_coexists_with_evidence_schema(db_path: Path) -> None:
    """Chat tables and evidence tables should both exist in the same DB."""
    import sqlite3
    conn = sqlite3.connect(str(db_path))
    tables = {
        row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    }
    conn.close()
    assert "chat_sessions" in tables
    assert "chat_messages" in tables
    assert "engagements" in tables
    assert "findings" in tables
