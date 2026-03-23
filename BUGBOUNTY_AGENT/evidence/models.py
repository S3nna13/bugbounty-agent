"""Pydantic models for engagements, findings, evidence."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class EngagementRecord(BaseModel):
    id: str
    name: str
    status: str = "draft"
    scope_path: str
    created_at: datetime = Field(default_factory=_utc_now)
    data_dir: str


class ToolRunRecord(BaseModel):
    id: str
    engagement_id: str
    tool: str
    argv_summary: str
    exit_code: int | None
    stdout_path: str | None
    stderr_path: str | None
    duration_ms: int | None
    created_at: datetime = Field(default_factory=_utc_now)


class AssetRecord(BaseModel):
    id: str
    engagement_id: str
    host: str
    url: str | None = None
    tech: str | None = None
    source_tool_run_id: str | None = None


class FindingRecord(BaseModel):
    id: str
    engagement_id: str
    title: str
    description: str
    cwe_ids: list[str] = Field(default_factory=list)
    severity_guess: str | None = None
    status: str = "hypothesis"
    evidence_ids: list[str] = Field(default_factory=list)
    raw: dict[str, Any] = Field(default_factory=dict)


class EvidenceRecord(BaseModel):
    id: str
    engagement_id: str
    kind: str
    path: str
    sha256: str
    meta: dict[str, Any] = Field(default_factory=dict)
