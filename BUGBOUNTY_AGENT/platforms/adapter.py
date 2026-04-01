from __future__ import annotations
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol, runtime_checkable


class ReportStatus(str, Enum):
    PENDING = "pending"
    ACCEPTED = "accepted"
    DUPLICATE = "duplicate"
    NA = "na"
    INFORMATIVE = "informative"
    TRIAGED = "triaged"
    RESOLVED = "resolved"


@dataclass
class PlatformReport:
    report_id: str
    title: str
    severity: str
    status: ReportStatus
    url: str
    program_handle: str
    platform: str
    raw: dict[str, Any] | None = None


@runtime_checkable
class PlatformAdapter(Protocol):
    def sync_scope(self, program_handle: str) -> dict[str, Any]: ...
    def list_reports(self, program_handle: str) -> list[PlatformReport]: ...
    def submit_report(self, title: str, description: str, severity: str,
                      program_handle: str, url: str) -> str: ...
    def get_report_status(self, report_id: str) -> ReportStatus: ...
    def add_comment(self, report_id: str, comment: str) -> None: ...
