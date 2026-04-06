from __future__ import annotations

import logging
from typing import Any

import httpx

from BUGBOUNTY_AGENT.platforms.adapter import PlatformReport, ReportStatus
from BUGBOUNTY_AGENT.platforms.rate_limit import rate_limit

logger = logging.getLogger(__name__)

_STATE_MAP = {
    "new": ReportStatus.PENDING,
    "unresolved": ReportStatus.PENDING,
    "triaged": ReportStatus.TRIAGED,
    "resolved": ReportStatus.RESOLVED,
    "not_applicable": ReportStatus.NA,
    "informational": ReportStatus.INFORMATIVE,
    "duplicate": ReportStatus.DUPLICATE,
}
_BASE = "https://bugcrowd.com/api/v1"


class BugcrowdAdapter:
    def __init__(self, api_key: str = "") -> None:
        self._key = api_key

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Token {self._key}", "Accept": "application/json",
                "Content-Type": "application/json"}

    def list_reports(self, program_handle: str) -> list[PlatformReport]:
        if not self._key:
            return []
        try:
            rate_limit()
            r = httpx.get(f"{_BASE}/submissions",
                          params={"program": program_handle, "page[limit]": 100},
                          headers=self._headers(), timeout=30)
            r.raise_for_status()
            out = []
            for item in r.json().get("data", []):
                attrs = item.get("attributes", {})
                state = attrs.get("state", "new")
                out.append(PlatformReport(
                    report_id=item["id"],
                    title=attrs.get("title", ""),
                    severity=attrs.get("severity", "none"),
                    status=_STATE_MAP.get(state, ReportStatus.PENDING),
                    url=f"https://bugcrowd.com/submissions/{item['id']}",
                    program_handle=program_handle,
                    platform="bugcrowd",
                ))
            return out
        except Exception as exc:
            logger.warning("bugcrowd list_reports failed: %s", exc)
            return []

    def submit_report(self, title: str, description: str, severity: str,
                      program_handle: str, url: str) -> str:
        if not self._key:
            raise ValueError("BUGCROWD_API_KEY not set")
        try:
            payload = {"data": {"type": "submission", "attributes": {
                "title": title, "description": description, "severity": severity,
                "vulnerability_url": url,
            }, "relationships": {"program": {"data": {
                "type": "program", "attributes": {"code": program_handle}
            }}}}}
            rate_limit()
            r = httpx.post(f"{_BASE}/submissions", json=payload,
                           headers=self._headers(), timeout=30)
            r.raise_for_status()
            return r.json()["data"]["id"]
        except Exception as e:
            raise RuntimeError(f"Bugcrowd submit failed: {e}") from e

    def get_report_status(self, report_id: str) -> ReportStatus:
        if not self._key:
            return ReportStatus.PENDING
        try:
            rate_limit()
            r = httpx.get(f"{_BASE}/submissions/{report_id}",
                          headers=self._headers(), timeout=30)
            r.raise_for_status()
            state = r.json()["data"]["attributes"].get("state", "new")
            return _STATE_MAP.get(state, ReportStatus.PENDING)
        except Exception as exc:
            logger.warning("bugcrowd get_report_status failed for %s: %s", report_id, exc)
            return ReportStatus.PENDING

    def sync_scope(self, program_handle: str) -> dict[str, Any]:
        if not self._key:
            return {}
        try:
            rate_limit()
            r = httpx.get(f"{_BASE}/programs/{program_handle}",
                          headers=self._headers(), timeout=30)
            r.raise_for_status()
            return r.json().get("data", {})
        except Exception as exc:
            logger.warning("bugcrowd sync_scope failed for %s: %s", program_handle, exc)
            return {}

    def add_comment(self, report_id: str, comment: str) -> None:
        if not self._key:
            return
        try:
            rate_limit()
            httpx.post(f"{_BASE}/submissions/{report_id}/comments",
                       json={"data": {"type": "comment",
                                      "attributes": {"body": comment}}},
                       headers=self._headers(), timeout=30)
        except Exception as exc:
            logger.warning("bugcrowd add_comment failed for %s: %s", report_id, exc)
