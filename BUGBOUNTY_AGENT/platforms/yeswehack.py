from __future__ import annotations

import logging
from typing import Any

import httpx

from BUGBOUNTY_AGENT.platforms.adapter import PlatformReport, ReportStatus
from BUGBOUNTY_AGENT.platforms.rate_limit import rate_limit

logger = logging.getLogger(__name__)

_STATE_MAP = {
    "pending": ReportStatus.PENDING,
    "accepted": ReportStatus.ACCEPTED,
    "fixed": ReportStatus.RESOLVED,
    "not_applicable": ReportStatus.NA,
    "informative": ReportStatus.INFORMATIVE,
    "duplicate": ReportStatus.DUPLICATE,
    "triage": ReportStatus.TRIAGED,
}
_BASE = "https://api.yeswehack.com"


class YesWeHackAdapter:
    def __init__(self, token: str = "") -> None:
        self._token = token

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._token}",
                "Accept": "application/json",
                "Content-Type": "application/json"}

    def list_reports(self, program_handle: str) -> list[PlatformReport]:
        if not self._token:
            return []
        try:
            rate_limit()
            r = httpx.get(f"{_BASE}/reports",
                          params={"program": program_handle, "page": 1, "nb_results_per_page": 100},
                          headers=self._headers(), timeout=30)
            r.raise_for_status()
            out = []
            for item in r.json().get("items", []):
                state = item.get("status", {}).get("workflow_state", "pending")
                severity = item.get("cvss", {}).get("criticity", "none")
                out.append(PlatformReport(
                    report_id=str(item["id"]),
                    title=item.get("title", ""),
                    severity=str(severity),
                    status=_STATE_MAP.get(state, ReportStatus.PENDING),
                    url=f"https://yeswehack.com/dashboard/reports/{item['id']}",
                    program_handle=program_handle,
                    platform="yeswehack",
                ))
            return out
        except Exception as exc:
            logger.warning("yeswehack list_reports failed: %s", exc)
            return []

    def submit_report(self, title: str, description: str, severity: str,
                      program_handle: str, url: str) -> str:
        if not self._token:
            raise ValueError("YESWEHACK_TOKEN not set")
        try:
            payload = {
                "program": {"slug": program_handle},
                "title": title,
                "description": description,
                "impact": description,
                "endpoint": url,
            }
            rate_limit()
            r = httpx.post(f"{_BASE}/reports", json=payload,
                           headers=self._headers(), timeout=30)
            r.raise_for_status()
            return str(r.json()["id"])
        except Exception as e:
            raise RuntimeError(f"YesWeHack submit failed: {e}") from e

    def get_report_status(self, report_id: str) -> ReportStatus:
        if not self._token:
            return ReportStatus.PENDING
        try:
            rate_limit()
            r = httpx.get(f"{_BASE}/reports/{report_id}",
                          headers=self._headers(), timeout=30)
            r.raise_for_status()
            state = r.json().get("status", {}).get("workflow_state", "pending")
            return _STATE_MAP.get(state, ReportStatus.PENDING)
        except Exception as exc:
            logger.warning("yeswehack get_report_status failed for %s: %s", report_id, exc)
            return ReportStatus.PENDING

    def sync_scope(self, program_handle: str) -> dict[str, Any]:
        if not self._token:
            return {}
        try:
            rate_limit()
            r = httpx.get(f"{_BASE}/programs/{program_handle}",
                          headers=self._headers(), timeout=30)
            r.raise_for_status()
            return r.json()
        except Exception as exc:
            logger.warning("yeswehack sync_scope failed for %s: %s", program_handle, exc)
            return {}

    def add_comment(self, report_id: str, comment: str) -> None:
        if not self._token:
            return
        try:
            rate_limit()
            httpx.post(f"{_BASE}/reports/{report_id}/comments",
                       json={"message": comment},
                       headers=self._headers(), timeout=30)
        except Exception as exc:
            logger.warning("yeswehack add_comment failed for %s: %s", report_id, exc)
