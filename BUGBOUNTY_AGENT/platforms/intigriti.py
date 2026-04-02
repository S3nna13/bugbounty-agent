from __future__ import annotations

from typing import Any

from BUGBOUNTY_AGENT.platforms.adapter import PlatformReport, ReportStatus

_STATE_MAP = {
    "new": ReportStatus.PENDING,
    "triage": ReportStatus.TRIAGED,
    "accepted": ReportStatus.ACCEPTED,
    "resolved": ReportStatus.RESOLVED,
    "informative": ReportStatus.INFORMATIVE,
    "not_applicable": ReportStatus.NA,
    "duplicate": ReportStatus.DUPLICATE,
}
_BASE = "https://api.intigriti.com/core/researcher/v1"


class IntigritiAdapter:
    def __init__(self, client_secret: str = "") -> None:
        self._secret = client_secret

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._secret}",
                "Accept": "application/json",
                "Content-Type": "application/json"}

    def list_reports(self, program_handle: str) -> list[PlatformReport]:
        if not self._secret:
            return []
        try:
            import httpx
            r = httpx.get(f"{_BASE}/submissions",
                          params={"programId": program_handle, "limit": 100},
                          headers=self._headers(), timeout=30)
            r.raise_for_status()
            out = []
            for item in r.json().get("records", []):
                state = item.get("state", {}).get("status", "new")
                severity = item.get("severity", {}).get("value", "none")
                out.append(PlatformReport(
                    report_id=item["id"],
                    title=item.get("title", ""),
                    severity=str(severity),
                    status=_STATE_MAP.get(state, ReportStatus.PENDING),
                    url=f"https://app.intigriti.com/researcher/submissions/{item['id']}",
                    program_handle=program_handle,
                    platform="intigriti",
                ))
            return out
        except Exception:
            return []

    def submit_report(self, title: str, description: str, severity: str,
                      program_handle: str, url: str) -> str:
        if not self._secret:
            raise ValueError("INTIGRITI_CLIENT_SECRET not set")
        try:
            import httpx
            payload = {
                "programId": program_handle,
                "title": title,
                "description": description,
                "severity": severity,
                "endpoint": url,
            }
            r = httpx.post(f"{_BASE}/submissions", json=payload,
                           headers=self._headers(), timeout=30)
            r.raise_for_status()
            return r.json()["id"]
        except Exception as e:
            raise RuntimeError(f"Intigriti submit failed: {e}") from e

    def get_report_status(self, report_id: str) -> ReportStatus:
        if not self._secret:
            return ReportStatus.PENDING
        try:
            import httpx
            r = httpx.get(f"{_BASE}/submissions/{report_id}",
                          headers=self._headers(), timeout=30)
            r.raise_for_status()
            state = r.json().get("state", {}).get("status", "new")
            return _STATE_MAP.get(state, ReportStatus.PENDING)
        except Exception:
            return ReportStatus.PENDING

    def sync_scope(self, program_handle: str) -> dict[str, Any]:
        if not self._secret:
            return {}
        try:
            import httpx
            r = httpx.get(f"{_BASE}/programs/{program_handle}",
                          headers=self._headers(), timeout=30)
            r.raise_for_status()
            return r.json()
        except Exception:
            return {}

    def add_comment(self, report_id: str, comment: str) -> None:
        if not self._secret:
            return
        try:
            import httpx
            httpx.post(f"{_BASE}/submissions/{report_id}/comments",
                       json={"message": comment},
                       headers=self._headers(), timeout=30)
        except Exception:
            pass
