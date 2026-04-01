from __future__ import annotations
from typing import Any
from BUGBOUNTY_AGENT.platforms.adapter import PlatformReport, ReportStatus

_STATE_MAP = {
    "new": ReportStatus.PENDING, "triaged": ReportStatus.TRIAGED,
    "resolved": ReportStatus.RESOLVED, "not-applicable": ReportStatus.NA,
    "informative": ReportStatus.INFORMATIVE, "duplicate": ReportStatus.DUPLICATE,
}
_BASE = "https://api.hackerone.com/v1"

class HackerOneAdapter:
    def __init__(self, api_token: str = "", username: str = "user") -> None:
        self._token = api_token
        self._user = username

    def _auth(self) -> tuple[str, str]:
        return (self._user, self._token)

    def list_reports(self, program_handle: str) -> list[PlatformReport]:
        if not self._token:
            return []
        try:
            import httpx
            r = httpx.get(f"{_BASE}/reports",
                          params={"filter[program][]": program_handle, "page[size]": 100},
                          auth=self._auth(), timeout=30)
            r.raise_for_status()
            out = []
            for item in r.json().get("data", []):
                attrs = item.get("attributes", {})
                sev = (attrs.get("severity") or {}).get("rating", "none")
                state = attrs.get("state", "new")
                out.append(PlatformReport(
                    report_id=item["id"], title=attrs.get("title", ""),
                    severity=sev, status=_STATE_MAP.get(state, ReportStatus.PENDING),
                    url=f"https://hackerone.com/reports/{item['id']}",
                    program_handle=program_handle, platform="hackerone",
                ))
            return out
        except Exception:
            return []

    def submit_report(self, title: str, description: str, severity: str,
                      program_handle: str, url: str) -> str:
        if not self._token:
            raise ValueError("HACKERONE_API_TOKEN not set")
        try:
            import httpx
            payload = {"data": {"type": "report", "attributes": {
                "title": title, "vulnerability_information": description,
                "impact": description, "severity_rating": severity,
            }, "relationships": {"program": {"data": {
                "type": "program", "attributes": {"handle": program_handle}
            }}}}}
            r = httpx.post(f"{_BASE}/reports", json=payload, auth=self._auth(), timeout=30)
            r.raise_for_status()
            return r.json()["data"]["id"]
        except Exception as e:
            raise RuntimeError(f"HackerOne submit failed: {e}") from e

    def get_report_status(self, report_id: str) -> ReportStatus:
        if not self._token:
            return ReportStatus.PENDING
        try:
            import httpx
            r = httpx.get(f"{_BASE}/reports/{report_id}", auth=self._auth(), timeout=30)
            r.raise_for_status()
            state = r.json()["data"]["attributes"].get("state", "new")
            return _STATE_MAP.get(state, ReportStatus.PENDING)
        except Exception:
            return ReportStatus.PENDING

    def sync_scope(self, program_handle: str) -> dict:
        if not self._token:
            return {}
        try:
            import httpx
            r = httpx.get(f"{_BASE}/programs/{program_handle}",
                          auth=self._auth(), timeout=30)
            r.raise_for_status()
            return r.json().get("data", {})
        except Exception:
            return {}

    def add_comment(self, report_id: str, comment: str) -> None:
        if not self._token:
            return
        try:
            import httpx
            httpx.post(f"{_BASE}/reports/{report_id}/activities",
                       json={"data": {"type": "activity-comment",
                                      "attributes": {"message": comment}}},
                       auth=self._auth(), timeout=30)
        except Exception:
            pass
