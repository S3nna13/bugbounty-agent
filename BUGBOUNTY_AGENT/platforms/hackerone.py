from __future__ import annotations

import logging

import httpx

from BUGBOUNTY_AGENT.platforms.adapter import PlatformReport, ReportStatus
from BUGBOUNTY_AGENT.platforms.rate_limit import rate_limit

logger = logging.getLogger(__name__)

_STATE_MAP = {
    "new": ReportStatus.PENDING, "triaged": ReportStatus.TRIAGED,
    "resolved": ReportStatus.RESOLVED, "not-applicable": ReportStatus.NA,
    "informative": ReportStatus.INFORMATIVE, "duplicate": ReportStatus.DUPLICATE,
}
_BASE = "https://api.hackerone.com/v1"


def _severity_to_h1(severity: str) -> str:
    """Map internal severity to HackerOne severity_rating."""
    mapping = {
        "critical": "critical", "high": "high", "medium": "medium",
        "low": "low", "info": "none", "informational": "none",
    }
    return mapping.get(severity.lower(), "none")


class HackerOneAdapter:
    def __init__(self, api_token: str = "", username: str = "user") -> None:
        self._token = api_token
        self._user = username
        self._program_id_cache: dict[str, str] = {}

    def _auth(self) -> tuple[str, str]:
        return (self._user, self._token)

    def _get_program_id(self, handle: str) -> str:
        """Fetch numeric program ID from HackerOne API using the program handle."""
        if handle in self._program_id_cache:
            return self._program_id_cache[handle]
        rate_limit()
        r = httpx.get(
            f"{_BASE}/programs",
            params={"filter[handle]": handle},
            auth=self._auth(),
            timeout=30,
        )
        if r.status_code < 200 or r.status_code >= 300:
            raise RuntimeError(
                f"HackerOne program lookup failed (HTTP {r.status_code}): {r.text}"
            )
        data = r.json().get("data", [])
        if not data:
            raise ValueError(f"No HackerOne program found for handle: {handle}")
        program_id = str(data[0]["id"])
        self._program_id_cache[handle] = program_id
        return program_id

    def list_reports(self, program_handle: str) -> list[PlatformReport]:
        if not self._token:
            return []
        try:
            rate_limit()
            r = httpx.get(f"{_BASE}/reports",
                          params={"filter[program][]": program_handle, "page[size]": 100},
                          auth=self._auth(), timeout=30)
            if r.status_code < 200 or r.status_code >= 300:
                raise RuntimeError(
                    f"HackerOne list_reports failed (HTTP {r.status_code}): {r.text}"
                )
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
        except Exception as exc:
            logger.warning("hackerone list_reports failed: %s", exc)
            return []

    def submit_report(self, title: str, description: str, severity: str,
                      program_handle: str, url: str) -> str:
        if not self._token:
            raise ValueError("HACKERONE_API_TOKEN not set")
        program_id = self._get_program_id(program_handle)
        payload = {
            "data": {
                "type": "report",
                "attributes": {
                    "title": title,
                    "vulnerability_information": description,
                    "severity_rating": _severity_to_h1(severity),
                    "impact": description,
                },
                "relationships": {
                    "program": {
                        "data": {
                            "type": "program",
                            "id": str(program_id),
                        }
                    }
                },
            }
        }
        rate_limit()
        r = httpx.post(f"{_BASE}/reports", json=payload, auth=self._auth(), timeout=30)
        if r.status_code < 200 or r.status_code >= 300:
            raise RuntimeError(
                f"HackerOne submit failed (HTTP {r.status_code}): {r.text}"
            )
        return r.json()["data"]["id"]

    def get_report_status(self, report_id: str) -> ReportStatus:
        if not self._token:
            return ReportStatus.PENDING
        try:
            rate_limit()
            r = httpx.get(f"{_BASE}/reports/{report_id}", auth=self._auth(), timeout=30)
            r.raise_for_status()
            state = r.json()["data"]["attributes"].get("state", "new")
            return _STATE_MAP.get(state, ReportStatus.PENDING)
        except Exception as exc:
            logger.warning("hackerone get_report_status failed for %s: %s", report_id, exc)
            return ReportStatus.PENDING

    def sync_scope(self, program_handle: str) -> dict:
        if not self._token:
            return {}
        try:
            rate_limit()
            r = httpx.get(f"{_BASE}/programs/{program_handle}",
                          auth=self._auth(), timeout=30)
            r.raise_for_status()
            return r.json().get("data", {})
        except Exception as exc:
            logger.warning("hackerone sync_scope failed for %s: %s", program_handle, exc)
            return {}

    def add_comment(self, report_id: str, comment: str) -> None:
        if not self._token:
            return
        try:
            rate_limit()
            httpx.post(f"{_BASE}/reports/{report_id}/activities",
                       json={"data": {"type": "activity-comment",
                                      "attributes": {"message": comment}}},
                       auth=self._auth(), timeout=30)
        except Exception as exc:
            logger.warning("hackerone add_comment failed for %s: %s", report_id, exc)
