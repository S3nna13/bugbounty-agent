from __future__ import annotations

import logging
import time
from typing import Any

import httpx

from BUGBOUNTY_AGENT.platforms.adapter import PlatformReport, ReportStatus
from BUGBOUNTY_AGENT.platforms.rate_limit import rate_limit

logger = logging.getLogger(__name__)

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
_TOKEN_URL = "https://login.intigriti.com/connect/token"


class IntigritiAdapter:
    def __init__(self, client_id: str = "", client_secret: str = "") -> None:
        self._client_id = client_id
        self._secret = client_secret
        self._access_token: str | None = None
        self._token_expires_at: float = 0.0

    def _get_access_token(self) -> str:
        """Exchange client credentials for an OAuth 2.0 access token, with caching."""
        now = time.monotonic()
        if self._access_token and now < self._token_expires_at:
            return self._access_token

        rate_limit()
        resp = httpx.post(
            _TOKEN_URL,
            data={
                "grant_type": "client_credentials",
                "client_id": self._client_id,
                "client_secret": self._secret,
            },
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            timeout=30,
        )
        resp.raise_for_status()
        body = resp.json()
        self._access_token = body["access_token"]
        # Cache with a 60-second safety margin
        expires_in = body.get("expires_in", 3600)
        self._token_expires_at = now + max(expires_in - 60, 0)
        return self._access_token  # type: ignore[return-value]

    def _headers(self) -> dict[str, str]:
        token = self._get_access_token()
        return {"Authorization": f"Bearer {token}",
                "Accept": "application/json",
                "Content-Type": "application/json"}

    def list_reports(self, program_handle: str) -> list[PlatformReport]:
        if not self._secret:
            return []
        try:
            rate_limit()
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
        except Exception as exc:
            logger.warning("intigriti list_reports failed: %s", exc)
            return []

    def submit_report(self, title: str, description: str, severity: str,
                      program_handle: str, url: str) -> str:
        if not self._secret:
            raise ValueError("INTIGRITI_CLIENT_SECRET not set")
        try:
            payload = {
                "programId": program_handle,
                "title": title,
                "description": description,
                "severity": severity,
                "endpoint": url,
            }
            rate_limit()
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
            rate_limit()
            r = httpx.get(f"{_BASE}/submissions/{report_id}",
                          headers=self._headers(), timeout=30)
            r.raise_for_status()
            state = r.json().get("state", {}).get("status", "new")
            return _STATE_MAP.get(state, ReportStatus.PENDING)
        except Exception as exc:
            logger.warning("intigriti get_report_status failed for %s: %s", report_id, exc)
            return ReportStatus.PENDING

    def sync_scope(self, program_handle: str) -> dict[str, Any]:
        if not self._secret:
            return {}
        try:
            rate_limit()
            r = httpx.get(f"{_BASE}/programs/{program_handle}",
                          headers=self._headers(), timeout=30)
            r.raise_for_status()
            return r.json()
        except Exception as exc:
            logger.warning("intigriti sync_scope failed for %s: %s", program_handle, exc)
            return {}

    def add_comment(self, report_id: str, comment: str) -> None:
        if not self._secret:
            return
        try:
            rate_limit()
            httpx.post(f"{_BASE}/submissions/{report_id}/comments",
                       json={"message": comment},
                       headers=self._headers(), timeout=30)
        except Exception as exc:
            logger.warning("intigriti add_comment failed for %s: %s", report_id, exc)
