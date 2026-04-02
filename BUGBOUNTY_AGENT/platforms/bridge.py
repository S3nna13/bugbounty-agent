from __future__ import annotations

import asyncio
import hashlib
import logging
from typing import Any

from BUGBOUNTY_AGENT.evidence.models import FindingRecord
from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
from BUGBOUNTY_AGENT.platforms.adapter import PlatformAdapter
from BUGBOUNTY_AGENT.policy.audit import AuditLog

logger = logging.getLogger(__name__)

_SEVERITY_MAP = {"critical": "critical", "high": "high", "medium": "medium",
                  "low": "low", "info": "informational"}


def _finding_hash(finding: FindingRecord) -> str:
    """Compute a SHA-256 content hash for duplicate detection."""
    target = (finding.raw or {}).get("url", "")
    severity = finding.severity_guess or ""
    content = f"{finding.title}:{target}:{severity}"
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


async def _retry_with_backoff(coro_func: Any, *args: Any, max_attempts: int = 3,
                               base_delay: float = 1.0, **kwargs: Any) -> Any:
    """Retry an async callable with exponential backoff."""
    last_exc: Exception | None = None
    for attempt in range(max_attempts):
        try:
            return await coro_func(*args, **kwargs)
        except Exception as exc:
            last_exc = exc
            if attempt < max_attempts - 1:
                delay = base_delay * (2 ** attempt)
                logger.warning(
                    "Retry %d/%d after error: %s (backoff %.1fs)",
                    attempt + 1, max_attempts, exc, delay,
                )
                await asyncio.sleep(delay)
    raise last_exc  # type: ignore[misc]


class PlatformBridge:
    _sem = asyncio.Semaphore(5)

    def __init__(self, *, adapter: PlatformAdapter, store: EvidenceStore,
                 audit: AuditLog, engagement_id: str,
                 platform_name: str = "unknown") -> None:
        self._adapter = adapter
        self._store = store
        self._audit = audit
        self._engagement_id = engagement_id
        self._platform_name = platform_name

    def submit_finding(self, finding: FindingRecord, *,
                       program_handle: str, dry_run: bool = False) -> str | None:
        try:
            existing = self._adapter.list_reports(program_handle)
        except Exception as exc:
            raise RuntimeError(
                f"Failed to list reports for duplicate check: {exc}"
            ) from exc

        if self._is_duplicate(finding, existing):
            self._audit.append("platform_submit_skipped_duplicate",
                               {"finding_id": finding.id, "engagement_id": self._engagement_id})
            return None
        if dry_run:
            self._audit.append("platform_submit_dry_run",
                               {"finding_id": finding.id, "engagement_id": self._engagement_id})
            return None
        url = (finding.raw or {}).get("url", "")
        report_id = self._adapter.submit_report(
            title=finding.title,
            description=finding.description,
            severity=_SEVERITY_MAP.get(finding.severity_guess or "low", "low"),
            program_handle=program_handle,
            url=url,
        )
        self._store.add_platform_report(
            engagement_id=self._engagement_id, finding_id=finding.id,
            platform=self._platform_name, program_handle=program_handle,
            platform_report_id=report_id, status="pending",
        )
        self._audit.append("platform_submitted",
                           {"finding_id": finding.id, "report_id": report_id,
                            "engagement_id": self._engagement_id})
        return report_id

    def _is_duplicate(self, finding: FindingRecord, existing: list) -> bool:
        """Check for duplicates using content-hash matching."""
        finding_h = _finding_hash(finding)
        for r in existing:
            # Build a comparable hash from the existing report fields
            existing_target = getattr(r, 'url', '') or ''
            existing_content = f"{r.title}:{existing_target}:{r.severity}"
            existing_h = hashlib.sha256(existing_content.encode("utf-8")).hexdigest()
            if existing_h == finding_h:
                return True
        return False

    def sync_report_statuses(self, program_handle: str) -> list[dict]:
        reports = self._store.list_platform_reports(self._engagement_id)
        changed = []
        for r in reports:
            if r["program_handle"] != program_handle:
                continue
            new_status = self._adapter.get_report_status(r["platform_report_id"])
            if new_status.value != r["status"]:
                self._store.update_platform_report_status(r["platform_report_id"], new_status.value)
                changed.append({**r, "new_status": new_status.value})
                self._audit.append("platform_status_changed",
                                   {"report_id": r["platform_report_id"],
                                    "old": r["status"], "new": new_status.value,
                                    "engagement_id": self._engagement_id})
        return changed

    async def async_submit_finding(self, finding: FindingRecord, *,
                                    program_handle: str, dry_run: bool = False) -> str | None:
        """Rate-limited async submission with retry and backoff."""
        async with self._sem:
            return await _retry_with_backoff(
                self._async_submit_inner,
                finding, program_handle=program_handle, dry_run=dry_run,
            )

    async def _async_submit_inner(self, finding: FindingRecord, *,
                                   program_handle: str, dry_run: bool = False) -> str | None:
        """Inner async submit — delegates to synchronous submit_finding."""
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            None, lambda: self.submit_finding(finding, program_handle=program_handle, dry_run=dry_run)
        )

    async def async_sync_report_statuses(self, program_handle: str) -> list[dict]:
        """Rate-limited async status sync with retry and backoff."""
        async with self._sem:
            return await _retry_with_backoff(
                self._async_sync_inner,
                program_handle,
            )

    async def _async_sync_inner(self, program_handle: str) -> list[dict]:
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            None, lambda: self.sync_report_statuses(program_handle)
        )
