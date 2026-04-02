"""OWASP ZAP passive spider + alert fetch via REST (urllib, no extra deps)."""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import time
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlparse, quote
from urllib.request import Request, urlopen

from BUGBOUNTY_AGENT.tools.runner import RunResult

logger = logging.getLogger(__name__)


def _proxy() -> str | None:
    try:
        from BUGBOUNTY_AGENT.config import get_settings
        val = get_settings().zap_proxy
        if val:
            return val
    except Exception:
        pass
    return os.environ.get("ZAP_PROXY") or os.environ.get("ZAP_URL")


def _api_key() -> str | None:
    try:
        from BUGBOUNTY_AGENT.config import get_settings
        val = get_settings().zap_api_key
        if val:
            return val
    except Exception:
        pass
    return os.environ.get("ZAP_API_KEY")


def zap_get(path: str, params: dict[str, str] | None = None) -> Any:
    base = _proxy()
    if not base:
        return None
    base = base.rstrip("/")
    p = dict(params or {})
    q = urlencode(p)
    url = f"{base}{path}?{q}"
    headers = {"Accept": "application/json"}
    k = _api_key()
    if k:
        headers["X-ZAP-API-Key"] = k
    try:
        req = Request(url, headers=headers)
        with urlopen(req, timeout=180) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return json.loads(body)
    except (HTTPError, URLError, json.JSONDecodeError, TimeoutError, OSError):
        return None


def _validate_target_url(url: str) -> str:
    """Validate target URL is not pointing to private/reserved IPs (SSRF prevention)."""
    parsed = urlparse(url)
    hostname = parsed.hostname
    if not hostname:
        raise ValueError(f"Invalid target URL (no hostname): {url!r}")
    # Check if hostname is an IP address in a private/reserved range
    try:
        ip = ipaddress.ip_address(hostname)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
            raise ValueError(
                f"Target URL hostname {hostname!r} resolves to a private/reserved IP range. "
                "Only publicly routable targets are allowed."
            )
    except ValueError as exc:
        if "private" in str(exc).lower() or "reserved" in str(exc).lower() or "routable" in str(exc).lower():
            raise
        # Not an IP address - hostname is fine (could be a domain)
    return url


def run_zap_passive_spider(
    target_url: str,
    out_dir: Path,
    *,
    timeout_sec: float = 900.0,
) -> RunResult:
    """
    Run ZAP spider against target_url, wait briefly, fetch alerts JSON.
    Set ZAP_PROXY (e.g. http://127.0.0.1:8080) and ZAP_API_KEY to enable.
    """
    target_url = _validate_target_url(target_url)
    out_dir.mkdir(parents=True, exist_ok=True)
    summary_path = out_dir / "zap_passive_summary.json"
    err_path = out_dir / "zap.err"
    argv_summary = ["zap_passive", target_url[:200]]
    t0 = time.perf_counter()

    if not _proxy():
        summary_path.write_text(
            json.dumps({"ok": False, "error": "set_ZAP_PROXY_and_ZAP_API_KEY"}),
            encoding="utf-8",
        )
        err_path.write_text("ZAP_PROXY not set\n", encoding="utf-8")
        return RunResult(
            exit_code=-3,
            stdout_path=str(summary_path),
            stderr_path=str(err_path),
            duration_ms=int((time.perf_counter() - t0) * 1000),
            argv=argv_summary,
        )

    safe_target = quote(target_url, safe="")
    scan = zap_get("/JSON/spider/action/scan/", {"url": safe_target, "recurse": "true"})
    scan_id = None
    if isinstance(scan, dict):
        scan_id = scan.get("scan")

    deadline = time.monotonic() + min(timeout_sec, 600.0)
    if scan_id is not None:
        while time.monotonic() < deadline:
            st = zap_get("/JSON/spider/view/status/", {"scanId": str(scan_id)})
            if isinstance(st, dict):
                pct = str(st.get("status", "0")).replace("%", "")
                try:
                    if float(pct) >= 100.0:
                        break
                except ValueError:
                    pass
            time.sleep(1.5)

    # Passive queue drain (best effort)
    while time.monotonic() < deadline:
        rec = zap_get("/JSON/pscan/view/recordsToScan/", {})
        if isinstance(rec, dict):
            try:
                if int(str(rec.get("recordsToScan", "0"))) == 0:
                    break
            except ValueError:
                break
        time.sleep(1.0)

    alerts_resp = zap_get("/JSON/core/view/alerts/", {"baseurl": safe_target})
    payload: dict[str, Any] = {
        "ok": True,
        "target": target_url,
        "alerts": alerts_resp,
    }
    summary_path.write_text(json.dumps(payload, indent=2)[:500_000], encoding="utf-8")
    err_path.write_text("", encoding="utf-8")
    ms = int((time.perf_counter() - t0) * 1000)
    return RunResult(
        exit_code=0,
        stdout_path=str(summary_path),
        stderr_path=str(err_path),
        duration_ms=ms,
        argv=argv_summary,
    )
