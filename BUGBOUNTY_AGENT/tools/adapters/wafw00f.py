"""WAF fingerprinting with wafw00f."""

from __future__ import annotations

import json
import logging
from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool, which_or_raise
from BUGBOUNTY_AGENT.tools.validators import validate_url

logger = logging.getLogger(__name__)


def run_wafw00f(
    target_url: str,
    work_dir: Path,
    *,
    timeout: int = 60,
) -> RunResult:
    """Detect WAF for *target_url* using wafw00f.

    Equivalent to: ``wafw00f <url> -o <output> -f json``
    """
    target_url = validate_url(target_url)
    exe = which_or_raise("wafw00f")
    out = work_dir / "wafw00f.json"
    err = work_dir / "wafw00f.err"
    argv = [exe, target_url, "-o", str(out), "-f", "json"]
    return run_tool(
        argv,
        cwd=work_dir,
        timeout_sec=float(timeout),
        stdout_path=work_dir / "wafw00f.stdout",
        stderr_path=err,
    )


def parse_wafw00f(output_path: Path) -> dict | None:
    """Parse wafw00f JSON output and return WAF info, or *None* if no WAF detected."""
    if not output_path.exists():
        return None
    try:
        data = json.loads(output_path.read_text())
    except (json.JSONDecodeError, OSError):
        logger.warning("Failed to parse wafw00f output: %s", output_path)
        return None
    # wafw00f JSON is typically a list of dicts
    if isinstance(data, list):
        for entry in data:
            if isinstance(entry, dict) and entry.get("firewall") and entry["firewall"] != "None":
                return entry
    elif isinstance(data, dict) and data.get("firewall") and data["firewall"] != "None":
        return data
    return None
