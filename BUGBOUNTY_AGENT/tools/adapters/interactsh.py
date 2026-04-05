"""Interactsh OOB interaction server for blind vulnerability detection."""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool, which_or_raise
from BUGBOUNTY_AGENT.tools.validators import validate_url

logger = logging.getLogger(__name__)

_OOB_URL_RE = re.compile(r"([a-z0-9]+\.oast\.fun|[a-z0-9]+\.[a-z0-9]+\.interactsh[.\w]*)")


def start_interactsh(
    work_dir: Path,
    *,
    server: str = "https://oast.fun",
    timeout: int = 30,
) -> tuple[RunResult, str]:
    """Start interactsh-client and extract the OOB interaction URL.

    Returns a (RunResult, oob_url) tuple.  The oob_url is parsed from
    the tool's stdout/stderr output.  If extraction fails the URL is
    returned as an empty string.
    """
    validate_url(server)
    exe = which_or_raise("interactsh-client")
    interactions_file = work_dir / "interactions.json"
    stdout_path = work_dir / "interactsh.stdout"
    stderr_path = work_dir / "interactsh.err"

    argv = [
        exe,
        "-server", server,
        "-json",
        "-o", str(interactions_file),
    ]

    result = run_tool(
        argv,
        cwd=work_dir,
        timeout_sec=float(timeout),
        stdout_path=stdout_path,
        stderr_path=stderr_path,
    )

    # Extract the OOB URL from stdout or stderr
    oob_url = ""
    for path in (stdout_path, stderr_path):
        if path.exists():
            content = path.read_text(errors="replace")
            match = _OOB_URL_RE.search(content)
            if match:
                oob_url = match.group(0)
                break

    return result, oob_url


def poll_interactions(interactions_file: Path) -> list[dict]:
    """Read the interactsh JSON output file and return interaction records.

    Each line in the file is a JSON object representing one OOB
    interaction.  Malformed lines are silently skipped.
    """
    if not interactions_file.exists():
        logger.debug("Interactions file not found: %s", interactions_file)
        return []

    records: list[dict] = []
    for line in interactions_file.read_text(errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            logger.debug("Skipping malformed interaction line: %s", line[:120])
    return records
