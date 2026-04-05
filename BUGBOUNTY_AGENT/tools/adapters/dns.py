"""DNS resolution adapter: dnsx (projectdiscovery)."""

from __future__ import annotations

import logging
from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool, which_or_raise

logger = logging.getLogger(__name__)

_DNS_RECORD_TYPES = {"A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA", "PTR", "SRV", "CAA"}

_DEFAULT_RECORD_TYPES = ["a", "cname", "mx", "ns", "txt"]


def run_dnsx(
    hosts_file: Path,
    out_dir: Path,
    *,
    record_types: list[str] | None = None,
    rate_limit: int | None = None,
    timeout_sec: float = 300.0,
) -> RunResult:
    """Run dnsx DNS resolution against a list of hosts.

    Outputs JSON lines to dnsx.jsonl. Each line contains the host and
    resolved records. CNAME entries pointing to dangling domains are
    flagged as potential subdomain takeover candidates by parse_dnsx_jsonl().

    Requires: dnsx on PATH (go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest)
    """
    exe = which_or_raise("dnsx")
    out = out_dir / "dnsx.jsonl"
    err = out_dir / "dnsx.err"

    rtypes = record_types or _DEFAULT_RECORD_TYPES
    # Filter to allowed DNS record types only
    validated: list[str] = []
    for rt in rtypes:
        if rt.upper() in _DNS_RECORD_TYPES:
            validated.append(rt)
        else:
            logger.warning("Dropping unsupported DNS record type: %s", rt)
    rtypes = validated or _DEFAULT_RECORD_TYPES
    # Build record-type flags: -a -cname -mx -ns -txt
    rt_flags: list[str] = []
    for rt in rtypes:
        rt_flags.append(f"-{rt.lower()}")

    argv = [
        exe,
        "-l", str(hosts_file),
        "-json",
        "-o", str(out),
        *rt_flags,
    ]
    if rate_limit is not None and rate_limit > 0:
        argv.extend(["-rl", str(rate_limit)])

    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "dnsx.stdout",
        stderr_path=err,
    )
