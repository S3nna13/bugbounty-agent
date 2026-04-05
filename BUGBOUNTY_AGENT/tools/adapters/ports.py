"""Port scanning adapter: naabu (projectdiscovery).

IMPORTANT: Port scanning is active reconnaissance. This adapter must only
be called when scan_mode == "active_approved" in the ScopeManifest.
The graph node enforces this before calling guard_tool().
"""

from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool, which_or_raise
from BUGBOUNTY_AGENT.tools.validators import validate_ports


def run_naabu(
    hosts_file: Path,
    out_dir: Path,
    *,
    ports: str = "top-100",
    rate_limit: int | None = None,
    timeout_sec: float = 600.0,
) -> RunResult:
    """Run naabu port scanner against a list of hosts.

    Outputs JSON lines to naabu.jsonl. Each line contains host, port, and
    protocol fields. Open ports on unusual protocols become informational
    findings via parse_naabu_jsonl().

    Args:
        hosts_file: Path to newline-delimited hosts file.
        out_dir: Directory for output files.
        ports: Port specification — 'top-100', 'top-1000', or comma-separated ports.
        rate_limit: Packets per second (clamped to 1-500).
        timeout_sec: Maximum execution time.

    Requires: naabu on PATH (go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest)
    Also requires: libpcap (brew install libpcap on macOS)
    """
    ports = validate_ports(ports)
    exe = which_or_raise("naabu")
    out = out_dir / "naabu.jsonl"
    err = out_dir / "naabu.err"

    argv = [
        exe,
        "-l", str(hosts_file),
        "-json",
        "-o", str(out),
    ]

    # Port specification: top-N or explicit ports
    if ports.startswith("top-"):
        argv.extend(["-top-ports", ports[4:]])
    else:
        argv.extend(["-p", ports])

    if rate_limit is not None and rate_limit > 0:
        argv.extend(["-rate", str(rate_limit)])

    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "naabu.stdout",
        stderr_path=err,
    )
