"""GraphQL security scanning: graphql-cop."""
from __future__ import annotations

import re
from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool, which_or_raise
from BUGBOUNTY_AGENT.tools.validators import validate_url

_GRAPHQL_PATH_RE = re.compile(
    r"/(graphql|gql|api/graphql|v\d+/graphql|query|playground)(/|$)",
    re.IGNORECASE,
)

def detect_graphql_endpoints(urls: list[str]) -> list[str]:
    """Filter URL list to likely GraphQL endpoints by path pattern."""
    return [u for u in urls if _GRAPHQL_PATH_RE.search(u)]

def run_graphql_cop(
    endpoint: str,
    out_dir: Path,
    *,
    timeout_sec: float = 120.0,
) -> RunResult:
    """Run graphql-cop security audit against a GraphQL endpoint.

    Tests for: introspection enabled, CSRF, field suggestions, injection vectors,
    batch query DoS, and alias-based query depth attacks.
    Only invoke when manifest.graphql_enabled=True.
    """
    validate_url(endpoint)
    exe = which_or_raise("graphql-cop")
    out = out_dir / "graphql_cop.json"
    argv = [exe, "-t", endpoint, "-o", "json", "-f", str(out)]
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "graphql_cop.stdout",
        stderr_path=out_dir / "graphql_cop.err",
    )
