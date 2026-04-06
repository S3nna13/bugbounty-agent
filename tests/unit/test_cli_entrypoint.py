"""CLI entry: module form works from repo root without relying on console script install."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path


def test_module_invocation_help():
    """`python -m BUGBOUNTY_AGENT --help` must work when cwd is the repository root."""
    root = Path(__file__).resolve().parents[2]
    env = {**os.environ, "PYTHONNOUSERSITE": "1"}
    proc = subprocess.run(
        [sys.executable, "-m", "BUGBOUNTY_AGENT", "--help"],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=30,
        env=env,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "Usage:" in proc.stdout
    assert "run" in proc.stdout
    assert "chat" in proc.stdout
