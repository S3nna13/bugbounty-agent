"""LangGraph orchestrator smoke test."""

from pathlib import Path

from BUGBOUNTY_AGENT.eval.harness import run_detect_lab, run_lab_smoke


def test_run_lab_smoke(tmp_path: Path):
    out = run_lab_smoke(tmp_path)
    assert out["ok"] is True
    assert "steps" in out["state"]


def test_run_detect_lab(tmp_path: Path):
    out = run_detect_lab(tmp_path)
    assert out["ok"] is True
