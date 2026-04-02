"""Lab harness: smoke-check orchestrator graph with empty domains (no external tools)."""

from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
from BUGBOUNTY_AGENT.orchestrator.graph import run_graph
from BUGBOUNTY_AGENT.policy.audit import AuditLog
from BUGBOUNTY_AGENT.policy.schema import ScopeManifest


def run_lab_smoke(tmp_path: Path) -> dict[str, object]:
    """Run graph with minimal manifest (no domains) — must complete without error."""
    manifest = ScopeManifest(
        name="lab-smoke",
        domains=[],
        hosts=[],
        allow_tools=[
            "subfinder",
            "httpx",
            "nuclei",
            "semgrep",
            "trivy",
            "gitleaks",
            "zap",
        ],
    )
    store = EvidenceStore(tmp_path)
    audit = AuditLog(tmp_path / "audit.jsonl")
    eng = store.create_engagement("lab-smoke", "inline")
    data_dir = Path(eng.data_dir)
    state = run_graph(
        manifest=manifest,
        scope_path="inline",
        store=store,
        audit=audit,
        engagement_id=eng.id,
        data_dir=data_dir,
        base_dir=tmp_path,
        code_path=None,
    )
    return {"ok": state.get("error") is None, "state": state}


def run_detect_lab(tmp_path: Path) -> dict[str, object]:
    """
    Detect-only lab run: same as smoke but records intent for offline eval (no exploitation).
    Uses empty scope so no external binaries are required on PATH.
    """
    return run_lab_smoke(tmp_path)
