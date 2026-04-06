"""Test that new recon tools are called when guard_tool allows them."""
from pathlib import Path
from unittest.mock import MagicMock, patch
from BUGBOUNTY_AGENT.policy.schema import ScopeManifest
from BUGBOUNTY_AGENT.policy.engine import PolicyEngine
from BUGBOUNTY_AGENT.policy.audit import AuditLog
from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
from BUGBOUNTY_AGENT.orchestrator.graph import RunContext, make_recon_node


def _make_ctx(tmp_path, extra_tools=None):
    manifest = ScopeManifest(
        name="test",
        domains=["example.com"],
        allow_tools=["subfinder", "httpx", "dnsx", "katana", "gau", "arjun", "gowitness",
                     *(extra_tools or [])],
    )
    store = EvidenceStore(str(tmp_path / "store"))
    eng = store.create_engagement("test", str(tmp_path / "scope.yaml"))
    return RunContext(
        base_dir=tmp_path,
        manifest=manifest,
        policy=PolicyEngine(manifest),
        audit=AuditLog(tmp_path / "audit.jsonl"),
        store=store,
        engagement_id=eng.id,
        data_dir=tmp_path / "data",
    )


def test_gau_called_when_urls_exist(tmp_path):
    ctx = _make_ctx(tmp_path)
    # Pre-create subfinder + httpx output so the gau gate conditions are satisfied
    wd = tmp_path / "data" / "recon" / "example_com"
    wd.mkdir(parents=True, exist_ok=True)
    (wd / "subfinder.txt").write_text("example.com\n")
    (wd / "httpx.txt").write_text("https://example.com\n")

    mock_gau = MagicMock(return_value=MagicMock(exit_code=0, argv=["gau"], stdout_path="", stderr_path="", duration_ms=1))
    with patch("BUGBOUNTY_AGENT.orchestrator.graph.run_subfinder",
               return_value=MagicMock(exit_code=0, argv=["subfinder"], stdout_path="", stderr_path="", duration_ms=1)), \
         patch("BUGBOUNTY_AGENT.orchestrator.graph.run_httpx",
               return_value=MagicMock(exit_code=0, argv=["httpx"], stdout_path="", stderr_path="", duration_ms=1)), \
         patch("BUGBOUNTY_AGENT.orchestrator.graph.run_gau", mock_gau), \
         patch("BUGBOUNTY_AGENT.orchestrator.graph.run_dnsx",
               side_effect=FileNotFoundError("dnsx")), \
         patch("BUGBOUNTY_AGENT.orchestrator.graph.run_katana",
               side_effect=FileNotFoundError("katana")), \
         patch("BUGBOUNTY_AGENT.orchestrator.graph.run_arjun",
               side_effect=FileNotFoundError("arjun")), \
         patch("BUGBOUNTY_AGENT.orchestrator.graph.run_gowitness",
               side_effect=FileNotFoundError("gowitness")):
        node = make_recon_node(ctx)
        result = node({"steps": [], "scope_path": "", "engagement_id": ctx.engagement_id,
                       "data_dir": str(ctx.data_dir)})
    assert mock_gau.called
