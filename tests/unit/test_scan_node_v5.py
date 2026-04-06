"""Test that v5 scan tools fire when manifest flags and active_approved are set."""
from pathlib import Path
from unittest.mock import MagicMock, patch
from BUGBOUNTY_AGENT.policy.schema import ScopeManifest
from BUGBOUNTY_AGENT.policy.engine import PolicyEngine
from BUGBOUNTY_AGENT.policy.audit import AuditLog
from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
from BUGBOUNTY_AGENT.orchestrator.graph import RunContext, make_scan_node


def _ctx(tmp_path, **manifest_kwargs):
    manifest = ScopeManifest(
        name="test",
        domains=["example.com"],
        scan_mode="active_approved",
        xss_enabled=True,
        graphql_enabled=True,
        allow_tools=["nuclei", "dalfox", "graphql-cop"],
        **manifest_kwargs,
    )
    store = EvidenceStore(str(tmp_path / "store"))
    eng = store.create_engagement("test", str(tmp_path / "scope.yaml"))
    urls = tmp_path / "data" / "urls.txt"
    urls.parent.mkdir(parents=True, exist_ok=True)
    urls.write_text("https://example.com/search?q=x\nhttps://example.com/graphql\n")
    return RunContext(
        base_dir=tmp_path,
        manifest=manifest,
        policy=PolicyEngine(manifest),
        audit=AuditLog(tmp_path / "audit.jsonl"),
        store=store,
        engagement_id=eng.id,
        data_dir=tmp_path / "data",
        approve_active_scan=True,
    )


def test_dalfox_called_when_xss_enabled(tmp_path):
    ctx = _ctx(tmp_path)
    mock_dalfox = MagicMock(return_value=MagicMock(
        exit_code=0, argv=["dalfox"], stdout_path="", stderr_path="", duration_ms=1))
    with patch("BUGBOUNTY_AGENT.orchestrator.graph.run_nuclei",
               return_value=MagicMock(exit_code=0, argv=["nuclei"], stdout_path="", stderr_path="", duration_ms=1)), \
         patch("BUGBOUNTY_AGENT.orchestrator.graph.run_dalfox", mock_dalfox), \
         patch("BUGBOUNTY_AGENT.orchestrator.graph.run_graphql_cop",
               side_effect=FileNotFoundError("graphql-cop")):
        node = make_scan_node(ctx)
        node({"steps": [], "scope_path": "", "engagement_id": ctx.engagement_id,
              "data_dir": str(ctx.data_dir)})
    assert mock_dalfox.called


def test_dalfox_not_called_without_approve_flag(tmp_path):
    """dalfox must NOT fire if approve_active_scan=False, even with xss_enabled=True."""
    ctx = _ctx(tmp_path)
    ctx.approve_active_scan = False
    mock_dalfox = MagicMock(return_value=MagicMock(
        exit_code=0, argv=["dalfox"], stdout_path="", stderr_path="", duration_ms=1))
    with patch("BUGBOUNTY_AGENT.orchestrator.graph.run_nuclei",
               return_value=MagicMock(exit_code=0, argv=["nuclei"], stdout_path="", stderr_path="", duration_ms=1)), \
         patch("BUGBOUNTY_AGENT.orchestrator.graph.run_dalfox", mock_dalfox), \
         patch("BUGBOUNTY_AGENT.orchestrator.graph.run_graphql_cop",
               side_effect=FileNotFoundError("graphql-cop")):
        node = make_scan_node(ctx)
        node({"steps": [], "scope_path": "", "engagement_id": ctx.engagement_id,
              "data_dir": str(ctx.data_dir)})
    assert not mock_dalfox.called
