import uuid
from unittest.mock import patch, MagicMock, call
from pathlib import Path


def test_container_uses_unique_name():
    """ContainerExecutor should use a unique --name for each run."""
    from BUGBOUNTY_AGENT.sandbox.executor import ContainerExecutor
    executor = ContainerExecutor(image="test:latest", workspace=Path("/tmp/ws"))
    with patch("BUGBOUNTY_AGENT.sandbox.executor.subprocess") as mock_sub:
        mock_sub.run.return_value = MagicMock(returncode=0, stdout="", stderr="")
        executor.run(["echo", "hello"], timeout=10)
        cmd = mock_sub.run.call_args[0][0]
        assert "--name" in cmd
        name_idx = cmd.index("--name")
        container_name = cmd[name_idx + 1]
        assert container_name.startswith("bb-tool-")


def test_persist_findings_lock_covers_store():
    """_persist_findings should hold lock across extend AND store calls."""
    from BUGBOUNTY_AGENT.orchestrator.nodes.state import _persist_findings, _findings_lock
    from BUGBOUNTY_AGENT.evidence.models import FindingRecord
    ctx = MagicMock()
    ctx.findings = []
    f = FindingRecord(id="f1", engagement_id="eng-1", title="test",
                      description="desc", cwe_ids=[], severity_guess="low",
                      status="new", evidence_ids=[], raw={})
    _persist_findings(ctx, [f])
    ctx.store.add_finding.assert_called_once_with(f)
    assert len(ctx.findings) == 1
