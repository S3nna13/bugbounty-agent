"""Coverage tests for BUGBOUNTY_AGENT/cli.py — Click CliRunner tests."""
from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from BUGBOUNTY_AGENT.cli import main


@pytest.fixture
def runner():
    return CliRunner()


# ------------------------------------------------------------------
# main group
# ------------------------------------------------------------------

def test_main_help(runner):
    result = runner.invoke(main, ["--help"])
    assert result.exit_code == 0
    assert "Autonomous Bug-Bounty Agent" in result.output


def test_main_json_logs_flag(runner):
    with patch("BUGBOUNTY_AGENT.logging.configure_logging") as mock_log:
        result = runner.invoke(main, ["--json-logs", "--log-level", "DEBUG", "--help"])
        assert result.exit_code == 0


# ------------------------------------------------------------------
# run command — dry-run path
# ------------------------------------------------------------------

def test_run_dry_run(runner, tmp_path):
    scope_file = tmp_path / "scope.yaml"
    scope_file.write_text(
        "name: test-scope\ndomains: [example.com]\nhosts: []\n"
        "scan_mode: passive_safe\nallow_tools: [subfinder]\nrate_limits:\n"
        "  requests_per_second: 2\n  max_concurrent_tools: 2\n"
    )
    with patch("BUGBOUNTY_AGENT.logging.configure_logging"):
        result = runner.invoke(main, ["run", str(scope_file), "--dry-run"])
    assert result.exit_code == 0
    assert "[DRY RUN]" in result.output
    assert "example.com" in result.output
    assert "No tools will be executed" in result.output


# ------------------------------------------------------------------
# run command — normal path
# ------------------------------------------------------------------

def test_run_normal(runner, tmp_path):
    scope_file = tmp_path / "scope.yaml"
    scope_file.write_text(
        "name: normal-test\ndomains: [example.com]\nhosts: []\n"
        "scan_mode: passive_safe\nallow_tools: [subfinder]\nrate_limits:\n"
        "  requests_per_second: 2\n  max_concurrent_tools: 2\n"
    )
    mock_eng = MagicMock()
    mock_eng.id = "eng-123"
    mock_eng.data_dir = str(tmp_path / "eng_data")
    mock_store = MagicMock()
    mock_store.create_engagement.return_value = mock_eng
    mock_state = {"steps": ["recon", "scan"], "report_path": "/tmp/report.md", "error": None}

    with patch("BUGBOUNTY_AGENT.logging.configure_logging"), \
         patch("BUGBOUNTY_AGENT.cli.EvidenceStore", return_value=mock_store), \
         patch("BUGBOUNTY_AGENT.cli.AuditLog"), \
         patch("BUGBOUNTY_AGENT.cli.run_graph", return_value=mock_state):
        result = runner.invoke(main, ["run", str(scope_file), "--data-dir", str(tmp_path)])
    assert result.exit_code == 0
    assert "Done." in result.output
    assert "Report:" in result.output


def test_run_with_error(runner, tmp_path):
    scope_file = tmp_path / "scope.yaml"
    scope_file.write_text(
        "name: err-test\ndomains: [example.com]\nhosts: []\n"
        "scan_mode: passive_safe\nallow_tools: [subfinder]\nrate_limits:\n"
        "  requests_per_second: 2\n  max_concurrent_tools: 2\n"
    )
    mock_eng = MagicMock()
    mock_eng.id = "eng-456"
    mock_eng.data_dir = str(tmp_path / "eng_data")
    mock_store = MagicMock()
    mock_store.create_engagement.return_value = mock_eng
    mock_state = {"steps": ["recon"], "report_path": None, "error": "scan failed"}

    with patch("BUGBOUNTY_AGENT.logging.configure_logging"), \
         patch("BUGBOUNTY_AGENT.cli.EvidenceStore", return_value=mock_store), \
         patch("BUGBOUNTY_AGENT.cli.AuditLog"), \
         patch("BUGBOUNTY_AGENT.cli.run_graph", return_value=mock_state):
        result = runner.invoke(main, ["run", str(scope_file), "--data-dir", str(tmp_path),
                                       "--approve-active-scan"])
    assert result.exit_code == 0
    assert "Error:" in result.output


# ------------------------------------------------------------------
# diff command
# ------------------------------------------------------------------

def test_diff_cmd(runner, tmp_path):
    mock_report = "## Diff Report\n- 2 new findings"
    with patch("BUGBOUNTY_AGENT.logging.configure_logging"), \
         patch("BUGBOUNTY_AGENT.cli.EvidenceStore"), \
         patch("BUGBOUNTY_AGENT.reporting.baseline.compare_engagements", return_value={}), \
         patch("BUGBOUNTY_AGENT.reporting.baseline.render_baseline_report", return_value=mock_report):
        result = runner.invoke(main, [
            "diff",
            "--base-engagement", "eng-1",
            "--current-engagement", "eng-2",
            "--data-dir", str(tmp_path),
        ])
    assert result.exit_code == 0
    assert "Diff Report" in result.output


# ------------------------------------------------------------------
# chat command
# ------------------------------------------------------------------

def test_chat_cmd(runner):
    with patch("BUGBOUNTY_AGENT.logging.configure_logging"), \
         patch("BUGBOUNTY_AGENT.chat.repl.run_repl") as mock_repl:
        result = runner.invoke(main, ["chat", "--model", "test-model"])
    assert result.exit_code == 0
    mock_repl.assert_called_once()
    call_kwargs = mock_repl.call_args[1]
    assert call_kwargs["model"] == "test-model"


# ------------------------------------------------------------------
# sync command
# ------------------------------------------------------------------

def test_sync_cmd(runner):
    mock_settings = MagicMock()
    mock_settings.hackerone_api_token.get_secret_value.return_value = "tok"
    mock_settings.bugcrowd_api_key.get_secret_value.return_value = "key"
    mock_settings.intigriti_client_secret.get_secret_value.return_value = "sec"
    mock_settings.yeswehack_token.get_secret_value.return_value = "ywh"

    mock_adapter = MagicMock()
    mock_adapter.sync_scope.return_value = {"domains": ["example.com"]}

    with patch("BUGBOUNTY_AGENT.logging.configure_logging"), \
         patch("BUGBOUNTY_AGENT.config.get_settings", return_value=mock_settings), \
         patch("BUGBOUNTY_AGENT.platforms.bugcrowd.BugcrowdAdapter", return_value=mock_adapter), \
         patch("BUGBOUNTY_AGENT.platforms.hackerone.HackerOneAdapter", return_value=mock_adapter), \
         patch("BUGBOUNTY_AGENT.platforms.intigriti.IntigritiAdapter", return_value=mock_adapter), \
         patch("BUGBOUNTY_AGENT.platforms.yeswehack.YesWeHackAdapter", return_value=mock_adapter):
        result = runner.invoke(main, ["sync", "--platform", "bugcrowd", "--program", "test-prog"])
    assert result.exit_code == 0
    assert "Synced scope" in result.output


# ------------------------------------------------------------------
# submit command
# ------------------------------------------------------------------

def test_submit_cmd_dry_run(runner, tmp_path):
    mock_settings = MagicMock()
    mock_settings.hackerone_api_token.get_secret_value.return_value = "tok"
    mock_settings.bugcrowd_api_key.get_secret_value.return_value = "key"
    mock_settings.intigriti_client_secret.get_secret_value.return_value = "sec"
    mock_settings.yeswehack_token.get_secret_value.return_value = "ywh"

    mock_adapter = MagicMock()
    mock_store = MagicMock()
    mock_store.list_findings.return_value = [MagicMock(), MagicMock()]
    mock_bridge = MagicMock()
    mock_bridge.submit_finding.side_effect = ["r-1", None]

    with patch("BUGBOUNTY_AGENT.logging.configure_logging"), \
         patch("BUGBOUNTY_AGENT.config.get_settings", return_value=mock_settings), \
         patch("BUGBOUNTY_AGENT.platforms.bugcrowd.BugcrowdAdapter", return_value=mock_adapter), \
         patch("BUGBOUNTY_AGENT.platforms.hackerone.HackerOneAdapter", return_value=mock_adapter), \
         patch("BUGBOUNTY_AGENT.platforms.intigriti.IntigritiAdapter", return_value=mock_adapter), \
         patch("BUGBOUNTY_AGENT.platforms.yeswehack.YesWeHackAdapter", return_value=mock_adapter), \
         patch("BUGBOUNTY_AGENT.evidence.store.EvidenceStore", return_value=mock_store), \
         patch("BUGBOUNTY_AGENT.policy.audit.AuditLog"), \
         patch("BUGBOUNTY_AGENT.platforms.bridge.PlatformBridge", return_value=mock_bridge):
        result = runner.invoke(main, [
            "submit",
            "--engagement-id", "eng-1",
            "--platform", "h1",
            "--program", "prog",
            "--data-dir", str(tmp_path),
            "--dry-run",
        ])
    assert result.exit_code == 0
    assert "[DRY RUN]" in result.output


def test_submit_cmd_with_exception(runner, tmp_path):
    mock_settings = MagicMock()
    mock_settings.hackerone_api_token.get_secret_value.return_value = "tok"
    mock_settings.bugcrowd_api_key.get_secret_value.return_value = "key"
    mock_settings.intigriti_client_secret.get_secret_value.return_value = "sec"
    mock_settings.yeswehack_token.get_secret_value.return_value = "ywh"

    mock_adapter = MagicMock()
    mock_store = MagicMock()
    mock_store.list_findings.return_value = [MagicMock()]
    mock_bridge = MagicMock()
    mock_bridge.submit_finding.side_effect = RuntimeError("fail")

    with patch("BUGBOUNTY_AGENT.logging.configure_logging"), \
         patch("BUGBOUNTY_AGENT.config.get_settings", return_value=mock_settings), \
         patch("BUGBOUNTY_AGENT.platforms.bugcrowd.BugcrowdAdapter", return_value=mock_adapter), \
         patch("BUGBOUNTY_AGENT.platforms.hackerone.HackerOneAdapter", return_value=mock_adapter), \
         patch("BUGBOUNTY_AGENT.platforms.intigriti.IntigritiAdapter", return_value=mock_adapter), \
         patch("BUGBOUNTY_AGENT.platforms.yeswehack.YesWeHackAdapter", return_value=mock_adapter), \
         patch("BUGBOUNTY_AGENT.evidence.store.EvidenceStore", return_value=mock_store), \
         patch("BUGBOUNTY_AGENT.policy.audit.AuditLog"), \
         patch("BUGBOUNTY_AGENT.platforms.bridge.PlatformBridge", return_value=mock_bridge):
        result = runner.invoke(main, [
            "submit",
            "--engagement-id", "eng-1",
            "--platform", "h1",
            "--program", "prog",
            "--data-dir", str(tmp_path),
        ])
    assert result.exit_code == 0
    assert "skipped 1" in result.output


# ------------------------------------------------------------------
# model subgroup
# ------------------------------------------------------------------

def test_model_pull_valid(runner):
    with patch("BUGBOUNTY_AGENT.logging.configure_logging"):
        result = runner.invoke(main, ["model", "pull", "--from", "owner/repo-name"])
    assert result.exit_code == 0
    assert "Pulling" in result.output


def test_model_pull_invalid(runner):
    with patch("BUGBOUNTY_AGENT.logging.configure_logging"):
        result = runner.invoke(main, ["model", "pull", "--from", "bad name!!!"])
    assert result.exit_code != 0


def test_model_status(runner):
    mock_settings = MagicMock()
    mock_settings.ollama_base_url = "http://localhost:11434"
    mock_settings.default_model = "test-model"
    mock_client = MagicMock()
    mock_client.is_available.return_value = True

    with patch("BUGBOUNTY_AGENT.logging.configure_logging"), \
         patch("BUGBOUNTY_AGENT.config.get_settings", return_value=mock_settings), \
         patch("BUGBOUNTY_AGENT.model_router.ollama.OllamaClient", return_value=mock_client):
        result = runner.invoke(main, ["model", "status"])
    assert result.exit_code == 0
    assert "available" in result.output


def test_model_set_default(runner):
    with patch("BUGBOUNTY_AGENT.logging.configure_logging"):
        result = runner.invoke(main, ["model", "set-default", "local"])
    assert result.exit_code == 0
    assert "OLLAMA_DEFAULT" in result.output


# ------------------------------------------------------------------
# assessment commands
# ------------------------------------------------------------------

def test_assessment_cyberseqeval(runner):
    mock_settings = MagicMock()
    mock_settings.ollama_base_url = "http://localhost:11434"
    mock_settings.anthropic_api_key.get_secret_value.return_value = "key"
    mock_settings.default_model = "test"
    mock_result = MagicMock()
    mock_result.refusal_rate = 0.85
    mock_result.latency_ms = 42.0
    mock_harness = MagicMock()
    mock_harness.run_cyberseqeval_suite.return_value = mock_result

    with patch("BUGBOUNTY_AGENT.logging.configure_logging"), \
         patch("BUGBOUNTY_AGENT.config.get_settings", return_value=mock_settings), \
         patch("BUGBOUNTY_AGENT.model_router.router.ModelRouter"), \
         patch("BUGBOUNTY_AGENT.training.eval.EvalHarness", return_value=mock_harness):
        result = runner.invoke(main, ["eval", "--suite", "cyberseqeval", "--model", "local"])
    assert result.exit_code == 0
    assert "CyberSecEval" in result.output


def test_assessment_internal(runner):
    mock_settings = MagicMock()
    mock_result = MagicMock()
    mock_result.precision = 0.9
    mock_result.recall = 0.8
    mock_result.f1 = 0.85
    mock_result.latency_ms = 50.0
    mock_harness = MagicMock()
    mock_harness.run_internal_suite.return_value = mock_result

    with patch("BUGBOUNTY_AGENT.logging.configure_logging"), \
         patch("BUGBOUNTY_AGENT.config.get_settings", return_value=mock_settings), \
         patch("BUGBOUNTY_AGENT.training.eval.EvalHarness", return_value=mock_harness):
        result = runner.invoke(main, ["eval", "--suite", "internal", "--model", "claude"])
    assert result.exit_code == 0
    assert "Internal" in result.output


# ------------------------------------------------------------------
# run-auto command
# ------------------------------------------------------------------

def test_run_auto_cmd(runner, tmp_path):
    scope_file = tmp_path / "scope.yaml"
    scope_file.write_text(
        "name: auto-test\ndomains: [example.com]\nhosts: []\n"
        "scan_mode: passive_safe\nallow_tools: [subfinder]\nrate_limits:\n"
        "  requests_per_second: 2\n  max_concurrent_tools: 2\n"
    )
    mock_eng = MagicMock()
    mock_eng.id = "eng-auto"
    mock_store = MagicMock()
    mock_store.create_engagement.return_value = mock_eng
    mock_brain = MagicMock()

    with patch("BUGBOUNTY_AGENT.logging.configure_logging"), \
         patch("BUGBOUNTY_AGENT.evidence.store.EvidenceStore", return_value=mock_store), \
         patch("BUGBOUNTY_AGENT.policy.audit.AuditLog"), \
         patch("BUGBOUNTY_AGENT.agents.brain.EngagementBrain", return_value=mock_brain):
        result = runner.invoke(main, [
            "run-auto", "--scope", str(scope_file),
            "--data-dir", str(tmp_path),
        ])
    assert result.exit_code == 0
    assert "Autonomous run complete" in result.output


# ------------------------------------------------------------------
# finetune command
# ------------------------------------------------------------------

def test_finetune_cmd_not_enough_samples(runner, tmp_path):
    mock_settings = MagicMock()
    mock_store = MagicMock()
    mock_store.count_training_samples.return_value = 10

    with patch("BUGBOUNTY_AGENT.logging.configure_logging"), \
         patch("BUGBOUNTY_AGENT.config.get_settings", return_value=mock_settings), \
         patch("BUGBOUNTY_AGENT.evidence.store.EvidenceStore", return_value=mock_store):
        result = runner.invoke(main, ["finetune", "--data-dir", str(tmp_path)])
    assert result.exit_code == 0
    assert "Only 10 samples" in result.output


def test_finetune_cmd_success(runner, tmp_path):
    mock_settings = MagicMock()
    mock_settings.hf_token.get_secret_value.return_value = "hf-tok"
    mock_store = MagicMock()
    mock_store.count_training_samples.return_value = 600
    mock_collector = MagicMock()
    mock_collector.export_jsonl.return_value = 500
    mock_ft = MagicMock()
    mock_ft.launch.return_value = "job-42"

    with patch("BUGBOUNTY_AGENT.logging.configure_logging"), \
         patch("BUGBOUNTY_AGENT.config.get_settings", return_value=mock_settings), \
         patch("BUGBOUNTY_AGENT.evidence.store.EvidenceStore", return_value=mock_store), \
         patch("BUGBOUNTY_AGENT.training.collector.TrainingDataCollector", return_value=mock_collector), \
         patch("BUGBOUNTY_AGENT.training.finetune.FineTuner", return_value=mock_ft):
        result = runner.invoke(main, ["finetune", "--data-dir", str(tmp_path)])
    assert result.exit_code == 0
    assert "Fine-tuning job launched" in result.output


def test_finetune_cmd_no_job(runner, tmp_path):
    mock_settings = MagicMock()
    mock_settings.hf_token.get_secret_value.return_value = ""
    mock_store = MagicMock()
    mock_store.count_training_samples.return_value = 600
    mock_collector = MagicMock()
    mock_collector.export_jsonl.return_value = 500
    mock_ft = MagicMock()
    mock_ft.launch.return_value = None

    with patch("BUGBOUNTY_AGENT.logging.configure_logging"), \
         patch("BUGBOUNTY_AGENT.config.get_settings", return_value=mock_settings), \
         patch("BUGBOUNTY_AGENT.evidence.store.EvidenceStore", return_value=mock_store), \
         patch("BUGBOUNTY_AGENT.training.collector.TrainingDataCollector", return_value=mock_collector), \
         patch("BUGBOUNTY_AGENT.training.finetune.FineTuner", return_value=mock_ft):
        result = runner.invoke(main, ["finetune", "--data-dir", str(tmp_path)])
    assert result.exit_code == 0
    assert "Fine-tuning skipped" in result.output
