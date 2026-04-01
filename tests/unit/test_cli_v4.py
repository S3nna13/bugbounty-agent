from click.testing import CliRunner
from BUGBOUNTY_AGENT.cli import main

def test_sync_in_help():
    assert "sync" in CliRunner().invoke(main, ["--help"]).output

def test_submit_in_help():
    assert "submit" in CliRunner().invoke(main, ["--help"]).output

def test_watch_in_help():
    assert "watch" in CliRunner().invoke(main, ["--help"]).output

def test_run_auto_in_help():
    assert "run-auto" in CliRunner().invoke(main, ["--help"]).output
