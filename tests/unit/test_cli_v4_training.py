from click.testing import CliRunner
from BUGBOUNTY_AGENT.cli import main

def test_finetune_in_help():
    assert "finetune" in CliRunner().invoke(main, ["--help"]).output

def test_model_in_help():
    assert "model" in CliRunner().invoke(main, ["--help"]).output

def test_eval_in_help():
    assert "eval" in CliRunner().invoke(main, ["--help"]).output
