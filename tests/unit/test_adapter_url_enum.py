from __future__ import annotations
from pathlib import Path
from unittest.mock import patch, MagicMock
import pytest
from BUGBOUNTY_AGENT.tools.adapters.url_enum import run_gau


def test_run_gau_builds_correct_argv(tmp_path):
    mock_result = MagicMock()
    mock_result.exit_code = 0
    mock_result.argv = ["gau", "example.com", "--json", "--o", str(tmp_path / "gau.jsonl")]
    with patch("BUGBOUNTY_AGENT.tools.adapters.url_enum.which_or_raise", return_value="gau"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.url_enum.run_tool", return_value=mock_result) as mock_run:
        result = run_gau("example.com", tmp_path)
        argv = mock_run.call_args[0][0]
        assert "gau" in argv[0]
        assert "example.com" in argv
        assert "--json" in argv
        assert result.exit_code == 0


def test_run_gau_missing_binary_raises(tmp_path):
    with patch("BUGBOUNTY_AGENT.tools.adapters.url_enum.which_or_raise",
               side_effect=FileNotFoundError("gau not found")):
        with pytest.raises(FileNotFoundError, match="gau"):
            run_gau("example.com", tmp_path)
