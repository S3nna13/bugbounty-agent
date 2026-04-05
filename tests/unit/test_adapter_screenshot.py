from pathlib import Path
from unittest.mock import patch, MagicMock
import pytest
from BUGBOUNTY_AGENT.tools.adapters.screenshot import run_gowitness


def test_run_gowitness_argv(tmp_path):
    urls_file = tmp_path / "urls.txt"
    urls_file.write_text("https://example.com\n")
    mock_result = MagicMock(exit_code=0, argv=["gowitness"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.screenshot.which_or_raise", return_value="gowitness"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.screenshot.run_tool", return_value=mock_result) as mock_run:
        run_gowitness(urls_file, tmp_path)
        argv = mock_run.call_args[0][0]
        assert "scan" in argv
        assert "file" in argv
        assert "-f" in argv
        assert "--screenshot-path" in argv


def test_run_gowitness_missing_binary(tmp_path):
    urls_file = tmp_path / "urls.txt"
    urls_file.write_text("https://example.com\n")
    with patch("BUGBOUNTY_AGENT.tools.adapters.screenshot.which_or_raise",
               side_effect=FileNotFoundError("gowitness")):
        with pytest.raises(FileNotFoundError):
            run_gowitness(urls_file, tmp_path)
