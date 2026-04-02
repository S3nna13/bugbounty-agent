from pathlib import Path
from unittest.mock import patch, MagicMock
import pytest
from BUGBOUNTY_AGENT.tools.adapters.param_discovery import run_arjun


def test_run_arjun_builds_correct_argv(tmp_path):
    urls_file = tmp_path / "urls.txt"
    urls_file.write_text("https://example.com/api\n")
    mock_result = MagicMock(exit_code=0, argv=["arjun"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.param_discovery.which_or_raise", return_value="arjun"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.param_discovery.run_tool", return_value=mock_result) as mock_run:
        run_arjun(urls_file, tmp_path)
        argv = mock_run.call_args[0][0]
        assert "-i" in argv
        assert str(urls_file) in argv
        assert "-oJ" in argv


def test_run_arjun_missing_binary_raises(tmp_path):
    urls_file = tmp_path / "urls.txt"
    urls_file.write_text("https://example.com\n")
    with patch("BUGBOUNTY_AGENT.tools.adapters.param_discovery.which_or_raise",
               side_effect=FileNotFoundError("arjun")):
        with pytest.raises(FileNotFoundError):
            run_arjun(urls_file, tmp_path)
