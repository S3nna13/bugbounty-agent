from pathlib import Path
from unittest.mock import patch, MagicMock
import pytest
from BUGBOUNTY_AGENT.tools.adapters.xss import run_dalfox

def test_dalfox_argv_basic(tmp_path):
    urls_file = tmp_path / "urls.txt"
    urls_file.write_text("https://example.com/search?q=test\n")
    mock_result = MagicMock(exit_code=0, argv=["dalfox"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.xss.which_or_raise", return_value="dalfox"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.xss.run_tool", return_value=mock_result) as mock_run:
        run_dalfox(urls_file, tmp_path)
        argv = mock_run.call_args[0][0]
        assert "dalfox" in argv[0]
        assert "file" in argv
        assert str(urls_file) in argv
        assert "--format" in argv
        assert "json" in argv

def test_dalfox_blind_callback_included(tmp_path):
    urls_file = tmp_path / "urls.txt"
    urls_file.write_text("https://example.com/?x=1\n")
    mock_result = MagicMock(exit_code=0, argv=["dalfox"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.xss.which_or_raise", return_value="dalfox"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.xss.run_tool", return_value=mock_result) as mock_run:
        run_dalfox(urls_file, tmp_path, blind_xss_callback="https://oast.pro/xyz")
        argv = mock_run.call_args[0][0]
        assert "--blind" in argv
        assert "https://oast.pro/xyz" in argv

def test_dalfox_raises_when_binary_missing(tmp_path):
    with patch("BUGBOUNTY_AGENT.tools.adapters.xss.which_or_raise",
               side_effect=FileNotFoundError("dalfox")):
        with pytest.raises(FileNotFoundError, match="dalfox"):
            run_dalfox(tmp_path / "urls.txt", tmp_path)
