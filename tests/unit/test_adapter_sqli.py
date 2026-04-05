from pathlib import Path
from unittest.mock import patch, MagicMock
import pytest
from BUGBOUNTY_AGENT.tools.adapters.sqli import run_sqlmap

def test_sqlmap_argv_includes_batch_and_level(tmp_path):
    urls_file = tmp_path / "urls.txt"
    urls_file.write_text("https://example.com/login?id=1\n")
    mock_result = MagicMock(exit_code=0, argv=["sqlmap"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.sqli.which_or_raise", return_value="sqlmap"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.sqli.run_tool", return_value=mock_result) as mock_run:
        run_sqlmap(urls_file, tmp_path, level=2, risk=2)
        argv = mock_run.call_args[0][0]
        assert "--batch" in argv
        assert "--level=2" in argv
        assert "--risk=2" in argv
        assert "--output-dir" in argv

def test_sqlmap_level_capped_at_3(tmp_path):
    urls_file = tmp_path / "urls.txt"
    urls_file.write_text("https://example.com/?x=1\n")
    mock_result = MagicMock(exit_code=0, argv=["sqlmap"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.sqli.which_or_raise", return_value="sqlmap"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.sqli.run_tool", return_value=mock_result) as mock_run:
        run_sqlmap(urls_file, tmp_path, level=5, risk=5)
        argv = mock_run.call_args[0][0]
        assert "--level=3" in argv
        assert "--risk=3" in argv

def test_sqlmap_raises_when_binary_missing(tmp_path):
    with patch("BUGBOUNTY_AGENT.tools.adapters.sqli.which_or_raise",
               side_effect=FileNotFoundError("sqlmap")):
        with pytest.raises(FileNotFoundError, match="sqlmap"):
            run_sqlmap(tmp_path / "urls.txt", tmp_path)
