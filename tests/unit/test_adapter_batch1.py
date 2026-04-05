from pathlib import Path
from unittest.mock import patch, MagicMock
import pytest

# --- commix ---
def test_commix_argv(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.commix import run_commix
    mock_result = MagicMock(exit_code=0, argv=["commix"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.commix.which_or_raise", return_value="commix"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.commix.run_tool", return_value=mock_result) as m:
        run_commix("https://example.com/api?cmd=test", tmp_path)
        argv = m.call_args[0][0]
        assert "commix" in argv[0]
        assert "--url" in argv
        assert "--batch" in argv

def test_commix_validates_url(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.commix import run_commix
    with patch("BUGBOUNTY_AGENT.tools.adapters.commix.which_or_raise", return_value="commix"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.commix.run_tool", return_value=MagicMock()):
        with pytest.raises(ValueError):
            run_commix("file:///etc/passwd", tmp_path)

def test_commix_missing_binary(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.commix import run_commix
    with patch("BUGBOUNTY_AGENT.tools.adapters.commix.which_or_raise", side_effect=FileNotFoundError("commix")):
        with pytest.raises(FileNotFoundError):
            run_commix("https://example.com/?x=1", tmp_path)

# --- tplmap ---
def test_tplmap_argv(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.ssti import run_tplmap
    mock_result = MagicMock(exit_code=0, argv=["tplmap"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.ssti.which_or_raise", return_value="tplmap"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.ssti.run_tool", return_value=mock_result) as m:
        run_tplmap("https://example.com/render?tpl=test", tmp_path)
        argv = m.call_args[0][0]
        assert "tplmap" in argv[0]
        assert "-u" in argv

def test_tplmap_validates_url(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.ssti import run_tplmap
    with patch("BUGBOUNTY_AGENT.tools.adapters.ssti.which_or_raise", return_value="tplmap"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.ssti.run_tool", return_value=MagicMock()):
        with pytest.raises(ValueError):
            run_tplmap("file:///etc/passwd", tmp_path)

# --- crlfuzz ---
def test_crlfuzz_argv(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.crlf import run_crlfuzz
    urls = tmp_path / "urls.txt"
    urls.write_text("https://example.com\n")
    mock_result = MagicMock(exit_code=0, argv=["crlfuzz"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.crlf.which_or_raise", return_value="crlfuzz"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.crlf.run_tool", return_value=mock_result) as m:
        run_crlfuzz(urls, tmp_path)
        argv = m.call_args[0][0]
        assert "crlfuzz" in argv[0]
        assert "-l" in argv
        assert "-s" in argv

def test_crlfuzz_missing_binary(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.crlf import run_crlfuzz
    with patch("BUGBOUNTY_AGENT.tools.adapters.crlf.which_or_raise", side_effect=FileNotFoundError("crlfuzz")):
        with pytest.raises(FileNotFoundError):
            run_crlfuzz(tmp_path / "urls.txt", tmp_path)
