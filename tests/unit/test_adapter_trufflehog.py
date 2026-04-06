from pathlib import Path
from unittest.mock import patch, MagicMock
import pytest
from BUGBOUNTY_AGENT.tools.adapters.secrets import run_trufflehog

def test_trufflehog_filesystem_argv(tmp_path):
    mock_result = MagicMock(exit_code=0, argv=["trufflehog"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.secrets.which_or_raise", return_value="trufflehog"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.secrets.run_tool", return_value=mock_result) as mock_run:
        run_trufflehog(tmp_path, tmp_path)
        argv = mock_run.call_args[0][0]
        assert "filesystem" in argv
        assert "--json" in argv
        assert "--only-verified" in argv

def test_trufflehog_verified_only_false_omits_flag(tmp_path):
    mock_result = MagicMock(exit_code=0, argv=["trufflehog"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.secrets.which_or_raise", return_value="trufflehog"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.secrets.run_tool", return_value=mock_result) as mock_run:
        run_trufflehog(tmp_path, tmp_path, verified_only=False)
        argv = mock_run.call_args[0][0]
        assert "--only-verified" not in argv
