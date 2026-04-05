from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest


def test_corsy_argv(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.cors import run_corsy

    urls = tmp_path / "urls.txt"
    urls.write_text("https://example.com\n")
    m_result = MagicMock(exit_code=0, argv=["corsy"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.cors.which_or_raise", return_value="corsy"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.cors.run_tool", return_value=m_result) as m:
        run_corsy(urls, tmp_path)
        argv = m.call_args[0][0]
        assert "corsy" in argv[0]
        assert "-i" in argv


def test_corsy_missing(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.cors import run_corsy

    with patch("BUGBOUNTY_AGENT.tools.adapters.cors.which_or_raise", side_effect=FileNotFoundError("corsy")):
        with pytest.raises(FileNotFoundError):
            run_corsy(tmp_path / "u.txt", tmp_path)


def test_jwt_tool_argv(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.jwt import run_jwt_tool

    m_result = MagicMock(exit_code=0, argv=["jwt_tool"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.jwt.which_or_raise", return_value="jwt_tool"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.jwt.run_tool", return_value=m_result) as m:
        run_jwt_tool("eyJhbGciOiJIUzI1NiJ9.eyJ0ZXN0IjoxfQ.abc", tmp_path)
        argv = m.call_args[0][0]
        assert "jwt_tool" in argv[0]
        assert "-a" in argv
        assert "-np" in argv


def test_jwt_tool_missing(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.jwt import run_jwt_tool

    with patch("BUGBOUNTY_AGENT.tools.adapters.jwt.which_or_raise", side_effect=FileNotFoundError("jwt_tool")):
        with pytest.raises(FileNotFoundError):
            run_jwt_tool("token", tmp_path)


def test_smuggler_argv(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.smuggling import run_smuggler

    m_result = MagicMock(exit_code=0, argv=["smuggler"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.smuggling.which_or_raise", return_value="smuggler"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.smuggling.run_tool", return_value=m_result) as m:
        run_smuggler("https://example.com", tmp_path)
        argv = m.call_args[0][0]
        assert "smuggler" in argv[0]
        assert "-u" in argv
        assert "-q" in argv


def test_smuggler_validates_url(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.smuggling import run_smuggler

    with patch("BUGBOUNTY_AGENT.tools.adapters.smuggling.which_or_raise", return_value="smuggler"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.smuggling.run_tool", return_value=MagicMock()):
        with pytest.raises(ValueError):
            run_smuggler("file:///etc/passwd", tmp_path)
