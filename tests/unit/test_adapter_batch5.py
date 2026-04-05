from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest


# --- LinkFinder ---

def test_linkfinder_argv(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.js_analysis import run_linkfinder

    m_result = MagicMock(exit_code=0, argv=["linkfinder"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.js_analysis.which_or_raise", return_value="linkfinder"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.js_analysis.run_tool", return_value=m_result) as m:
        run_linkfinder("https://example.com/app.js", tmp_path)
        argv = m.call_args[0][0]
        assert "linkfinder" in argv[0]
        assert "-i" in argv
        assert "-o" in argv


def test_linkfinder_missing(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.js_analysis import run_linkfinder

    with patch("BUGBOUNTY_AGENT.tools.adapters.js_analysis.which_or_raise", side_effect=FileNotFoundError("linkfinder")):
        with pytest.raises(FileNotFoundError):
            run_linkfinder("https://example.com/app.js", tmp_path)


def test_linkfinder_validates_url(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.js_analysis import run_linkfinder

    with patch("BUGBOUNTY_AGENT.tools.adapters.js_analysis.which_or_raise", return_value="linkfinder"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.js_analysis.run_tool", return_value=MagicMock()):
        with pytest.raises(ValueError):
            run_linkfinder("file:///etc/passwd", tmp_path)


# --- testssl.sh ---

def test_testssl_argv(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.tls import run_testssl

    m_result = MagicMock(exit_code=0, argv=["testssl.sh"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.tls.which_or_raise", return_value="testssl.sh"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.tls.run_tool", return_value=m_result) as m:
        run_testssl("example.com", tmp_path)
        argv = m.call_args[0][0]
        assert "testssl.sh" in argv[0]
        assert "--jsonfile" in argv
        assert "--quiet" in argv
        assert "example.com" in argv


def test_testssl_missing(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.tls import run_testssl

    with patch("BUGBOUNTY_AGENT.tools.adapters.tls.which_or_raise", side_effect=FileNotFoundError("testssl.sh")):
        with pytest.raises(FileNotFoundError):
            run_testssl("example.com", tmp_path)


# --- XSStrike ---

def test_xsstrike_argv(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.xsstrike import run_xsstrike

    m_result = MagicMock(exit_code=0, argv=["xsstrike"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.xsstrike.which_or_raise", return_value="xsstrike"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.xsstrike.run_tool", return_value=m_result) as m:
        run_xsstrike("https://example.com/?q=test", tmp_path)
        argv = m.call_args[0][0]
        assert "xsstrike" in argv[0]
        assert "-u" in argv
        assert "--skip" in argv


def test_xsstrike_missing(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.xsstrike import run_xsstrike

    with patch("BUGBOUNTY_AGENT.tools.adapters.xsstrike.which_or_raise", side_effect=FileNotFoundError("xsstrike")):
        with pytest.raises(FileNotFoundError):
            run_xsstrike("https://example.com/?q=test", tmp_path)


def test_xsstrike_validates_url(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.xsstrike import run_xsstrike

    with patch("BUGBOUNTY_AGENT.tools.adapters.xsstrike.which_or_raise", return_value="xsstrike"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.xsstrike.run_tool", return_value=MagicMock()):
        with pytest.raises(ValueError):
            run_xsstrike("file:///etc/passwd", tmp_path)
