from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest


# --- SSRFmap ---

def test_ssrfmap_argv(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.ssrf import run_ssrfmap

    m_result = MagicMock(exit_code=0, argv=["ssrfmap"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.ssrf.which_or_raise", return_value="ssrfmap"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.ssrf.run_tool", return_value=m_result) as m:
        run_ssrfmap("https://example.com/page?url=INJECT", tmp_path)
        argv = m.call_args[0][0]
        assert "ssrfmap" in argv[0]
        assert "-r" in argv
        assert "-p" in argv


def test_ssrfmap_validates_url(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.ssrf import run_ssrfmap

    with patch("BUGBOUNTY_AGENT.tools.adapters.ssrf.which_or_raise", return_value="ssrfmap"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.ssrf.run_tool", return_value=MagicMock()):
        with pytest.raises(ValueError):
            run_ssrfmap("file:///etc/passwd", tmp_path)


def test_ssrfmap_missing(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.ssrf import run_ssrfmap

    with patch("BUGBOUNTY_AGENT.tools.adapters.ssrf.which_or_raise", side_effect=FileNotFoundError("ssrfmap")):
        with pytest.raises(FileNotFoundError):
            run_ssrfmap("https://example.com", tmp_path)


def test_ssrfmap_retry_on_timeout_false(tmp_path):
    """SSRFmap is active/destructive — retry_on_timeout must be False."""
    from BUGBOUNTY_AGENT.tools.adapters.ssrf import run_ssrfmap

    m_result = MagicMock(exit_code=0, argv=["ssrfmap"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.ssrf.which_or_raise", return_value="ssrfmap"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.ssrf.run_tool", return_value=m_result) as m:
        run_ssrfmap("https://example.com", tmp_path)
        assert m.call_args[1]["retry_on_timeout"] is False


# --- ffuf ---

def test_ffuf_argv(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.fuzz import run_ffuf

    wl = tmp_path / "words.txt"
    wl.write_text("admin\nlogin\n")
    m_result = MagicMock(exit_code=0, argv=["ffuf"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.fuzz.which_or_raise", return_value="ffuf"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.fuzz.run_tool", return_value=m_result) as m:
        run_ffuf("https://example.com/FUZZ", wl, tmp_path)
        argv = m.call_args[0][0]
        assert "ffuf" in argv[0]
        assert "-u" in argv
        assert "-w" in argv
        assert "-of" in argv
        assert "json" in argv


def test_ffuf_rate_limit(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.fuzz import run_ffuf

    wl = tmp_path / "words.txt"
    wl.write_text("test\n")
    m_result = MagicMock(exit_code=0, argv=["ffuf"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.fuzz.which_or_raise", return_value="ffuf"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.fuzz.run_tool", return_value=m_result) as m:
        run_ffuf("https://example.com/FUZZ", wl, tmp_path, rate_limit=50)
        argv = m.call_args[0][0]
        assert "-rate" in argv
        assert "50" in argv


def test_ffuf_validates_url(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.fuzz import run_ffuf

    wl = tmp_path / "words.txt"
    wl.write_text("test\n")
    with patch("BUGBOUNTY_AGENT.tools.adapters.fuzz.which_or_raise", return_value="ffuf"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.fuzz.run_tool", return_value=MagicMock()):
        with pytest.raises(ValueError):
            run_ffuf("file:///etc/FUZZ", wl, tmp_path)


def test_ffuf_missing(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.fuzz import run_ffuf

    with patch("BUGBOUNTY_AGENT.tools.adapters.fuzz.which_or_raise", side_effect=FileNotFoundError("ffuf")):
        with pytest.raises(FileNotFoundError):
            run_ffuf("https://example.com/FUZZ", tmp_path / "w.txt", tmp_path)


# --- Nikto ---

def test_nikto_argv(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.nikto import run_nikto

    m_result = MagicMock(exit_code=0, argv=["nikto"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.nikto.which_or_raise", return_value="nikto"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.nikto.run_tool", return_value=m_result) as m:
        run_nikto("https://example.com", tmp_path)
        argv = m.call_args[0][0]
        assert "nikto" in argv[0]
        assert "-h" in argv
        assert "-Format" in argv
        assert "json" in argv
        assert "-nointeractive" in argv


def test_nikto_validates_url(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.nikto import run_nikto

    with patch("BUGBOUNTY_AGENT.tools.adapters.nikto.which_or_raise", return_value="nikto"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.nikto.run_tool", return_value=MagicMock()):
        with pytest.raises(ValueError):
            run_nikto("file:///etc/passwd", tmp_path)


def test_nikto_missing(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.nikto import run_nikto

    with patch("BUGBOUNTY_AGENT.tools.adapters.nikto.which_or_raise", side_effect=FileNotFoundError("nikto")):
        with pytest.raises(FileNotFoundError):
            run_nikto("https://example.com", tmp_path)
