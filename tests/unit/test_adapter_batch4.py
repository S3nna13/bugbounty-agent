from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest


# ── retire.js (js_sca) ──────────────────────────────────────────────────

def test_retire_argv(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.js_sca import run_retire

    target = tmp_path / "app"
    target.mkdir()
    m_result = MagicMock(exit_code=0, argv=["retire"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.js_sca.which_or_raise", return_value="retire"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.js_sca.run_tool", return_value=m_result) as m:
        run_retire(target, tmp_path)
        argv = m.call_args[0][0]
        assert "retire" in argv[0]
        assert "--path" in argv
        assert "--outputformat" in argv
        assert "json" in argv


def test_retire_missing(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.js_sca import run_retire

    with patch("BUGBOUNTY_AGENT.tools.adapters.js_sca.which_or_raise", side_effect=FileNotFoundError("retire")):
        with pytest.raises(FileNotFoundError):
            run_retire(tmp_path, tmp_path)


# ── WhatWeb (techfp) ────────────────────────────────────────────────────

def test_whatweb_argv(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.techfp import run_whatweb

    m_result = MagicMock(exit_code=0, argv=["whatweb"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.techfp.which_or_raise", return_value="whatweb"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.techfp.run_tool", return_value=m_result) as m:
        run_whatweb("https://example.com", tmp_path)
        argv = m.call_args[0][0]
        assert "whatweb" in argv[0]
        assert "--log-json" in argv
        assert "-a" in argv


def test_whatweb_missing(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.techfp import run_whatweb

    with patch("BUGBOUNTY_AGENT.tools.adapters.techfp.which_or_raise", side_effect=FileNotFoundError("whatweb")):
        with pytest.raises(FileNotFoundError):
            run_whatweb("https://example.com", tmp_path)


def test_whatweb_validates_url(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.techfp import run_whatweb

    with patch("BUGBOUNTY_AGENT.tools.adapters.techfp.which_or_raise", return_value="whatweb"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.techfp.run_tool", return_value=MagicMock()):
        with pytest.raises(ValueError):
            run_whatweb("file:///etc/passwd", tmp_path)


# ── S3Scanner (cloud) ───────────────────────────────────────────────────

def test_s3scanner_argv(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.cloud import run_s3scanner

    buckets = tmp_path / "buckets.txt"
    buckets.write_text("my-bucket\n")
    m_result = MagicMock(exit_code=0, argv=["s3scanner"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.cloud.which_or_raise", return_value="s3scanner"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.cloud.run_tool", return_value=m_result) as m:
        run_s3scanner(buckets, tmp_path)
        argv = m.call_args[0][0]
        assert "s3scanner" in argv[0]
        assert "--bucket-file" in argv
        assert "--json" in argv


def test_s3scanner_missing(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.cloud import run_s3scanner

    with patch("BUGBOUNTY_AGENT.tools.adapters.cloud.which_or_raise", side_effect=FileNotFoundError("s3scanner")):
        with pytest.raises(FileNotFoundError):
            run_s3scanner(tmp_path / "b.txt", tmp_path)
