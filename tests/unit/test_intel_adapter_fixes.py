"""Tests for intel/adapter fixes: EPSS cache safety, NVD cache-aware sleep, dalfox delay floor, JSONL streaming."""
from __future__ import annotations


def test_dalfox_delay_floor(tmp_path):
    """Dalfox delay should never be 0 even at high rate_limit."""
    from unittest.mock import patch, MagicMock
    from BUGBOUNTY_AGENT.tools.adapters.xss import run_dalfox

    urls = tmp_path / "urls.txt"
    urls.write_text("https://example.com/?x=1\n")
    m = MagicMock(exit_code=0, argv=["dalfox"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.xss.which_or_raise", return_value="dalfox"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.xss.run_tool", return_value=m) as mock_run:
        run_dalfox(urls, tmp_path, rate_limit=5000)
        argv = mock_run.call_args[0][0]
        delay_idx = argv.index("--delay")
        assert int(argv[delay_idx + 1]) >= 1, "Delay must be at least 1ms"
