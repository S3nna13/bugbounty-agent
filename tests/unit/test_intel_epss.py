import pytest
from unittest.mock import patch
from BUGBOUNTY_AGENT.intel.epss import get_epss_score

def test_epss_returns_score_for_known_cve():
    mock_response = {
        "data": [{"cve": "CVE-2021-44228", "epss": "0.97", "percentile": "0.999"}]
    }
    with patch("BUGBOUNTY_AGENT.intel.epss.get_cached", return_value=None):
        with patch("BUGBOUNTY_AGENT.intel.epss.set_cached"):
            with patch("BUGBOUNTY_AGENT.intel.epss.requests") as mock_req:
                mock_req.get.return_value.json.return_value = mock_response
                mock_req.get.return_value.raise_for_status.return_value = None
                score = get_epss_score("CVE-2021-44228")
    assert score == pytest.approx(0.97)

def test_epss_returns_none_on_failure():
    with patch("BUGBOUNTY_AGENT.intel.epss.get_cached", return_value=None):
        with patch("BUGBOUNTY_AGENT.intel.epss.requests") as mock_req:
            mock_req.get.side_effect = Exception("timeout")
            score = get_epss_score("CVE-2021-44228")
    assert score is None
