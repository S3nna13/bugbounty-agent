from unittest.mock import patch
from BUGBOUNTY_AGENT.intel.kev import KEVCatalog, load_kev_catalog

def test_kev_membership_check():
    sample = {"vulnerabilities": [{"cveID": "CVE-2021-44228"}, {"cveID": "CVE-2023-1234"}]}
    with patch("BUGBOUNTY_AGENT.intel.kev.get_cached", return_value=None):
        with patch("BUGBOUNTY_AGENT.intel.kev.set_cached"):
            with patch("BUGBOUNTY_AGENT.intel.kev.requests") as mock_req:
                mock_req.get.return_value.json.return_value = sample
                mock_req.get.return_value.raise_for_status.return_value = None
                catalog = load_kev_catalog()
    assert catalog.is_exploited("CVE-2021-44228") is True
    assert catalog.is_exploited("CVE-2024-9999") is False

def test_kev_catalog_empty_on_request_failure():
    with patch("BUGBOUNTY_AGENT.intel.kev.get_cached", return_value=None):
        with patch("BUGBOUNTY_AGENT.intel.kev.requests") as mock_req:
            mock_req.get.side_effect = Exception("network error")
            catalog = load_kev_catalog()
    assert catalog.is_exploited("CVE-2021-44228") is False
