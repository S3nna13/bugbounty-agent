"""Tests for NVD API client."""
from unittest.mock import MagicMock, patch

from BUGBOUNTY_AGENT.intel.nvd import NVDClient, _extract_cve_data


_SAMPLE_NVD_RESPONSE = {
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2021-44228",
                "descriptions": [
                    {"lang": "en", "value": "Log4j RCE vulnerability"},
                ],
                "metrics": {
                    "cvssMetricV31": [
                        {
                            "cvssData": {
                                "baseScore": 10.0,
                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                            }
                        }
                    ]
                },
                "references": [
                    {"url": "https://example.com/advisory"},
                    {"url": "https://example.com/patch"},
                ],
            }
        }
    ]
}


def test_extract_cve_data():
    item = _SAMPLE_NVD_RESPONSE["vulnerabilities"][0]
    result = _extract_cve_data(item)
    assert result["cvss_v31_score"] == 10.0
    assert "CVSS:3.1" in result["cvss_v31_vector"]
    assert result["description"] == "Log4j RCE vulnerability"
    assert len(result["references"]) == 2


def test_extract_cve_data_no_metrics():
    item = {"cve": {"descriptions": [{"lang": "en", "value": "test"}], "metrics": {}, "references": []}}
    result = _extract_cve_data(item)
    assert result["cvss_v31_score"] is None
    assert result["cvss_v31_vector"] is None
    assert result["description"] == "test"


def test_fetch_cve_success():
    client = NVDClient()
    with patch("BUGBOUNTY_AGENT.intel.nvd.get_cached", return_value=None):
        with patch("BUGBOUNTY_AGENT.intel.nvd.set_cached"):
            with patch("BUGBOUNTY_AGENT.intel.nvd.requests") as mock_req:
                mock_resp = MagicMock()
                mock_resp.json.return_value = _SAMPLE_NVD_RESPONSE
                mock_resp.raise_for_status.return_value = None
                mock_req.get.return_value = mock_resp

                result = client.fetch_cve("CVE-2021-44228")

    assert result is not None
    assert result["cvss_v31_score"] == 10.0
    assert result["description"] == "Log4j RCE vulnerability"


def test_fetch_cve_cached():
    cached_data = {"cvss_v31_score": 9.8, "cvss_v31_vector": "CVSS:3.1/...", "description": "cached", "references": []}
    client = NVDClient()
    with patch("BUGBOUNTY_AGENT.intel.nvd.get_cached", return_value=cached_data):
        result = client.fetch_cve("CVE-2021-44228")
    assert result == cached_data


def test_fetch_cve_network_error():
    client = NVDClient()
    with patch("BUGBOUNTY_AGENT.intel.nvd.get_cached", return_value=None):
        with patch("BUGBOUNTY_AGENT.intel.nvd.requests") as mock_req:
            mock_req.get.side_effect = Exception("network error")
            result = client.fetch_cve("CVE-2021-44228")
    assert result is None


def test_fetch_cves_batch():
    client = NVDClient()
    call_count = 0

    def fake_fetch(cve_id):
        nonlocal call_count
        call_count += 1
        return {"cvss_v31_score": 7.5, "description": f"desc for {cve_id}"}

    with patch.object(client, "fetch_cve", side_effect=fake_fetch):
        results = client.fetch_cves_batch(["CVE-2021-44228", "CVE-2023-1234"])

    assert len(results) == 2
    assert call_count == 2


def test_fetch_cves_batch_empty():
    client = NVDClient()
    assert client.fetch_cves_batch([]) == {}


def test_nvd_api_key_header():
    with patch.dict("os.environ", {"NVD_API_KEY": "test-key-123"}):
        from BUGBOUNTY_AGENT.intel.nvd import _build_headers
        headers = _build_headers()
    assert headers["apiKey"] == "test-key-123"


def test_nvd_no_api_key_header():
    with patch.dict("os.environ", {}, clear=True):
        from BUGBOUNTY_AGENT.intel.nvd import _build_headers
        headers = _build_headers()
    assert "apiKey" not in headers
