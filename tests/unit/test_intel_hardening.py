"""Tests for WS6 intel hardening fixes: cache, EPSS, KEV, NVD."""
from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from unittest.mock import MagicMock, patch, call

import pytest


# ---------------------------------------------------------------------------
# C7 + C8: Cache tests
# ---------------------------------------------------------------------------

class TestCacheKeyEnvelope:
    """C7: Disk cache must validate key — wrong key returns None."""

    def setup_method(self) -> None:
        # Clear memory cache between tests
        from BUGBOUNTY_AGENT.intel.cache import _MEMORY_CACHE
        _MEMORY_CACHE.clear()

    def test_get_returns_none_when_stored_key_mismatches(self, tmp_path: Path) -> None:
        """Cache get returns None when the stored key doesn't match requested key."""
        from BUGBOUNTY_AGENT.intel.cache import set_cached, get_cached, _MEMORY_CACHE

        disk = tmp_path / "data.json"
        set_cached("key_a", {"data": "a"}, ttl_seconds=300, disk_path=disk)

        # Clear memory so we force a disk read
        _MEMORY_CACHE.clear()

        # Request with a different key but same disk_path
        result = get_cached("key_b", ttl_seconds=300, disk_path=disk)
        assert result is None

    def test_set_get_roundtrip_correct_key(self, tmp_path: Path) -> None:
        """Cache set+get roundtrip with the correct key works."""
        from BUGBOUNTY_AGENT.intel.cache import set_cached, get_cached, _MEMORY_CACHE

        disk = tmp_path / "data.json"
        set_cached("my_key", {"value": 42}, ttl_seconds=300, disk_path=disk)

        # Clear memory cache to force disk read
        _MEMORY_CACHE.clear()

        result = get_cached("my_key", ttl_seconds=300, disk_path=disk)
        assert result == {"value": 42}


class TestCacheAtomicWrite:
    """C8: Cache writes atomically — single file, no partial writes."""

    def setup_method(self) -> None:
        from BUGBOUNTY_AGENT.intel.cache import _MEMORY_CACHE
        _MEMORY_CACHE.clear()

    def test_file_exists_after_set(self, tmp_path: Path) -> None:
        """After set_cached, the disk file exists and is valid JSON."""
        from BUGBOUNTY_AGENT.intel.cache import set_cached

        disk = tmp_path / "data.json"
        set_cached("k", "v", ttl_seconds=300, disk_path=disk)

        assert disk.exists()
        envelope = json.loads(disk.read_text())
        assert "key" in envelope
        assert "value" in envelope
        assert "expires_at" in envelope

    def test_no_separate_meta_file(self, tmp_path: Path) -> None:
        """The old .cache_meta.json sidecar file must not be created."""
        from BUGBOUNTY_AGENT.intel.cache import set_cached

        disk = tmp_path / "data.json"
        set_cached("k", "v", ttl_seconds=300, disk_path=disk)

        meta = disk.with_suffix(".cache_meta.json")
        assert not meta.exists()

    def test_uses_time_time_not_monotonic(self) -> None:
        """Cache must use time.time() consistently (not time.monotonic)."""
        from BUGBOUNTY_AGENT.intel.cache import set_cached, get_cached, _MEMORY_CACHE

        with patch("BUGBOUNTY_AGENT.intel.cache.time") as mock_time:
            mock_time.time.return_value = 1000.0
            set_cached("k", "v", ttl_seconds=300)

            # time.time must have been called, monotonic must NOT
            mock_time.time.assert_called()
            mock_time.monotonic.assert_not_called()

            _MEMORY_CACHE.clear()

            mock_time.time.return_value = 1001.0
            get_cached("k", ttl_seconds=300)
            # Again only time.time should be used
            mock_time.monotonic.assert_not_called()


# ---------------------------------------------------------------------------
# H12: EPSS pagination
# ---------------------------------------------------------------------------

class TestEPSSPagination:
    """H12: EPSS must paginate when >100 CVEs are requested."""

    def test_more_than_100_cves_split_into_batches(self) -> None:
        """Input of >100 CVEs produces multiple HTTP requests (batches of 100)."""
        from BUGBOUNTY_AGENT.intel.cache import _MEMORY_CACHE
        _MEMORY_CACHE.clear()

        cve_ids = [f"CVE-2024-{i:04d}" for i in range(250)]

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.raise_for_status = MagicMock()
        mock_resp.json.return_value = {"data": []}

        with patch("BUGBOUNTY_AGENT.intel.epss.requests") as mock_requests:
            mock_requests.get.return_value = mock_resp
            from BUGBOUNTY_AGENT.intel.epss import get_epss_scores_batch

            get_epss_scores_batch(cve_ids)

            # 250 CVEs -> ceil(250/100) = 3 requests
            assert mock_requests.get.call_count == 3

    def test_logs_warning_when_exceeds_100(self) -> None:
        """A warning is logged when input exceeds 100 CVEs."""
        from BUGBOUNTY_AGENT.intel.cache import _MEMORY_CACHE
        _MEMORY_CACHE.clear()

        cve_ids = [f"CVE-2024-{i:04d}" for i in range(101)]

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.raise_for_status = MagicMock()
        mock_resp.json.return_value = {"data": []}

        with patch("BUGBOUNTY_AGENT.intel.epss.requests") as mock_requests, \
             patch("BUGBOUNTY_AGENT.intel.epss.logger") as mock_logger:
            mock_requests.get.return_value = mock_resp
            from BUGBOUNTY_AGENT.intel.epss import get_epss_scores_batch

            get_epss_scores_batch(cve_ids)
            mock_logger.warning.assert_called()


# ---------------------------------------------------------------------------
# H13: KEV error logging
# ---------------------------------------------------------------------------

class TestKEVErrorLogging:
    """H13: KEV must log warning on network failure (not silently swallow)."""

    def test_logs_warning_on_network_failure(self) -> None:
        from BUGBOUNTY_AGENT.intel.cache import _MEMORY_CACHE
        _MEMORY_CACHE.clear()

        with patch("BUGBOUNTY_AGENT.intel.kev.requests") as mock_requests, \
             patch("BUGBOUNTY_AGENT.intel.kev.logger") as mock_logger, \
             patch("BUGBOUNTY_AGENT.intel.kev.get_cached", return_value=None):
            mock_requests.get.side_effect = ConnectionError("network down")

            from BUGBOUNTY_AGENT.intel.kev import load_kev_catalog

            catalog = load_kev_catalog()
            assert catalog.count == 0
            mock_logger.warning.assert_called()


# ---------------------------------------------------------------------------
# L6: NVD rate limiting
# ---------------------------------------------------------------------------

class TestNVDRateLimiting:
    """L6: NVD must sleep between requests when no API key is set."""

    def test_sleep_called_between_requests_without_api_key(self) -> None:
        from BUGBOUNTY_AGENT.intel.cache import _MEMORY_CACHE
        _MEMORY_CACHE.clear()

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.raise_for_status = MagicMock()
        mock_resp.json.return_value = {
            "vulnerabilities": [
                {
                    "cve": {
                        "descriptions": [{"lang": "en", "value": "test"}],
                        "metrics": {},
                        "references": [],
                    }
                }
            ]
        }

        with patch("BUGBOUNTY_AGENT.intel.nvd.requests") as mock_requests, \
             patch("BUGBOUNTY_AGENT.intel.nvd.time.sleep") as mock_sleep, \
             patch.dict("os.environ", {}, clear=True):
            # Ensure NVD_API_KEY is not set
            import os
            os.environ.pop("NVD_API_KEY", None)

            mock_requests.get.return_value = mock_resp

            from BUGBOUNTY_AGENT.intel.nvd import NVDClient

            client = NVDClient()
            client.fetch_cves_batch(["CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"])

            # Sleep should be called between requests (n-1 sleeps for n requests)
            assert mock_sleep.call_count >= 2
