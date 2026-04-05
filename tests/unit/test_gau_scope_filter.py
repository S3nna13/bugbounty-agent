from pathlib import Path
from BUGBOUNTY_AGENT.policy.schema import ScopeManifest, url_in_scope


def test_gau_urls_filtered_for_scope():
    """Only in-scope URLs from gau output should pass the filter."""
    manifest = ScopeManifest(
        name="test", domains=["example.com"],
        allow_tools=["subfinder", "httpx", "gau"],
    )
    raw_urls = [
        "https://example.com/admin",
        "https://evil.com/steal",
        "https://sub.example.com/api",
        "https://other.org/path",
        "",
        "   ",
    ]
    filtered = [u for u in raw_urls if u.strip() and url_in_scope(manifest, u.strip())]

    assert "https://example.com/admin" in filtered
    assert "https://sub.example.com/api" in filtered
    assert "https://evil.com/steal" not in filtered
    assert "https://other.org/path" not in filtered
    assert len(filtered) == 2


def test_gau_all_oos_produces_empty():
    """If all gau URLs are out-of-scope, filter returns empty."""
    manifest = ScopeManifest(
        name="test", domains=["example.com"],
        allow_tools=["gau"],
    )
    raw_urls = ["https://evil.com/a", "https://attacker.org/b"]
    filtered = [u for u in raw_urls if u.strip() and url_in_scope(manifest, u.strip())]
    assert filtered == []
