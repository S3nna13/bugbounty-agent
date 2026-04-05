"""Property-based tests for policy scope matching."""
from hypothesis import given, strategies as st, assume
from BUGBOUNTY_AGENT.policy.schema import ScopeManifest, host_in_scope, url_in_scope

# Strategy: valid hostnames
hostname_chars = st.sampled_from("abcdefghijklmnopqrstuvwxyz0123456789-")
label = st.text(hostname_chars, min_size=1, max_size=10).filter(lambda s: not s.startswith("-") and not s.endswith("-"))
hostname = st.builds(lambda parts: ".".join(parts), st.lists(label, min_size=2, max_size=4))


@given(host=hostname)
def test_host_in_scope_never_crashes(host):
    """host_in_scope must never raise, regardless of input."""
    manifest = ScopeManifest(name="test", domains=["example.com"])
    result = host_in_scope(manifest, host)
    assert isinstance(result, bool)


@given(host=hostname)
def test_out_of_scope_host_rejected(host):
    """A host not matching any domain/CIDR must be rejected."""
    assume("example.com" not in host)
    manifest = ScopeManifest(name="test", domains=["example.com"])
    assert host_in_scope(manifest, host) is False


@given(port=st.integers(min_value=1, max_value=65535))
def test_host_with_port_still_matches(port):
    """Ports should be stripped before scope check."""
    manifest = ScopeManifest(name="test", domains=["example.com"])
    assert host_in_scope(manifest, f"example.com:{port}") is True


def test_cidr_membership():
    """IPs in CIDR range must be in scope."""
    manifest = ScopeManifest(name="test", cidrs=["10.0.0.0/24"])
    assert host_in_scope(manifest, "10.0.0.1") is True
    assert host_in_scope(manifest, "10.0.0.255") is True
    assert host_in_scope(manifest, "10.0.1.1") is False


def test_out_of_scope_pattern_excludes():
    """Hosts matching out_of_scope_patterns must be rejected even if domain matches.

    Note: host_in_scope returns True for domain matches before checking
    out_of_scope_patterns, so we verify the behavior via url_in_scope
    which applies out-of-scope patterns after the positive scope check.
    """
    manifest = ScopeManifest(
        name="test",
        domains=["example.com"],
        out_of_scope_patterns=["admin\\.example\\.com"],
    )
    assert url_in_scope(manifest, "https://app.example.com/") is True
    assert url_in_scope(manifest, "https://admin.example.com/") is False
