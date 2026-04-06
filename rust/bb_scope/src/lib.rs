use std::net::IpAddr;

use ipnet::IpNet;
use pyo3::prelude::*;
use regex::Regex;
use url::Url;

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Strip an optional port from a host string, handling IPv6 bracket notation.
fn strip_port(host: &str) -> &str {
    // Handle [::1]:8080 style
    if host.starts_with('[') {
        let bracket_end = host.find(']').unwrap_or(host.len());
        return &host[1..bracket_end];
    }
    // If the whole string is a valid IP, return as-is (avoids splitting bare IPv6).
    if host.parse::<IpAddr>().is_ok() {
        return host;
    }
    // Not an IP — strip trailing `:port` when there is exactly one colon.
    if host.matches(':').count() == 1 {
        if let Some(idx) = host.rfind(':') {
            return &host[..idx];
        }
    }
    host
}

/// Check if `host` matches the domain (exact) or is a subdomain of `domain`.
fn domain_matches(host: &str, domain: &str) -> bool {
    if host == domain {
        return true;
    }
    // host must end with ".domain"
    host.strip_suffix(domain)
        .is_some_and(|prefix| prefix.ends_with('.'))
}

// ---------------------------------------------------------------------------
// Python-exposed functions
// ---------------------------------------------------------------------------

/// Check whether `host` falls within the given scope definition.
///
/// Evaluation order:
///   1. Out-of-scope regex patterns (deny first)
///   2. Exact host match
///   3. Domain suffix match
///   4. CIDR membership
#[pyfunction]
fn host_in_scope(
    domains: Vec<String>,
    hosts: Vec<String>,
    cidrs: Vec<String>,
    oos_patterns: Vec<String>,
    host: String,
) -> PyResult<bool> {
    let h = strip_port(&host).to_ascii_lowercase();

    // 1. OOS patterns — deny first
    for pat in &oos_patterns {
        if let Ok(re) = Regex::new(&format!("(?i){pat}")) {
            if re.is_match(&h) {
                return Ok(false);
            }
        }
        // Invalid regex → silently skip (same behaviour as the Python fallback).
    }

    // 2. Exact host match
    for entry in &hosts {
        if h == entry.to_ascii_lowercase() {
            return Ok(true);
        }
    }

    // 3. Domain suffix match
    for d in &domains {
        let d_lower = d.to_ascii_lowercase();
        if domain_matches(&h, &d_lower) {
            return Ok(true);
        }
    }

    // 4. CIDR membership
    if let Ok(ip) = h.parse::<IpAddr>() {
        for cidr_str in &cidrs {
            if let Ok(net) = cidr_str.parse::<IpNet>() {
                if net.contains(&ip) {
                    return Ok(true);
                }
            }
        }
    }

    Ok(false)
}

/// Check whether a full URL falls within scope.
///
/// Only http, https, ws, and wss schemes are accepted.  The hostname is
/// extracted and delegated to [`host_in_scope`].
#[pyfunction]
fn url_in_scope(
    domains: Vec<String>,
    hosts: Vec<String>,
    cidrs: Vec<String>,
    oos_patterns: Vec<String>,
    url_str: String,
) -> PyResult<bool> {
    // If no scheme is present, prepend https:// (matches Python behaviour).
    let normalized = if url_str.contains("://") {
        url_str.clone()
    } else {
        format!("https://{url_str}")
    };

    let parsed = match Url::parse(&normalized) {
        Ok(u) => u,
        Err(_) => return Ok(false),
    };

    // Reject non-web schemes.
    match parsed.scheme() {
        "http" | "https" | "ws" | "wss" => {}
        _ => return Ok(false),
    }

    let hostname = match parsed.host_str() {
        Some(h) => h.to_ascii_lowercase(),
        None => return Ok(false),
    };

    if hostname.is_empty() {
        return Ok(false);
    }

    // Check OOS patterns against "host/path" (matches Python behaviour).
    let path = parsed.path();
    let host_path = format!("{hostname}{path}");
    for pat in &oos_patterns {
        if let Ok(re) = Regex::new(&format!("(?i){pat}")) {
            if re.is_match(&host_path) {
                return Ok(false);
            }
        }
    }

    // Delegate host-level check (without re-checking OOS against bare host,
    // since we already checked the full host+path above).  We pass an empty
    // oos_patterns list to avoid double-checking.
    let empty_oos: Vec<String> = Vec::new();
    host_in_scope(domains, hosts, cidrs, empty_oos, hostname)
}

/// Check whether an IP address is contained within a CIDR range.
#[pyfunction]
fn cidr_contains(cidr: String, ip: String) -> PyResult<bool> {
    let net = match cidr.parse::<IpNet>() {
        Ok(n) => n,
        Err(_) => return Ok(false),
    };
    let addr = match ip.parse::<IpAddr>() {
        Ok(a) => a,
        Err(_) => return Ok(false),
    };
    Ok(net.contains(&addr))
}

// ---------------------------------------------------------------------------
// PyO3 module
// ---------------------------------------------------------------------------

#[pymodule]
fn bb_scope(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(host_in_scope, m)?)?;
    m.add_function(wrap_pyfunction!(url_in_scope, m)?)?;
    m.add_function(wrap_pyfunction!(cidr_contains, m)?)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Rust unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // -- helpers ----------------------------------------------------------

    fn domains(d: &[&str]) -> Vec<String> {
        d.iter().map(|s| s.to_string()).collect()
    }

    fn empty() -> Vec<String> {
        Vec::new()
    }

    // -- host_in_scope ----------------------------------------------------

    #[test]
    fn test_exact_host_match() {
        assert!(host_in_scope(
            empty(),
            domains(&["app.example.com"]),
            empty(),
            empty(),
            "app.example.com".into(),
        )
        .unwrap());
    }

    #[test]
    fn test_exact_host_case_insensitive() {
        assert!(host_in_scope(
            empty(),
            domains(&["App.Example.COM"]),
            empty(),
            empty(),
            "app.example.com".into(),
        )
        .unwrap());
    }

    #[test]
    fn test_domain_suffix_match() {
        assert!(host_in_scope(
            domains(&["example.com"]),
            empty(),
            empty(),
            empty(),
            "sub.example.com".into(),
        )
        .unwrap());
    }

    #[test]
    fn test_domain_exact_match() {
        assert!(host_in_scope(
            domains(&["example.com"]),
            empty(),
            empty(),
            empty(),
            "example.com".into(),
        )
        .unwrap());
    }

    #[test]
    fn test_domain_no_partial_match() {
        // "notexample.com" should NOT match domain "example.com"
        assert!(!host_in_scope(
            domains(&["example.com"]),
            empty(),
            empty(),
            empty(),
            "notexample.com".into(),
        )
        .unwrap());
    }

    #[test]
    fn test_cidr_contains_ipv4() {
        assert!(host_in_scope(
            empty(),
            empty(),
            domains(&["10.0.0.0/8"]),
            empty(),
            "10.1.2.3".into(),
        )
        .unwrap());
    }

    #[test]
    fn test_cidr_does_not_contain() {
        assert!(!host_in_scope(
            empty(),
            empty(),
            domains(&["10.0.0.0/8"]),
            empty(),
            "192.168.1.1".into(),
        )
        .unwrap());
    }

    #[test]
    fn test_oos_pattern_blocks() {
        assert!(!host_in_scope(
            domains(&["example.com"]),
            empty(),
            empty(),
            domains(&["staging\\.example\\.com"]),
            "staging.example.com".into(),
        )
        .unwrap());
    }

    #[test]
    fn test_host_with_port_stripped() {
        assert!(host_in_scope(
            domains(&["example.com"]),
            empty(),
            empty(),
            empty(),
            "sub.example.com:8080".into(),
        )
        .unwrap());
    }

    #[test]
    fn test_no_match_returns_false() {
        assert!(!host_in_scope(
            domains(&["example.com"]),
            empty(),
            empty(),
            empty(),
            "other.org".into(),
        )
        .unwrap());
    }

    #[test]
    fn test_ipv6_bracket_notation() {
        assert!(host_in_scope(
            empty(),
            domains(&["::1"]),
            empty(),
            empty(),
            "[::1]:8080".into(),
        )
        .unwrap());
    }

    // -- url_in_scope -----------------------------------------------------

    #[test]
    fn test_url_http_in_scope() {
        assert!(url_in_scope(
            domains(&["example.com"]),
            empty(),
            empty(),
            empty(),
            "https://sub.example.com/path".into(),
        )
        .unwrap());
    }

    #[test]
    fn test_url_rejects_ftp() {
        assert!(!url_in_scope(
            domains(&["example.com"]),
            empty(),
            empty(),
            empty(),
            "ftp://example.com/file".into(),
        )
        .unwrap());
    }

    #[test]
    fn test_url_oos_path_pattern() {
        // OOS pattern that matches a path component
        assert!(!url_in_scope(
            domains(&["example.com"]),
            empty(),
            empty(),
            domains(&["/admin"]),
            "https://example.com/admin/settings".into(),
        )
        .unwrap());
    }

    #[test]
    fn test_url_no_scheme_defaults_https() {
        assert!(url_in_scope(
            domains(&["example.com"]),
            empty(),
            empty(),
            empty(),
            "example.com/page".into(),
        )
        .unwrap());
    }

    #[test]
    fn test_url_ws_scheme_allowed() {
        assert!(url_in_scope(
            domains(&["example.com"]),
            empty(),
            empty(),
            empty(),
            "wss://example.com/ws".into(),
        )
        .unwrap());
    }

    #[test]
    fn test_url_out_of_scope_host() {
        assert!(!url_in_scope(
            domains(&["example.com"]),
            empty(),
            empty(),
            empty(),
            "https://evil.org/path".into(),
        )
        .unwrap());
    }

    // -- cidr_contains ----------------------------------------------------

    #[test]
    fn test_cidr_contains_fn_true() {
        assert!(cidr_contains("192.168.1.0/24".into(), "192.168.1.42".into()).unwrap());
    }

    #[test]
    fn test_cidr_contains_fn_false() {
        assert!(!cidr_contains("192.168.1.0/24".into(), "10.0.0.1".into()).unwrap());
    }

    #[test]
    fn test_cidr_contains_invalid_cidr() {
        assert!(!cidr_contains("not-a-cidr".into(), "10.0.0.1".into()).unwrap());
    }

    #[test]
    fn test_cidr_contains_invalid_ip() {
        assert!(!cidr_contains("10.0.0.0/8".into(), "not-an-ip".into()).unwrap());
    }

    #[test]
    fn test_cidr_contains_ipv6() {
        assert!(cidr_contains("fd00::/8".into(), "fd00::1".into()).unwrap());
    }
}
