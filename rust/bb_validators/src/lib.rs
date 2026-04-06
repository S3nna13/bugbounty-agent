use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use regex::Regex;
use std::net::IpAddr;
use std::sync::LazyLock;
use url::Url;

static DOMAIN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*$")
        .expect("invalid domain regex")
});

static PORTS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(top-\d+|\d+(-\d+)?(,\d+(-\d+)?)*)$").expect("invalid ports regex")
});

const DANGEROUS_PREFIXES: &[&str] = &[
    "--privileged",
    "--volume",
    "-v",
    "--cap-add",
    "--device",
    "--pid",
    "--net",
    "--network",
    "--security-opt",
    "--ipc",
];

/// Validate a domain name: at least one dot, matches the domain regex, max 253 chars.
/// Returns the lowercased domain or raises ValueError.
#[pyfunction]
fn validate_domain(domain: &str) -> PyResult<String> {
    if domain.len() > 253 {
        return Err(PyValueError::new_err("domain exceeds 253 characters"));
    }
    if !domain.contains('.') {
        return Err(PyValueError::new_err("domain must contain at least one dot"));
    }
    if !DOMAIN_RE.is_match(domain) {
        return Err(PyValueError::new_err(format!(
            "invalid domain format: {domain}"
        )));
    }
    Ok(domain.to_ascii_lowercase())
}

/// Returns true if the IP address is private, loopback, or otherwise non-public.
fn is_private_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
    }
}

/// Validate a URL: parses it, checks scheme against allowlist, blocks private/loopback IPs.
/// Returns the URL string or raises ValueError.
#[pyfunction]
fn validate_url(url_str: &str, allowed_schemes: Vec<String>) -> PyResult<String> {
    let parsed = Url::parse(url_str)
        .map_err(|e| PyValueError::new_err(format!("invalid URL: {e}")))?;

    if !allowed_schemes.iter().any(|s| s == parsed.scheme()) {
        return Err(PyValueError::new_err(format!(
            "scheme '{}' not in allowed list: {:?}",
            parsed.scheme(),
            allowed_schemes
        )));
    }

    // Check if the host resolves to a private/loopback IP.
    if let Some(host) = parsed.host_str() {
        if let Ok(ip) = host.parse::<IpAddr>() {
            if is_private_ip(&ip) {
                return Err(PyValueError::new_err(format!(
                    "URL host resolves to private/loopback IP: {ip}"
                )));
            }
        }
    }

    Ok(parsed.to_string())
}

/// Validate a port specification string.
/// Returns the string or raises ValueError.
#[pyfunction]
fn validate_ports(ports: &str) -> PyResult<String> {
    if !PORTS_RE.is_match(ports) {
        return Err(PyValueError::new_err(format!(
            "invalid port specification: {ports}"
        )));
    }
    Ok(ports.to_string())
}

/// Sanitize a Docker argv list by rejecting dangerous flag prefixes.
/// Returns the argv or raises ValueError.
#[pyfunction]
fn sanitize_argv(argv: Vec<String>) -> PyResult<Vec<String>> {
    for arg in &argv {
        for prefix in DANGEROUS_PREFIXES {
            // Match exact flag or flag followed by '='
            if arg == *prefix || arg.starts_with(&format!("{prefix}=")) {
                return Err(PyValueError::new_err(format!(
                    "dangerous Docker flag detected: {arg}"
                )));
            }
        }
    }
    Ok(argv)
}

/// Validate a list of domains, returning only the valid ones (skipping invalid silently).
#[pyfunction]
fn batch_validate_domains(domains: Vec<String>) -> Vec<String> {
    domains
        .into_iter()
        .filter_map(|d| validate_domain(&d).ok())
        .collect()
}

#[pymodule]
fn bb_validators(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(validate_domain, m)?)?;
    m.add_function(wrap_pyfunction!(validate_url, m)?)?;
    m.add_function(wrap_pyfunction!(validate_ports, m)?)?;
    m.add_function(wrap_pyfunction!(sanitize_argv, m)?)?;
    m.add_function(wrap_pyfunction!(batch_validate_domains, m)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── validate_domain ──

    #[test]
    fn test_valid_domain() {
        assert_eq!(
            validate_domain("Example.COM").unwrap(),
            "example.com"
        );
    }

    #[test]
    fn test_valid_subdomain() {
        assert_eq!(
            validate_domain("sub.Example.COM").unwrap(),
            "sub.example.com"
        );
    }

    #[test]
    fn test_domain_no_dot() {
        assert!(validate_domain("localhost").is_err());
    }

    #[test]
    fn test_domain_too_long() {
        let long = format!("{}.com", "a".repeat(250));
        assert!(validate_domain(&long).is_err());
    }

    #[test]
    fn test_domain_invalid_chars() {
        assert!(validate_domain("ex ample.com").is_err());
    }

    #[test]
    fn test_domain_leading_hyphen() {
        assert!(validate_domain("-example.com").is_err());
    }

    #[test]
    fn test_domain_trailing_hyphen() {
        assert!(validate_domain("example-.com").is_err());
    }

    // ── validate_url ──

    #[test]
    fn test_valid_https_url() {
        let result = validate_url(
            "https://example.com/path",
            vec!["https".into()],
        );
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "https://example.com/path");
    }

    #[test]
    fn test_url_disallowed_scheme() {
        let result = validate_url(
            "ftp://example.com",
            vec!["http".into(), "https".into()],
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_url_loopback_ip() {
        let result = validate_url(
            "http://127.0.0.1/admin",
            vec!["http".into()],
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_url_private_ip() {
        let result = validate_url(
            "http://192.168.1.1",
            vec!["http".into()],
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_url_invalid_parse() {
        let result = validate_url("not a url", vec!["https".into()]);
        assert!(result.is_err());
    }

    // ── validate_ports ──

    #[test]
    fn test_valid_single_port() {
        assert_eq!(validate_ports("80").unwrap(), "80");
    }

    #[test]
    fn test_valid_port_range() {
        assert_eq!(validate_ports("80-443").unwrap(), "80-443");
    }

    #[test]
    fn test_valid_port_list() {
        assert_eq!(
            validate_ports("80,443,8080").unwrap(),
            "80,443,8080"
        );
    }

    #[test]
    fn test_valid_top_ports() {
        assert_eq!(validate_ports("top-1000").unwrap(), "top-1000");
    }

    #[test]
    fn test_valid_mixed_ports() {
        assert_eq!(
            validate_ports("80,443-8080,9090").unwrap(),
            "80,443-8080,9090"
        );
    }

    #[test]
    fn test_invalid_ports() {
        assert!(validate_ports("abc").is_err());
    }

    #[test]
    fn test_invalid_ports_spaces() {
        assert!(validate_ports("80, 443").is_err());
    }

    // ── sanitize_argv ──

    #[test]
    fn test_safe_argv() {
        let argv = vec!["run".into(), "--rm".into(), "image".into()];
        assert_eq!(sanitize_argv(argv.clone()).unwrap(), argv);
    }

    #[test]
    fn test_privileged_flag() {
        let argv = vec!["run".into(), "--privileged".into(), "image".into()];
        assert!(sanitize_argv(argv).is_err());
    }

    #[test]
    fn test_volume_flag_with_equals() {
        let argv = vec!["run".into(), "--volume=/host:/container".into()];
        assert!(sanitize_argv(argv).is_err());
    }

    #[test]
    fn test_short_volume_flag() {
        let argv = vec!["run".into(), "-v".into(), "/host:/container".into()];
        assert!(sanitize_argv(argv).is_err());
    }

    #[test]
    fn test_cap_add_flag() {
        let argv = vec!["run".into(), "--cap-add=SYS_ADMIN".into()];
        assert!(sanitize_argv(argv).is_err());
    }

    #[test]
    fn test_network_flag() {
        let argv = vec!["run".into(), "--network=host".into()];
        assert!(sanitize_argv(argv).is_err());
    }

    #[test]
    fn test_security_opt_flag() {
        let argv = vec!["run".into(), "--security-opt=apparmor:unconfined".into()];
        assert!(sanitize_argv(argv).is_err());
    }

    // ── batch_validate_domains ──

    #[test]
    fn test_batch_mixed() {
        let domains = vec![
            "good.com".into(),
            "bad".into(),
            "Also-Good.org".into(),
            "-invalid.net".into(),
        ];
        let result = batch_validate_domains(domains);
        assert_eq!(result, vec!["good.com", "also-good.org"]);
    }

    #[test]
    fn test_batch_all_invalid() {
        let domains = vec!["bad".into(), "-nope".into()];
        let result = batch_validate_domains(domains);
        assert!(result.is_empty());
    }

    #[test]
    fn test_batch_empty() {
        let result = batch_validate_domains(vec![]);
        assert!(result.is_empty());
    }
}
