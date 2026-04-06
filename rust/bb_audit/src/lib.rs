use hmac::{Hmac, Mac};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use tempfile::NamedTempFile;

type HmacSha256 = Hmac<Sha256>;

/// A single audit log record in the JSONL file.
#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct AuditRecord {
    timestamp: f64,
    event_type: String,
    data: serde_json::Value,
    prev_hash: String,
    record_hash: String,
}

/// Compute the SHA-256 hex digest of the canonical record fields (excluding record_hash).
fn compute_record_hash(
    timestamp: f64,
    event_type: &str,
    data: &serde_json::Value,
    prev_hash: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(format!("{timestamp}"));
    hasher.update(event_type);
    hasher.update(serde_json::to_string(data).unwrap_or_default());
    hasher.update(prev_hash);
    format!("{:x}", hasher.finalize())
}

/// Read all existing records from the audit log file.
fn read_records(path: &Path) -> Result<Vec<AuditRecord>, String> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let file =
        fs::File::open(path).map_err(|e| format!("failed to open audit log: {e}"))?;
    let reader = BufReader::new(file);
    let mut records = Vec::new();
    for (i, line) in reader.lines().enumerate() {
        let line = line.map_err(|e| format!("failed to read line {}: {e}", i + 1))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let record: AuditRecord = serde_json::from_str(trimmed)
            .map_err(|e| format!("failed to parse record at line {}: {e}", i + 1))?;
        records.push(record);
    }
    Ok(records)
}

/// Append a record to the tamper-evident audit log.
///
/// Reads the last record hash, computes a new record with chained hashing,
/// writes via tempfile for atomic replacement.
/// Returns the hex record_hash of the new record.
#[pyfunction]
fn append_record(path: &str, event_type: &str, data_json: &str) -> PyResult<String> {
    let log_path = Path::new(path);
    let data: serde_json::Value = serde_json::from_str(data_json)
        .map_err(|e| PyValueError::new_err(format!("invalid JSON data: {e}")))?;

    // Read existing records to get the previous hash.
    let existing = read_records(log_path)
        .map_err(PyValueError::new_err)?;
    let prev_hash = existing
        .last()
        .map(|r| r.record_hash.clone())
        .unwrap_or_else(|| "0".repeat(64));

    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();

    let record_hash = compute_record_hash(timestamp, event_type, &data, &prev_hash);

    let record = AuditRecord {
        timestamp,
        event_type: event_type.to_string(),
        data,
        prev_hash,
        record_hash: record_hash.clone(),
    };

    let record_line = serde_json::to_string(&record)
        .map_err(|e| PyValueError::new_err(format!("failed to serialize record: {e}")))?;

    // Atomic write: copy existing content + new line to a tempfile, then rename.
    let parent = log_path.parent().unwrap_or(Path::new("."));
    let mut tmp = NamedTempFile::new_in(parent)
        .map_err(|e| PyValueError::new_err(format!("failed to create tempfile: {e}")))?;

    // Copy existing file content if present.
    if log_path.exists() {
        let existing_content = fs::read(log_path)
            .map_err(|e| PyValueError::new_err(format!("failed to read existing log: {e}")))?;
        tmp.write_all(&existing_content)
            .map_err(|e| PyValueError::new_err(format!("failed to write tempfile: {e}")))?;
    }

    // Append new record.
    writeln!(tmp, "{record_line}")
        .map_err(|e| PyValueError::new_err(format!("failed to write record: {e}")))?;

    tmp.persist(log_path)
        .map_err(|e| PyValueError::new_err(format!("failed to persist tempfile: {e}")))?;

    Ok(record_hash)
}

/// Verify the integrity of the audit log chain.
///
/// Returns (valid, errors) where valid is true if the chain is intact
/// and errors is a list of human-readable error strings.
#[pyfunction]
fn verify_chain(path: &str) -> PyResult<(bool, Vec<String>)> {
    let log_path = Path::new(path);
    let records = read_records(log_path)
        .map_err(PyValueError::new_err)?;

    let mut errors = Vec::new();
    let genesis_hash = "0".repeat(64);

    for (i, record) in records.iter().enumerate() {
        // Verify record_hash matches recomputed hash.
        let expected_hash = compute_record_hash(
            record.timestamp,
            &record.event_type,
            &record.data,
            &record.prev_hash,
        );
        if record.record_hash != expected_hash {
            errors.push(format!(
                "record {}: record_hash mismatch (expected {expected_hash}, got {})",
                i, record.record_hash
            ));
        }

        // Verify prev_hash linkage.
        let expected_prev = if i == 0 {
            &genesis_hash
        } else {
            &records[i - 1].record_hash
        };
        if record.prev_hash != *expected_prev {
            errors.push(format!(
                "record {}: prev_hash mismatch (expected {expected_prev}, got {})",
                i, record.prev_hash
            ));
        }
    }

    let valid = errors.is_empty();
    Ok((valid, errors))
}

/// Compute HMAC-SHA256 of a message with the given key.
/// Returns the raw bytes of the MAC.
#[pyfunction]
fn hmac_sign<'py>(
    py: Python<'py>,
    key: &[u8],
    message: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|e| PyValueError::new_err(format!("invalid HMAC key: {e}")))?;
    mac.update(message);
    let result = mac.finalize().into_bytes();
    Ok(PyBytes::new(py, &result))
}

/// Verify an HMAC-SHA256 signature (constant-time comparison).
/// Returns true if the signature is valid.
#[pyfunction]
fn hmac_verify(key: &[u8], message: &[u8], signature: &[u8]) -> PyResult<bool> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|e| PyValueError::new_err(format!("invalid HMAC key: {e}")))?;
    mac.update(message);
    Ok(mac.verify_slice(signature).is_ok())
}

#[pymodule]
fn bb_audit(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(append_record, m)?)?;
    m.add_function(wrap_pyfunction!(verify_chain, m)?)?;
    m.add_function(wrap_pyfunction!(hmac_sign, m)?)?;
    m.add_function(wrap_pyfunction!(hmac_verify, m)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    // ── compute_record_hash ──

    #[test]
    fn test_record_hash_deterministic() {
        let data = serde_json::json!({"key": "value"});
        let h1 = compute_record_hash(1234.5, "test", &data, "abc");
        let h2 = compute_record_hash(1234.5, "test", &data, "abc");
        assert_eq!(h1, h2);
    }

    #[test]
    fn test_record_hash_changes_with_input() {
        let data = serde_json::json!({"key": "value"});
        let h1 = compute_record_hash(1234.5, "test", &data, "abc");
        let h2 = compute_record_hash(1234.5, "other", &data, "abc");
        assert_ne!(h1, h2);
    }

    // ── append_record + verify_chain ──

    #[test]
    fn test_append_and_verify_single() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let path_str = path.to_str().unwrap();

        let hash = append_record(path_str, "scan_start", r#"{"target":"example.com"}"#)
            .unwrap();
        assert_eq!(hash.len(), 64); // SHA-256 hex

        let (valid, errors) = verify_chain(path_str).unwrap();
        assert!(valid, "chain should be valid: {:?}", errors);
        assert!(errors.is_empty());
    }

    #[test]
    fn test_append_and_verify_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let path_str = path.to_str().unwrap();

        append_record(path_str, "event_a", r#"{"a":1}"#).unwrap();
        append_record(path_str, "event_b", r#"{"b":2}"#).unwrap();
        append_record(path_str, "event_c", r#"{"c":3}"#).unwrap();

        let (valid, errors) = verify_chain(path_str).unwrap();
        assert!(valid, "chain should be valid: {:?}", errors);
    }

    #[test]
    fn test_verify_tampered_record() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let path_str = path.to_str().unwrap();

        append_record(path_str, "event_a", r#"{"a":1}"#).unwrap();
        append_record(path_str, "event_b", r#"{"b":2}"#).unwrap();

        // Tamper with the file: change a character in the first record's data.
        let content = fs::read_to_string(&path).unwrap();
        let tampered = content.replacen(r#""a":1"#, r#""a":999"#, 1);
        fs::write(&path, tampered).unwrap();

        let (valid, errors) = verify_chain(path_str).unwrap();
        assert!(!valid);
        assert!(!errors.is_empty());
    }

    #[test]
    fn test_verify_empty_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let path_str = path.to_str().unwrap();

        // File doesn't exist yet.
        let (valid, errors) = verify_chain(path_str).unwrap();
        assert!(valid);
        assert!(errors.is_empty());
    }

    #[test]
    fn test_append_invalid_json() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let path_str = path.to_str().unwrap();

        let result = append_record(path_str, "test", "not json");
        assert!(result.is_err());
    }

    // ── HMAC ──

    #[test]
    fn test_hmac_sign_and_verify() {
        let key = b"secret-key";
        let message = b"hello world";

        // Compute HMAC directly (without Python runtime).
        let mut mac = HmacSha256::new_from_slice(key).unwrap();
        mac.update(message);
        let signature = mac.finalize().into_bytes();

        // Verify with the same key.
        let mut mac2 = HmacSha256::new_from_slice(key).unwrap();
        mac2.update(message);
        assert!(mac2.verify_slice(&signature).is_ok());
    }

    #[test]
    fn test_hmac_wrong_key() {
        let key = b"secret-key";
        let wrong_key = b"wrong-key";
        let message = b"hello world";

        let mut mac = HmacSha256::new_from_slice(key).unwrap();
        mac.update(message);
        let signature = mac.finalize().into_bytes();

        let mut mac2 = HmacSha256::new_from_slice(wrong_key).unwrap();
        mac2.update(message);
        assert!(mac2.verify_slice(&signature).is_err());
    }

    #[test]
    fn test_hmac_wrong_message() {
        let key = b"secret-key";
        let message = b"hello world";
        let other = b"other message";

        let mut mac = HmacSha256::new_from_slice(key).unwrap();
        mac.update(message);
        let signature = mac.finalize().into_bytes();

        let mut mac2 = HmacSha256::new_from_slice(key).unwrap();
        mac2.update(other);
        assert!(mac2.verify_slice(&signature).is_err());
    }

    // ── read_records ──

    #[test]
    fn test_read_records_with_blank_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");

        // Write a valid record then a blank line.
        let data = serde_json::json!({"x": 1});
        let prev_hash = "0".repeat(64);
        let record_hash = compute_record_hash(1.0, "test", &data, &prev_hash);
        let record = AuditRecord {
            timestamp: 1.0,
            event_type: "test".into(),
            data,
            prev_hash,
            record_hash,
        };
        let mut f = fs::File::create(&path).unwrap();
        writeln!(f, "{}", serde_json::to_string(&record).unwrap()).unwrap();
        writeln!(f).unwrap(); // blank line

        let records = read_records(&path).unwrap();
        assert_eq!(records.len(), 1);
    }
}
