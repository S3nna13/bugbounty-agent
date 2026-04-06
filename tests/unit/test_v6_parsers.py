"""Tests for v6 tool finding parsers."""

import json
from pathlib import Path

from BUGBOUNTY_AGENT.orchestrator.parsers import (
    parse_commix_stdout,
    parse_corsy_json,
    parse_crlfuzz_txt,
    parse_ffuf_json,
    parse_nikto_json,
    parse_testssl_json,
)


def test_parse_corsy_json(tmp_path: Path) -> None:
    data = {
        "https://example.com": [
            {"type": "reflect_origin", "class": "high", "credentials": True}
        ]
    }
    (tmp_path / "corsy.json").write_text(json.dumps(data))
    findings = parse_corsy_json(tmp_path / "corsy.json", "eng-1")
    assert len(findings) == 1
    assert "CORS" in findings[0].title
    assert findings[0].cwe_ids == ["CWE-942"]
    assert findings[0].severity_guess == "medium"
    assert findings[0].raw["tool"] == "corsy"


def test_parse_corsy_json_multiple_urls(tmp_path: Path) -> None:
    data = {
        "https://a.com": [{"type": "reflect_origin", "class": "high", "credentials": True}],
        "https://b.com": [
            {"type": "prefix_match", "class": "medium", "credentials": False},
            {"type": "null_origin", "class": "low", "credentials": False},
        ],
    }
    (tmp_path / "corsy.json").write_text(json.dumps(data))
    findings = parse_corsy_json(tmp_path / "corsy.json", "eng-1")
    assert len(findings) == 3


def test_parse_ffuf_json(tmp_path: Path) -> None:
    data = {
        "results": [
            {"url": "https://example.com/admin", "status": 200, "length": 1234, "words": 100},
            {"url": "https://example.com/hidden", "status": 403, "length": 100, "words": 10},
            {"url": "https://example.com/notfound", "status": 404, "length": 0, "words": 0},
        ]
    }
    (tmp_path / "ffuf.json").write_text(json.dumps(data))
    findings = parse_ffuf_json(tmp_path / "ffuf.json", "eng-1")
    assert len(findings) == 2  # 200 and 403 match; 404 does not
    assert "admin" in findings[0].title
    assert findings[0].cwe_ids == ["CWE-538"]  # status 200
    assert findings[1].cwe_ids == []  # status 403


def test_parse_ffuf_json_empty_results(tmp_path: Path) -> None:
    data = {"results": []}
    (tmp_path / "ffuf.json").write_text(json.dumps(data))
    findings = parse_ffuf_json(tmp_path / "ffuf.json", "eng-1")
    assert findings == []


def test_parse_crlfuzz_txt(tmp_path: Path) -> None:
    (tmp_path / "crlfuzz.txt").write_text("https://example.com/vuln\nhttps://example.com/other\n")
    findings = parse_crlfuzz_txt(tmp_path / "crlfuzz.txt", "eng-1")
    assert len(findings) == 2
    assert all("CRLF" in f.title for f in findings)
    assert all(f.cwe_ids == ["CWE-93"] for f in findings)


def test_parse_crlfuzz_txt_skips_non_http(tmp_path: Path) -> None:
    (tmp_path / "crlfuzz.txt").write_text("https://example.com/ok\nnot-a-url\n\n")
    findings = parse_crlfuzz_txt(tmp_path / "crlfuzz.txt", "eng-1")
    assert len(findings) == 1


def test_parse_testssl_json_list_format(tmp_path: Path) -> None:
    data = [
        {"id": "BEAST", "severity": "LOW", "finding": "BEAST vulnerability detected"},
        {"id": "RC4", "severity": "MEDIUM", "finding": "RC4 ciphers offered"},
        {"id": "cert_valid", "severity": "OK", "finding": "Certificate is valid"},
    ]
    (tmp_path / "testssl.json").write_text(json.dumps(data))
    findings = parse_testssl_json(tmp_path / "testssl.json", "eng-1")
    assert len(findings) == 2  # OK is filtered out
    assert findings[0].title == "TLS Issue: BEAST"
    assert findings[0].severity_guess == "low"


def test_parse_testssl_json_scanresult_format(tmp_path: Path) -> None:
    data = {
        "scanResult": [
            {
                "vulnerabilities": [
                    {"id": "weak_cipher", "severity": "HIGH", "finding": "Weak cipher"},
                ]
            }
        ]
    }
    (tmp_path / "testssl.json").write_text(json.dumps(data))
    findings = parse_testssl_json(tmp_path / "testssl.json", "eng-1")
    assert len(findings) == 1
    assert findings[0].cwe_ids == ["CWE-326"]  # "weak" in id


def test_parse_nikto_json_dict_format(tmp_path: Path) -> None:
    data = {
        "vulnerabilities": [
            {"OSVDB": "3092", "msg": "GET /admin/: Directory indexing found"},
            {"OSVDB": "0", "msg": "Server leaks inodes via ETags"},
        ]
    }
    (tmp_path / "nikto.json").write_text(json.dumps(data))
    findings = parse_nikto_json(tmp_path / "nikto.json", "eng-1")
    assert len(findings) == 2
    assert "Nikto:" in findings[0].title
    assert findings[0].raw["osvdb"] == "3092"


def test_parse_nikto_json_list_format(tmp_path: Path) -> None:
    data = [
        {"vulnerabilities": [{"id": "1", "msg": "Issue one"}]},
        {"vulnerabilities": [{"id": "2", "msg": "Issue two"}]},
    ]
    (tmp_path / "nikto.json").write_text(json.dumps(data))
    findings = parse_nikto_json(tmp_path / "nikto.json", "eng-1")
    assert len(findings) == 2


def test_parse_commix_stdout_positive(tmp_path: Path) -> None:
    (tmp_path / "commix.stdout").write_text(
        "The parameter 'cmd' is injectable via os command injection"
    )
    findings = parse_commix_stdout(tmp_path / "commix.stdout", "eng-1")
    assert len(findings) == 1
    assert findings[0].severity_guess == "critical"
    assert findings[0].cwe_ids == ["CWE-78"]


def test_parse_commix_stdout_negative(tmp_path: Path) -> None:
    (tmp_path / "commix.stdout").write_text("No injection found")
    findings = parse_commix_stdout(tmp_path / "commix.stdout", "eng-1")
    assert len(findings) == 0


def test_parse_missing_file(tmp_path: Path) -> None:
    assert parse_corsy_json(tmp_path / "nope.json", "eng-1") == []
    assert parse_ffuf_json(tmp_path / "nope.json", "eng-1") == []
    assert parse_crlfuzz_txt(tmp_path / "nope.txt", "eng-1") == []
    assert parse_testssl_json(tmp_path / "nope.json", "eng-1") == []
    assert parse_nikto_json(tmp_path / "nope.json", "eng-1") == []
    assert parse_commix_stdout(tmp_path / "nope.txt", "eng-1") == []


def test_parse_invalid_json(tmp_path: Path) -> None:
    (tmp_path / "bad.json").write_text("not valid json {{{")
    assert parse_corsy_json(tmp_path / "bad.json", "eng-1") == []
    assert parse_ffuf_json(tmp_path / "bad.json", "eng-1") == []
    assert parse_testssl_json(tmp_path / "bad.json", "eng-1") == []
    assert parse_nikto_json(tmp_path / "bad.json", "eng-1") == []
