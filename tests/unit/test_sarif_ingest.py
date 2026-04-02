"""SARIF ingestion."""

from pathlib import Path

from BUGBOUNTY_AGENT.ingest.sarif import parse_sarif_file, sarif_to_finding_records


def test_parse_fixture_sarif(tmp_path: Path):
    root = Path(__file__).resolve().parent.parent / "fixtures" / "minimal.sarif"
    data = parse_sarif_file(root)
    findings = sarif_to_finding_records(data, "e1", source_tool="fixture")
    assert len(findings) == 1
    f = findings[0]
    assert "Fixture" in f.title or "fixture" in f.title.lower()
    assert "CWE-79" in f.cwe_ids
    assert f.raw.get("unified", {}).get("interchange") == "sarif"
