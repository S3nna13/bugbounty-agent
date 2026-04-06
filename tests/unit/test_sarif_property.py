"""Property-based tests for SARIF ingestion."""
from hypothesis import given, strategies as st
from BUGBOUNTY_AGENT.ingest.sarif import sarif_to_finding_records

minimal_sarif = {
    "version": "2.1.0",
    "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
    "runs": [],
}


@given(num_runs=st.integers(min_value=0, max_value=3))
def test_sarif_with_empty_runs_never_crashes(num_runs):
    """Empty runs should produce no findings, not crash."""
    sarif = {**minimal_sarif, "runs": [{"tool": {"driver": {"name": "test"}}, "results": []} for _ in range(num_runs)]}
    records = sarif_to_finding_records(sarif, engagement_id="eng-test", source_tool="test")
    assert isinstance(records, list)


def test_sarif_version_mismatch_raises():
    """Non-2.1.0 SARIF version must raise ValueError."""
    import pytest
    bad = {**minimal_sarif, "version": "1.0.0"}
    with pytest.raises(ValueError, match="Unsupported SARIF version"):
        sarif_to_finding_records(bad, engagement_id="eng-test", source_tool="test")
