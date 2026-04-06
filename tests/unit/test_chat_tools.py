"""Tests for chat tool schemas and Pydantic input models."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from BUGBOUNTY_AGENT.chat.tools import (
    TOOL_INPUT_MODELS,
    TOOL_SCHEMAS,
    LoadScopeTool,
    ListFindingsTool,
    QueryFindingsTool,
    RunFullEngagementTool,
    RunNucleiTool,
    RunReconTool,
    ShowReportTool,
    ShowScopeTool,
)


def test_tool_schemas_is_list() -> None:
    assert isinstance(TOOL_SCHEMAS, list)
    assert len(TOOL_SCHEMAS) > 0


def test_all_schemas_have_required_fields() -> None:
    for schema in TOOL_SCHEMAS:
        assert "name" in schema, f"Schema missing 'name': {schema}"
        assert "description" in schema, f"Schema missing 'description': {schema}"
        assert "input_schema" in schema, f"Schema missing 'input_schema': {schema}"


def test_tool_input_models_covers_all_schemas() -> None:
    schema_names = {s["name"] for s in TOOL_SCHEMAS}
    model_names = set(TOOL_INPUT_MODELS.keys())
    assert schema_names == model_names


def test_load_scope_validates() -> None:
    tool = LoadScopeTool(scope_yaml="/path/to/scope.yaml")
    assert tool.scope_yaml == "/path/to/scope.yaml"


def test_run_recon_requires_domain() -> None:
    with pytest.raises(ValidationError):
        RunReconTool()  # type: ignore[call-arg]


def test_run_recon_with_domain() -> None:
    tool = RunReconTool(domain="example.com")
    assert tool.domain == "example.com"


def test_run_nuclei_defaults() -> None:
    tool = RunNucleiTool()
    assert tool.tags == []
    assert "medium" in tool.severities
    assert "high" in tool.severities
    assert "critical" in tool.severities


def test_run_nuclei_custom() -> None:
    tool = RunNucleiTool(tags=["xss", "sqli"], severities=["high", "critical"])
    assert tool.tags == ["xss", "sqli"]
    assert tool.severities == ["high", "critical"]


def test_run_full_engagement_defaults() -> None:
    tool = RunFullEngagementTool()
    # approve_active_scan was removed from the LLM tool model
    # It is now gated at the REPL level via /approve-active-scan command
    assert not hasattr(tool, "approve_active_scan")


def test_list_findings_defaults() -> None:
    tool = ListFindingsTool()
    # H18: engagement_id field was removed to prevent cross-engagement access
    assert "engagement_id" not in ListFindingsTool.model_fields
    assert tool.min_severity == "low"


def test_query_findings_requires_query() -> None:
    with pytest.raises(ValidationError):
        QueryFindingsTool()  # type: ignore[call-arg]


def test_query_findings_validates() -> None:
    tool = QueryFindingsTool(query="show me XSS findings", top_k=3)
    assert tool.query == "show me XSS findings"
    assert tool.top_k == 3


def test_show_report_no_required_fields() -> None:
    tool = ShowReportTool()
    assert tool.engagement_id is None


def test_show_scope_no_required_fields() -> None:
    ShowScopeTool()


def test_tool_schemas_are_valid_json_schema() -> None:
    """Each input_schema must be a valid JSON Schema object."""
    for schema in TOOL_SCHEMAS:
        input_schema = schema["input_schema"]
        assert isinstance(input_schema, dict)
        assert "type" in input_schema or "properties" in input_schema
