"""Anthropic tool-call schemas for the chat agent.

Each Pydantic model maps 1:1 to a function the LLM can invoke.
TOOL_SCHEMAS is the Anthropic-format list passed to the API on every call.
"""

from __future__ import annotations

from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Tool input models (validated before any dispatch)
# ---------------------------------------------------------------------------


class LoadScopeTool(BaseModel):
    """Load a scope manifest YAML file and create a new engagement."""

    scope_yaml: str = Field(description="Absolute or relative path to scope YAML file")


class RunReconTool(BaseModel):
    """Run subfinder + httpx subdomain/host discovery against a domain.
    The domain MUST be in the active scope manifest."""

    domain: str = Field(description="Bare domain to recon (e.g. example.com)")


class RunFullEngagementTool(BaseModel):
    """Run the full scan pipeline (recon → SAST → nuclei → ZAP → report).
    Requires an active scope manifest to be loaded first.
    Active scanning must be approved via the /approve-active-scan REPL command."""

    pass


class RunNucleiTool(BaseModel):
    """Run nuclei vulnerability scan against discovered URLs."""

    tags: list[str] = Field(default_factory=list, description="Nuclei template tags to include")
    severities: list[str] = Field(
        default=["medium", "high", "critical"],
        description="Severity levels to include",
    )


class ListFindingsTool(BaseModel):
    """List findings from the active or a specified engagement."""

    engagement_id: str | None = Field(
        default=None, description="Engagement ID (uses active if omitted)"
    )
    min_severity: str = Field(default="low", description="Minimum severity: info/low/medium/high/critical")


class QueryFindingsTool(BaseModel):
    """Search findings and CWE knowledge base with a natural language query."""

    query: str = Field(description="Natural language query about vulnerabilities or findings")
    top_k: int = Field(default=5, description="Number of results to return")


class ShowReportTool(BaseModel):
    """Display the Markdown report for the active engagement."""

    engagement_id: str | None = Field(
        default=None, description="Engagement ID (uses active if omitted)"
    )


class ShowScopeTool(BaseModel):
    """Show details of the currently loaded scope manifest."""


# ---------------------------------------------------------------------------
# Anthropic tool schemas
# ---------------------------------------------------------------------------

TOOL_SCHEMAS: list[dict] = [
    {
        "name": "load_scope",
        "description": (
            "Load a scope manifest YAML file and initialize a new engagement. "
            "Must be called before any scanning tools if no scope is loaded."
        ),
        "input_schema": LoadScopeTool.model_json_schema(),
    },
    {
        "name": "run_recon",
        "description": (
            "Run subdomain enumeration (subfinder) and HTTP probing (httpx) against a single domain. "
            "Domain must be listed in the active scope manifest. "
            "Returns count of discovered subdomains and live HTTP endpoints."
        ),
        "input_schema": RunReconTool.model_json_schema(),
    },
    {
        "name": "run_full_engagement",
        "description": (
            "Execute the complete scan pipeline: recon → SAST → nuclei → ZAP → report. "
            "This is the equivalent of 'bb-agent run scope.yaml'. "
            "Use when the user asks for a full scan or comprehensive assessment."
        ),
        "input_schema": RunFullEngagementTool.model_json_schema(),
    },
    {
        "name": "run_nuclei",
        "description": (
            "Run nuclei template scanner against previously discovered URLs. "
            "Requires recon to have been run first. "
            "Returns vulnerability findings."
        ),
        "input_schema": RunNucleiTool.model_json_schema(),
    },
    {
        "name": "list_findings",
        "description": (
            "List vulnerability findings from the active engagement. "
            "Optionally filter by minimum severity."
        ),
        "input_schema": ListFindingsTool.model_json_schema(),
    },
    {
        "name": "query_findings",
        "description": (
            "Search findings and the CWE knowledge base using a natural language query. "
            "Use for questions like 'what XSS findings do we have?' or 'explain CWE-79'."
        ),
        "input_schema": QueryFindingsTool.model_json_schema(),
    },
    {
        "name": "show_report",
        "description": "Display the Markdown security report for the active engagement.",
        "input_schema": ShowReportTool.model_json_schema(),
    },
    {
        "name": "show_scope",
        "description": "Show the currently loaded scope manifest (domains, allowed tools, scan mode).",
        "input_schema": ShowScopeTool.model_json_schema(),
    },
]

# Map tool name → input model for validation
TOOL_INPUT_MODELS: dict[str, type[BaseModel]] = {
    "load_scope": LoadScopeTool,
    "run_recon": RunReconTool,
    "run_full_engagement": RunFullEngagementTool,
    "run_nuclei": RunNucleiTool,
    "list_findings": ListFindingsTool,
    "query_findings": QueryFindingsTool,
    "show_report": ShowReportTool,
    "show_scope": ShowScopeTool,
}
