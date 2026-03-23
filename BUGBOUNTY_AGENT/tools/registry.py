"""Tool registry — names, capability tags, and JSON-schema-shaped summaries."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class ToolSpec:
    name: str
    capabilities: frozenset[str]  # network, disk, destructive
    description: str


REGISTRY: dict[str, ToolSpec] = {
    "subfinder": ToolSpec(
        "subfinder",
        frozenset({"network"}),
        "Passive subdomain enumeration",
    ),
    "httpx": ToolSpec(
        "httpx",
        frozenset({"network"}),
        "HTTP probing and tech detection",
    ),
    "katana": ToolSpec(
        "katana",
        frozenset({"network"}),
        "Web crawling",
    ),
    "nuclei": ToolSpec(
        "nuclei",
        frozenset({"network"}),
        "Template-based vulnerability scanning",
    ),
    "semgrep": ToolSpec(
        "semgrep",
        frozenset({"disk"}),
        "Static analysis (SAST)",
    ),
    "trivy": ToolSpec(
        "trivy",
        frozenset({"disk"}),
        "SCA / misconfiguration scanning",
    ),
}


def tool_summary() -> dict[str, Any]:
    return {
        name: {
            "capabilities": sorted(spec.capabilities),
            "description": spec.description,
        }
        for name, spec in REGISTRY.items()
    }
