"""Tool registry — names, capability tags, and JSON-schema-shaped summaries."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class ToolSpec:
    name: str
    capabilities: frozenset[str]  # network, disk, destructive
    description: str


from BUGBOUNTY_AGENT.tools.tool_defs import get_registry

REGISTRY: dict[str, ToolSpec] = get_registry()


def tool_summary() -> dict[str, Any]:
    return {
        name: {
            "capabilities": sorted(spec.capabilities),
            "description": spec.description,
        }
        for name, spec in REGISTRY.items()
    }
