# Third-party runtime dependencies

Direct Python dependencies (see `pyproject.toml`). License names are indicative; verify with your legal process before distribution.

| Package | Role | License (typical) |
|---------|------|-------------------|
| click | CLI | BSD-3-Clause |
| jinja2 | Report templating | BSD-3-Clause |
| langgraph | Orchestration DAG | MIT |
| pydantic | Scope manifest validation | MIT |
| pyyaml | Scope YAML parsing | MIT |

LangGraph pulls transitive dependencies (e.g. `langchain-core`, `langsmith`). For a full transitive list and license dump:

```bash
pip install -e ".[dev]"
pip install pip-licenses
pip-licenses --from=mixed --format=markdown
```

Optional **`[ml]`** extra (`transformers`, `torch`) for future HF triage — heavy; not required for CLI.

Optional external binaries (not Python packages): `subfinder`, `httpx`, `nuclei`, `semgrep`, `trivy`, `gitleaks`, and a running **OWASP ZAP** daemon for `zap` (set `ZAP_PROXY`, `ZAP_API_KEY`) — install separately; follow each project’s license.

## Telemetry

See [ADR 0002](adr/0002-third-party-and-telemetry.md). For local runs without LangSmith tracing, set:

- `LANGCHAIN_TRACING_V2=false`
- `LANGSMITH_TRACING=false`
