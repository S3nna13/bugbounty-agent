# ADR 0002 — Third-party dependencies and telemetry

## Status

Accepted

## Context

The agent orchestrates external security binaries and depends on Python libraries (LangGraph, Pydantic, etc.). Some stacks emit optional usage telemetry (e.g. LangSmith). Users and programs need predictable behavior and transparency.

## Decision

1. **Dependencies**: Runtime libraries are listed in [DEPENDENCIES.md](../DEPENDENCIES.md) with SPDX-style license names. Pin versions in releases via `pyproject.toml` / lockfile when publishing artifacts.
2. **No bundled ML weights**: Hugging Face or other model weights are not shipped in this repository. Any future optional model integration must be documented in `DEPENDENCIES.md` and gated by explicit configuration.
3. **Telemetry off by default for local runs**: Document environment variables so optional tracing is not sent unintentionally:
   - `LANGCHAIN_TRACING_V2=false`
   - `LANGSMITH_TRACING=false`
   - `OTEL_SDK_DISABLED=true` (if OpenTelemetry is introduced later)

   Operators should set these when running in sensitive environments unless they intentionally use a tracing backend.

4. **License audit**: Regenerate third-party license output with `pip-licenses` (see [DEPENDENCIES.md](../DEPENDENCIES.md)) before major releases.

## Consequences

- CI does not need to phone home; behavior is reproducible with env vars unset or set as above.
- Adding new network clients or observability SDKs requires updating ADR/DEPENDENCIES when they affect privacy or compliance.
