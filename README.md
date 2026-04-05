# bugbounty-agent

Standalone **policy-gated** pipeline: recon → SAST/SCA/secrets (SARIF) → Nuclei → optional ZAP passive → Markdown report, with SQLite evidence and LangGraph orchestration. See [CHANGELOG.md](CHANGELOG.md) for v2.5.

**Use only on authorized bug bounty, VDP, or lab targets.**

- **Policy**: Every external tool invocation checks `allow_tools` and the kill-switch file. **Passive-safe** Nuclei defaults exclude intrusive-style tags and cap severities to `info` / `low` / `medium`. **`scan_mode: active_approved`** in the scope file requires an explicit CLI flag: `--approve-active-scan` (logged to the audit trail). See [BUGBOUNTY_AGENT/configs/scope.example.yaml](BUGBOUNTY_AGENT/configs/scope.example.yaml).
- **Third-party / telemetry**: [BUGBOUNTY_AGENT/docs/DEPENDENCIES.md](BUGBOUNTY_AGENT/docs/DEPENDENCIES.md) and [ADR 0002](BUGBOUNTY_AGENT/docs/adr/0002-third-party-and-telemetry.md).

This repository is **not** part of Heavens Gate or any other monorepo.

## Install

Requires Python 3.11+. **Install the package in editable mode in the same environment you use for `bb-agent`.** If you create a new venv and run `bb-agent` before installing, you will see `ModuleNotFoundError: No module named 'BUGBOUNTY_AGENT'`.

```bash
# Example with uv (recommended)
uv venv --python 3.11 .venv
uv pip install -e ".[dev]"
.venv/bin/bb-agent --help
```

```bash
# Or with pip
python3.11 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/bb-agent --help
```

**Without** `pip install -e` (e.g. only runtime deps are installed), the `bb-agent` script may fail with `ModuleNotFoundError`. From the **repository root**, use the module form instead (adds the current directory to the import path):

```bash
.venv/bin/python -m BUGBOUNTY_AGENT --help
.venv/bin/python -m BUGBOUNTY_AGENT run BUGBOUNTY_AGENT/configs/scope.example.yaml --data-dir ./.bb_agent_data
```

## CLI

```bash
bb-agent run BUGBOUNTY_AGENT/configs/scope.example.yaml --data-dir ./.bb_agent_data
```

Optional `--code-path` for Semgrep/Trivy against a local checkout. Use `--approve-active-scan` only when the scope file sets `scan_mode: active_approved` and the program authorizes that posture.

Engagements honor `max_engagement_runtime_seconds` in the scope file (best-effort wall-clock timeout around the run).

## External tools

For full scans, install on `PATH`: `subfinder`, `httpx`, `nuclei`, `semgrep`, `trivy`, `gitleaks`. Optional: OWASP ZAP (daemon) with `ZAP_PROXY` / `ZAP_API_KEY` for the dynamic phase. Or build [`BUGBOUNTY_AGENT/sandbox/Dockerfile`](BUGBOUNTY_AGENT/sandbox/Dockerfile).

## Package layout

Python package: `BUGBOUNTY_AGENT/` (see [BUGBOUNTY_AGENT/README.md](BUGBOUNTY_AGENT/README.md) for module map).

## Tests

From the repo root, install **dev** dependencies (e.g. `uv pip install pytest pytest-asyncio ...` or `uv pip install -e ".[dev]"`). **`pytest` does not require an editable install of this package** — `pyproject.toml` sets `pythonpath = ["."]`, and [`tests/conftest.py`](tests/conftest.py) prepends the repo root for IDEs or older runners that ignore that setting.

```bash
pytest tests/unit -v
```

## License

MIT (or change in `pyproject.toml` to match your preference).
