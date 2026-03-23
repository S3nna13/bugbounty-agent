# bugbounty-agent

Standalone **policy-gated** pipeline: recon → SAST/SCA → Nuclei → Markdown report, with SQLite evidence and LangGraph orchestration.

**Use only on authorized bug bounty, VDP, or lab targets.**

This repository is **not** part of Heavens Gate or any other monorepo.

## Install

```bash
pip install -e ".[dev]"
```

Requires Python 3.11+.

## CLI

```bash
bb-agent run BUGBOUNTY_AGENT/configs/scope.example.yaml --data-dir ./.bb_agent_data
```

Optional `--code-path` for Semgrep/Trivy against a local checkout.

## External tools

For full scans, install on `PATH`: `subfinder`, `httpx`, `nuclei`, `semgrep`, `trivy`. Or build [`BUGBOUNTY_AGENT/sandbox/Dockerfile`](BUGBOUNTY_AGENT/sandbox/Dockerfile).

## Package layout

Python package: `BUGBOUNTY_AGENT/` (see [BUGBOUNTY_AGENT/README.md](BUGBOUNTY_AGENT/README.md) for module map).

## Tests

```bash
pytest tests/unit -v
```

## License

MIT (or change in `pyproject.toml` to match your preference).
