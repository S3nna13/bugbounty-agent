# Changelog

## 2.5.0

### Added

- **SARIF ingestion** ([`BUGBOUNTY_AGENT/ingest/sarif.py`](BUGBOUNTY_AGENT/ingest/sarif.py)): normalize Semgrep, Trivy, and Gitleaks SARIF into [`FindingRecord`](BUGBOUNTY_AGENT/evidence/models.py) with `raw.unified` metadata.
- **Trivy** now writes **`trivy.sarif`** (was JSON) for interchange consistency.
- **Gitleaks** adapter ([`tools/adapters/secrets.py`](BUGBOUNTY_AGENT/tools/adapters/secrets.py)) and integration in the SAST phase.
- **OWASP ZAP** passive spider + alerts via REST ([`tools/adapters/zap_scan.py`](BUGBOUNTY_AGENT/tools/adapters/zap_scan.py)); new **`dynamic`** graph node. Set `ZAP_PROXY` (e.g. `http://127.0.0.1:8080`) and `ZAP_API_KEY`.
- **Engagement profile** `web` | `api` on [`ScopeManifest`](BUGBOUNTY_AGENT/policy/schema.py); optional `openapi_url` / `openapi_path` (audit + reference). API profile adds **`api`** to Nuclei tags.
- **Registry** entries for `gitleaks`, `zap`; default `allow_tools` includes them.
- **Export helpers** ([`BUGBOUNTY_AGENT/export/sarif_bundle.py`](BUGBOUNTY_AGENT/export/sarif_bundle.py)) for DefectDojo-style SARIF handoff.
- **ML triage stub** ([`BUGBOUNTY_AGENT/ml/triage.py`](BUGBOUNTY_AGENT/ml/triage.py)) for future HF wiring; optional `[ml]` extra in `pyproject.toml`.
- **Lab harness** `run_detect_lab` ([`eval/harness.py`](BUGBOUNTY_AGENT/eval/harness.py)).
- **CI** workflow (GitHub Actions) running `pytest tests/unit`.

### Changed

- **Nuclei** findings include `raw.unified` for interchange alignment.
- Graph order: `validate → recon → sast → scan → dynamic → report`.

### Migration

- If you parsed **Trivy JSON** externally, switch consumers to **`trivy.sarif`** or SARIF parsers.
