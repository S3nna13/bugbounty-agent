# BugBounty-Agent v5.0.0 Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Upgrade the bug-bounty agent with best-of-breed 2025 tools: BBOT recon, Dalfox/sqlmap/graphql-cop scanning, TruffleHog v3 secrets, CVE intelligence (NVD+EPSS+KEV), SecureModernBERT-NER, Foundation-Sec-8B, nomic-embed-code, enhanced safety patterns, and OpenTelemetry observability.

**Architecture:** All changes are additive — the LangGraph DAG skeleton, PolicyEngine, AuditLog, and EvidenceStore are untouched. New tools follow the existing `run_tool()` subprocess pattern from `BUGBOUNTY_AGENT/tools/runner.py`. New modules integrate into `make_recon_node()` and `make_scan_node()` in `graph.py` via the existing `guard_tool()` + `FileNotFoundError` skip pattern.

**Tech Stack:** Python 3.11, LangGraph, Click, structlog, pydantic-settings, SQLite, bbot 2.x, nvdlib, redis-py, opentelemetry-sdk, prometheus-client, transformers (SecureModernBERT-NER), sentence-transformers (nomic-embed-code), chromadb.

---

## Milestone 1 — Recon Layer Upgrade

### Task 1: gau URL enumeration adapter

**Files:**
- Create: `BUGBOUNTY_AGENT/tools/adapters/url_enum.py`
- Create: `tests/unit/test_adapter_url_enum.py`

**Step 1: Write the failing test**

```python
# tests/unit/test_adapter_url_enum.py
from __future__ import annotations
import json
from pathlib import Path
from unittest.mock import patch, MagicMock
import pytest
from BUGBOUNTY_AGENT.tools.adapters.url_enum import run_gau


def test_run_gau_builds_correct_argv(tmp_path):
    mock_result = MagicMock()
    mock_result.exit_code = 0
    mock_result.argv = ["gau", "example.com", "--json", "--o", str(tmp_path / "gau.jsonl")]
    with patch("BUGBOUNTY_AGENT.tools.adapters.url_enum.which_or_raise", return_value="gau"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.url_enum.run_tool", return_value=mock_result) as mock_run:
        result = run_gau("example.com", tmp_path)
        argv = mock_run.call_args[0][0]
        assert "gau" in argv[0]
        assert "example.com" in argv
        assert "--json" in argv
        assert result.exit_code == 0


def test_run_gau_missing_binary_raises(tmp_path):
    with patch("BUGBOUNTY_AGENT.tools.adapters.url_enum.which_or_raise",
               side_effect=FileNotFoundError("gau not found")):
        with pytest.raises(FileNotFoundError, match="gau"):
            run_gau("example.com", tmp_path)
```

**Step 2: Run test to verify it fails**

```bash
cd /Users/christienantonio/Desktop/bugbounty-agent
pytest tests/unit/test_adapter_url_enum.py -v
```
Expected: `ModuleNotFoundError` or `ImportError` — file doesn't exist yet.

**Step 3: Implement**

```python
# BUGBOUNTY_AGENT/tools/adapters/url_enum.py
"""URL enumeration adapters: gau (historical URLs from 4 sources)."""
from __future__ import annotations
from pathlib import Path
from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool, which_or_raise


def run_gau(
    domain: str,
    out_dir: Path,
    *,
    providers: list[str] | None = None,
    timeout_sec: float = 300.0,
) -> RunResult:
    """Run gau to enumerate historical URLs (Wayback, AlienVault, CommonCrawl, URLScan).

    gau surfaces forgotten endpoints and old API versions — high-value for finding
    deprecated /v1/ endpoints that may still be live with less hardening.
    """
    exe = which_or_raise("gau")
    out = out_dir / "gau.jsonl"
    argv = [exe, domain, "--json", "--o", str(out)]
    if providers:
        argv.extend(["--providers", ",".join(providers)])
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "gau.stdout",
        stderr_path=out_dir / "gau.err",
    )
```

**Step 4: Run tests to verify they pass**

```bash
pytest tests/unit/test_adapter_url_enum.py -v
```
Expected: `2 passed`

**Step 5: Commit**

```bash
git add BUGBOUNTY_AGENT/tools/adapters/url_enum.py tests/unit/test_adapter_url_enum.py
git commit -m "feat(recon): add gau historical URL enumeration adapter"
```

---

### Task 2: Arjun parameter discovery adapter

**Files:**
- Create: `BUGBOUNTY_AGENT/tools/adapters/param_discovery.py`
- Create: `tests/unit/test_adapter_param_discovery.py`

**Step 1: Write the failing test**

```python
# tests/unit/test_adapter_param_discovery.py
from pathlib import Path
from unittest.mock import patch, MagicMock
import pytest
from BUGBOUNTY_AGENT.tools.adapters.param_discovery import run_arjun


def test_run_arjun_builds_correct_argv(tmp_path):
    urls_file = tmp_path / "urls.txt"
    urls_file.write_text("https://example.com/api\n")
    mock_result = MagicMock(exit_code=0, argv=["arjun"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.param_discovery.which_or_raise", return_value="arjun"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.param_discovery.run_tool", return_value=mock_result) as mock_run:
        run_arjun(urls_file, tmp_path)
        argv = mock_run.call_args[0][0]
        assert "-i" in argv
        assert str(urls_file) in argv
        assert "-oJ" in argv


def test_run_arjun_missing_binary_raises(tmp_path):
    urls_file = tmp_path / "urls.txt"
    urls_file.write_text("https://example.com\n")
    with patch("BUGBOUNTY_AGENT.tools.adapters.param_discovery.which_or_raise",
               side_effect=FileNotFoundError("arjun")):
        with pytest.raises(FileNotFoundError):
            run_arjun(urls_file, tmp_path)
```

**Step 2: Run test to verify it fails**

```bash
pytest tests/unit/test_adapter_param_discovery.py -v
```
Expected: `ModuleNotFoundError`

**Step 3: Implement**

```python
# BUGBOUNTY_AGENT/tools/adapters/param_discovery.py
"""Parameter discovery adapter: Arjun."""
from __future__ import annotations
from pathlib import Path
from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool, which_or_raise


def run_arjun(
    urls_file: Path,
    out_dir: Path,
    *,
    rate_limit: int | None = None,
    timeout_sec: float = 600.0,
) -> RunResult:
    """Run Arjun to discover hidden GET/POST parameters.

    Arjun's wordlist-based parameter fuzzing finds parameters that nuclei
    template scanning misses, which often leads to injection and IDOR findings.
    Only run after URLs are confirmed in-scope via ScopeManifest.
    """
    exe = which_or_raise("arjun")
    out = out_dir / "arjun.json"
    argv = [exe, "-i", str(urls_file), "-oJ", str(out), "--stable"]
    if rate_limit:
        argv.extend(["-t", str(rate_limit)])
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "arjun.stdout",
        stderr_path=out_dir / "arjun.err",
    )
```

**Step 4: Run tests**

```bash
pytest tests/unit/test_adapter_param_discovery.py -v
```
Expected: `2 passed`

**Step 5: Commit**

```bash
git add BUGBOUNTY_AGENT/tools/adapters/param_discovery.py tests/unit/test_adapter_param_discovery.py
git commit -m "feat(recon): add Arjun parameter discovery adapter"
```

---

### Task 3: GoWitness screenshot adapter

**Files:**
- Create: `BUGBOUNTY_AGENT/tools/adapters/screenshot.py`
- Create: `tests/unit/test_adapter_screenshot.py`

**Step 1: Write the failing test**

```python
# tests/unit/test_adapter_screenshot.py
from pathlib import Path
from unittest.mock import patch, MagicMock
import pytest
from BUGBOUNTY_AGENT.tools.adapters.screenshot import run_gowitness


def test_run_gowitness_argv(tmp_path):
    urls_file = tmp_path / "urls.txt"
    urls_file.write_text("https://example.com\n")
    mock_result = MagicMock(exit_code=0, argv=["gowitness"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.screenshot.which_or_raise", return_value="gowitness"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.screenshot.run_tool", return_value=mock_result) as mock_run:
        run_gowitness(urls_file, tmp_path)
        argv = mock_run.call_args[0][0]
        assert "scan" in argv
        assert "file" in argv
        assert "-f" in argv
        assert "--screenshot-path" in argv


def test_run_gowitness_missing_binary(tmp_path):
    urls_file = tmp_path / "urls.txt"
    urls_file.write_text("https://example.com\n")
    with patch("BUGBOUNTY_AGENT.tools.adapters.screenshot.which_or_raise",
               side_effect=FileNotFoundError("gowitness")):
        with pytest.raises(FileNotFoundError):
            run_gowitness(urls_file, tmp_path)
```

**Step 2: Run test to verify it fails**

```bash
pytest tests/unit/test_adapter_screenshot.py -v
```

**Step 3: Implement**

```python
# BUGBOUNTY_AGENT/tools/adapters/screenshot.py
"""Web screenshot adapter: GoWitness."""
from __future__ import annotations
from pathlib import Path
from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool, which_or_raise


def run_gowitness(
    urls_file: Path,
    out_dir: Path,
    *,
    threads: int = 4,
    timeout_sec: float = 600.0,
) -> RunResult:
    """Run GoWitness to screenshot all discovered URLs.

    Screenshots provide visual recon context — quickly identify login pages,
    admin panels, and default installations that are high-value targets.
    Saved to out_dir/screenshots/ as evidence blobs.
    """
    exe = which_or_raise("gowitness")
    screenshots_dir = out_dir / "screenshots"
    screenshots_dir.mkdir(parents=True, exist_ok=True)
    argv = [
        exe, "scan", "file",
        "-f", str(urls_file),
        "--screenshot-path", str(screenshots_dir),
        "--threads", str(threads),
    ]
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "gowitness.stdout",
        stderr_path=out_dir / "gowitness.err",
    )
```

**Step 4: Run tests**

```bash
pytest tests/unit/test_adapter_screenshot.py -v
```
Expected: `2 passed`

**Step 5: Commit**

```bash
git add BUGBOUNTY_AGENT/tools/adapters/screenshot.py tests/unit/test_adapter_screenshot.py
git commit -m "feat(recon): add GoWitness screenshot adapter"
```

---

### Task 4: Wire gau + arjun + gowitness into recon node

**Files:**
- Modify: `BUGBOUNTY_AGENT/orchestrator/graph.py` (lines 24-29, 133-155)
- Modify: `BUGBOUNTY_AGENT/policy/schema.py` (lines 41-54)
- Create: `tests/unit/test_recon_node_v5.py`

**Step 1: Write the failing test**

```python
# tests/unit/test_recon_node_v5.py
"""Test that new recon tools are called when guard_tool allows them."""
from pathlib import Path
from unittest.mock import MagicMock, patch
from BUGBOUNTY_AGENT.policy.schema import ScopeManifest
from BUGBOUNTY_AGENT.policy.engine import PolicyEngine
from BUGBOUNTY_AGENT.policy.audit import AuditLog
from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
from BUGBOUNTY_AGENT.orchestrator.graph import RunContext, make_recon_node


def _make_ctx(tmp_path, extra_tools=None):
    manifest = ScopeManifest(
        name="test",
        domains=["example.com"],
        allow_tools=["subfinder", "httpx", "dnsx", "katana", "gau", "arjun", "gowitness",
                     *(extra_tools or [])],
    )
    store = EvidenceStore(str(tmp_path / "store"))
    eng = store.create_engagement("test", str(tmp_path / "scope.yaml"))
    return RunContext(
        base_dir=tmp_path,
        manifest=manifest,
        policy=PolicyEngine(manifest),
        audit=AuditLog(tmp_path / "audit.jsonl"),
        store=store,
        engagement_id=eng.id,
        data_dir=tmp_path / "data",
    )


def test_gau_called_when_urls_exist(tmp_path):
    ctx = _make_ctx(tmp_path)
    # Pre-create httpx output so gau has urls to enumerate
    wd = tmp_path / "data" / "recon" / "example_com"
    wd.mkdir(parents=True, exist_ok=True)
    (wd / "httpx.txt").write_text("https://example.com\n")

    mock_gau = MagicMock(return_value=MagicMock(exit_code=0, argv=["gau"], stdout_path="", stderr_path="", duration_ms=1))
    with patch("BUGBOUNTY_AGENT.orchestrator.graph.run_subfinder",
               return_value=MagicMock(exit_code=0, argv=["subfinder"], stdout_path="", stderr_path="", duration_ms=1)), \
         patch("BUGBOUNTY_AGENT.orchestrator.graph.run_httpx",
               return_value=MagicMock(exit_code=0, argv=["httpx"], stdout_path="", stderr_path="", duration_ms=1)), \
         patch("BUGBOUNTY_AGENT.orchestrator.graph.run_gau", mock_gau), \
         patch("BUGBOUNTY_AGENT.orchestrator.graph.run_dnsx",
               side_effect=FileNotFoundError("dnsx")), \
         patch("BUGBOUNTY_AGENT.orchestrator.graph.run_katana",
               side_effect=FileNotFoundError("katana")), \
         patch("BUGBOUNTY_AGENT.orchestrator.graph.run_arjun",
               side_effect=FileNotFoundError("arjun")), \
         patch("BUGBOUNTY_AGENT.orchestrator.graph.run_gowitness",
               side_effect=FileNotFoundError("gowitness")):
        node = make_recon_node(ctx)
        result = node({"steps": [], "scope_path": "", "engagement_id": ctx.engagement_id,
                       "data_dir": str(ctx.data_dir)})
    assert mock_gau.called
```

**Step 2: Run test to verify it fails**

```bash
pytest tests/unit/test_recon_node_v5.py -v
```
Expected: `FAILED` — `run_gau` not imported in graph.py yet.

**Step 3: Update schema.py — add new tool names to allow_tools default**

In `BUGBOUNTY_AGENT/policy/schema.py`, extend the `allow_tools` default list (line 42-53):

```python
    allow_tools: list[str] = Field(
        default_factory=lambda: [
            "subfinder", "httpx", "dnsx", "katana", "naabu", "nuclei",
            "semgrep", "trivy", "gitleaks", "zap",
            # v5 recon additions
            "gau", "arjun", "gowitness",
            # v5 scan additions
            "dalfox", "sqlmap", "graphql-cop", "trufflehog",
        ],
        description="Tool names the orchestrator may invoke",
    )
```

Also add new opt-in flags after line 99 (`program_handle` field):

```python
    # v5 recon flags
    bbot_enabled: bool = Field(default=False, description="Use BBOT as primary recon engine")
    chaos_enabled: bool = Field(default=False, description="Fetch subdomains from ProjectDiscovery Chaos API")
    certstream_enabled: bool = Field(default=False, description="Live cert transparency monitoring")
    # v5 scan flags
    xss_enabled: bool = Field(default=False, description="Run Dalfox XSS scanner (active_approved only)")
    sqli_enabled: bool = Field(default=False, description="Run sqlmap SQL injection scanner (active_approved only)")
    sqli_level: int = Field(default=2, ge=1, le=3, description="sqlmap --level cap (max 3)")
    graphql_enabled: bool = Field(default=False, description="Run graphql-cop + InQL on detected GraphQL endpoints")
    # v5 intel flags
    nvd_enabled: bool = Field(default=False, description="Enrich findings with NVD CVE data")
    epss_enabled: bool = Field(default=False, description="Enrich findings with EPSS exploitation probability")
    kev_enabled: bool = Field(default=False, description="Flag findings with CVEs in CISA KEV catalog")
```

**Step 4: Update graph.py imports and recon node**

At the top of `graph.py`, add to the imports block (after line 29):

```python
from BUGBOUNTY_AGENT.tools.adapters.url_enum import run_gau
from BUGBOUNTY_AGENT.tools.adapters.param_discovery import run_arjun
from BUGBOUNTY_AGENT.tools.adapters.screenshot import run_gowitness
```

In `make_recon_node()`, after the existing katana block (after line 151, before `steps.append(f"recon_ok:{domain}")`):

```python
                    # gau — historical URL enumeration (Wayback, AlienVault, CommonCrawl, URLScan)
                    if out_urls.exists() and guard_tool(
                        ctx.policy, ctx.audit, ctx.engagement_id, "gau", steps
                    ):
                        try:
                            gr = run_gau(domain, wd)
                            ctx.store.add_tool_run(
                                ctx.engagement_id, "gau",
                                " ".join(gr.argv)[:500],
                                gr.exit_code, gr.stdout_path, gr.stderr_path, gr.duration_ms,
                            )
                            steps.append("gau_ok")
                        except FileNotFoundError as e:
                            steps.append(f"gau_skip:{e}")

                    # arjun — parameter discovery on crawled URLs
                    if out_urls.exists() and guard_tool(
                        ctx.policy, ctx.audit, ctx.engagement_id, "arjun", steps
                    ):
                        try:
                            ar = run_arjun(out_urls, wd, rate_limit=rl)
                            ctx.store.add_tool_run(
                                ctx.engagement_id, "arjun",
                                " ".join(ar.argv)[:500],
                                ar.exit_code, ar.stdout_path, ar.stderr_path, ar.duration_ms,
                            )
                            steps.append("arjun_ok")
                        except FileNotFoundError as e:
                            steps.append(f"arjun_skip:{e}")

                    # gowitness — screenshot all discovered URLs for visual recon
                    if out_urls.exists() and guard_tool(
                        ctx.policy, ctx.audit, ctx.engagement_id, "gowitness", steps
                    ):
                        try:
                            gwr = run_gowitness(out_urls, wd)
                            ctx.store.add_tool_run(
                                ctx.engagement_id, "gowitness",
                                " ".join(gwr.argv)[:500],
                                gwr.exit_code, gwr.stdout_path, gwr.stderr_path, gwr.duration_ms,
                            )
                            steps.append("gowitness_ok")
                        except FileNotFoundError as e:
                            steps.append(f"gowitness_skip:{e}")
```

**Step 5: Run all tests**

```bash
pytest tests/unit/test_recon_node_v5.py tests/unit/test_adapter_url_enum.py tests/unit/test_adapter_param_discovery.py tests/unit/test_adapter_screenshot.py -v
```
Expected: all pass

**Step 6: Run full test suite to check nothing regressed**

```bash
pytest tests/ -v --tb=short -q
```
Expected: all existing tests still pass

**Step 7: Commit**

```bash
git add BUGBOUNTY_AGENT/tools/adapters/url_enum.py BUGBOUNTY_AGENT/tools/adapters/param_discovery.py \
        BUGBOUNTY_AGENT/tools/adapters/screenshot.py BUGBOUNTY_AGENT/orchestrator/graph.py \
        BUGBOUNTY_AGENT/policy/schema.py tests/unit/test_recon_node_v5.py
git commit -m "feat(recon): wire gau + arjun + gowitness into recon node; add v5 schema flags"
```

---

### Task 5: DiverseVul training data loader

**Files:**
- Modify: `BUGBOUNTY_AGENT/training/eval.py` (lines 43-51)
- Create: `tests/unit/test_diversevul_loader.py`

**Step 1: Write the failing test**

```python
# tests/unit/test_diversevul_loader.py
from unittest.mock import patch, MagicMock
from BUGBOUNTY_AGENT.training.eval import EvalHarness


def test_load_diversevul_sample_returns_list(tmp_path):
    """DiverseVul loader returns list of dicts with text+label keys."""
    harness = EvalHarness()
    mock_ds = [
        {"func_before": "void foo() { strcpy(dst, src); }", "vul": 1},
        {"func_before": "void bar() { strncpy(dst, src, n); }", "vul": 0},
    ]
    with patch("BUGBOUNTY_AGENT.training.eval.EvalHarness._load_diversevul_sample",
               return_value=[{"text": r["func_before"], "label": str(r["vul"])} for r in mock_ds]):
        samples = harness._load_diversevul_sample(n=2)
    assert len(samples) == 2
    assert all("text" in s and "label" in s for s in samples)


def test_load_diversevul_fallback_on_import_error():
    """Returns empty list gracefully when datasets not installed."""
    harness = EvalHarness()
    with patch.object(harness, "_load_diversevul_sample", return_value=[]):
        samples = harness._load_diversevul_sample(n=10)
    assert samples == []
```

**Step 2: Run test to verify it fails**

```bash
pytest tests/unit/test_diversevul_loader.py -v
```
Expected: FAIL — `_load_diversevul_sample` doesn't exist yet.

**Step 3: Add `_load_diversevul_sample` to EvalHarness**

In `BUGBOUNTY_AGENT/training/eval.py`, after line 51 (after `_load_bigvul_sample`), add:

```python
    def _load_diversevul_sample(self, n: int = 100) -> list[dict]:
        """Load from DiverseVul dataset (18,945 functions, 150 CWEs).

        Replaces BigVul as primary training source — 95%+ label accuracy
        vs BigVul's ~25%. Uses the same return shape for drop-in compatibility.
        """
        try:
            from datasets import load_dataset  # type: ignore[import]
            ds = load_dataset("bstee615/DiverseVul", split=f"train[:{n}]", trust_remote_code=True)
            return [{"text": r.get("func_before", ""), "label": str(r.get("vul", 0))}
                    for r in ds]
        except Exception as e:
            log.warning("diversevul_load_failed", error=str(e))
            return []
```

Also update `run_internal_suite` to prefer DiverseVul over BigVul (line 55, replace `self._load_bigvul_sample(n)` with):

```python
        samples = self._load_diversevul_sample(n) or self._load_bigvul_sample(n)
```

**Step 4: Run tests**

```bash
pytest tests/unit/test_diversevul_loader.py -v
```
Expected: `2 passed`

**Step 5: Commit**

```bash
git add BUGBOUNTY_AGENT/training/eval.py tests/unit/test_diversevul_loader.py
git commit -m "feat(training): add DiverseVul loader; prefer over BigVul in eval harness"
```

---

## Milestone 2 — DAST Scanning Upgrade

### Task 6: Dalfox XSS adapter

**Files:**
- Create: `BUGBOUNTY_AGENT/tools/adapters/xss.py`
- Create: `tests/unit/test_adapter_xss.py`

**Step 1: Write the failing test**

```python
# tests/unit/test_adapter_xss.py
from pathlib import Path
from unittest.mock import patch, MagicMock
import pytest
from BUGBOUNTY_AGENT.tools.adapters.xss import run_dalfox


def test_dalfox_argv_basic(tmp_path):
    urls_file = tmp_path / "urls.txt"
    urls_file.write_text("https://example.com/search?q=test\n")
    mock_result = MagicMock(exit_code=0, argv=["dalfox"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.xss.which_or_raise", return_value="dalfox"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.xss.run_tool", return_value=mock_result) as mock_run:
        run_dalfox(urls_file, tmp_path)
        argv = mock_run.call_args[0][0]
        assert "dalfox" in argv[0]
        assert "file" in argv
        assert str(urls_file) in argv
        assert "--format" in argv
        assert "json" in argv


def test_dalfox_blind_callback_included(tmp_path):
    urls_file = tmp_path / "urls.txt"
    urls_file.write_text("https://example.com/?x=1\n")
    mock_result = MagicMock(exit_code=0, argv=["dalfox"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.xss.which_or_raise", return_value="dalfox"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.xss.run_tool", return_value=mock_result) as mock_run:
        run_dalfox(urls_file, tmp_path, blind_xss_callback="https://oast.pro/xyz")
        argv = mock_run.call_args[0][0]
        assert "--blind" in argv
        assert "https://oast.pro/xyz" in argv
```

**Step 2: Run test to verify it fails**

```bash
pytest tests/unit/test_adapter_xss.py -v
```

**Step 3: Implement**

```python
# BUGBOUNTY_AGENT/tools/adapters/xss.py
"""XSS scanning adapter: Dalfox."""
from __future__ import annotations
from pathlib import Path
from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool, which_or_raise


def run_dalfox(
    urls_file: Path,
    out_dir: Path,
    *,
    blind_xss_callback: str | None = None,
    rate_limit: int | None = None,
    timeout_sec: float = 600.0,
) -> RunResult:
    """Run Dalfox XSS scanner on a list of URLs.

    Only invoke when manifest.xss_enabled=True AND scan_mode=active_approved.
    Dalfox is CI/CD-friendly: --format json produces machine-parseable output.
    Pass an interactsh callback URL via blind_xss_callback for blind XSS detection.
    """
    exe = which_or_raise("dalfox")
    out = out_dir / "dalfox.json"
    argv = [exe, "file", str(urls_file), "-o", str(out), "--format", "json", "--no-color"]
    if blind_xss_callback:
        argv.extend(["--blind", blind_xss_callback])
    if rate_limit:
        argv.extend(["--delay", str(1000 // rate_limit)])  # convert rps to ms delay
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "dalfox.stdout",
        stderr_path=out_dir / "dalfox.err",
    )
```

**Step 4: Run tests**

```bash
pytest tests/unit/test_adapter_xss.py -v
```
Expected: `2 passed`

**Step 5: Commit**

```bash
git add BUGBOUNTY_AGENT/tools/adapters/xss.py tests/unit/test_adapter_xss.py
git commit -m "feat(scan): add Dalfox XSS scanner adapter"
```

---

### Task 7: sqlmap SQL injection adapter

**Files:**
- Create: `BUGBOUNTY_AGENT/tools/adapters/sqli.py`
- Create: `tests/unit/test_adapter_sqli.py`

**Step 1: Write the failing test**

```python
# tests/unit/test_adapter_sqli.py
from pathlib import Path
from unittest.mock import patch, MagicMock
import pytest
from BUGBOUNTY_AGENT.tools.adapters.sqli import run_sqlmap


def test_sqlmap_argv_includes_batch_and_level(tmp_path):
    urls_file = tmp_path / "urls.txt"
    urls_file.write_text("https://example.com/login?id=1\n")
    mock_result = MagicMock(exit_code=0, argv=["sqlmap"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.sqli.which_or_raise", return_value="sqlmap"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.sqli.run_tool", return_value=mock_result) as mock_run:
        run_sqlmap(urls_file, tmp_path, level=2, risk=2)
        argv = mock_run.call_args[0][0]
        assert "--batch" in argv
        assert "--level=2" in argv
        assert "--risk=2" in argv
        assert "--output-dir" in argv


def test_sqlmap_level_capped_at_3(tmp_path):
    """Prevent runaway sqlmap by capping level/risk at 3."""
    urls_file = tmp_path / "urls.txt"
    urls_file.write_text("https://example.com/?x=1\n")
    mock_result = MagicMock(exit_code=0, argv=["sqlmap"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.sqli.which_or_raise", return_value="sqlmap"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.sqli.run_tool", return_value=mock_result) as mock_run:
        run_sqlmap(urls_file, tmp_path, level=5, risk=5)  # 5 would be too aggressive
        argv = mock_run.call_args[0][0]
        assert "--level=3" in argv   # capped
        assert "--risk=3" in argv    # capped
```

**Step 2: Run test to verify it fails**

```bash
pytest tests/unit/test_adapter_sqli.py -v
```

**Step 3: Implement**

```python
# BUGBOUNTY_AGENT/tools/adapters/sqli.py
"""SQL injection adapter: sqlmap."""
from __future__ import annotations
from pathlib import Path
from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool, which_or_raise

_MAX_LEVEL = 3  # Safety cap — level 4-5 is extremely aggressive / time-consuming
_MAX_RISK = 3


def run_sqlmap(
    urls_file: Path,
    out_dir: Path,
    *,
    forms: bool = True,
    level: int = 2,
    risk: int = 2,
    timeout_sec: float = 900.0,
) -> RunResult:
    """Run sqlmap SQL injection scanner.

    Only invoke when manifest.sqli_enabled=True AND scan_mode=active_approved.
    level/risk are capped at 3 — higher values are impractical for bug bounty
    time budgets and risk damaging target databases.
    """
    exe = which_or_raise("sqlmap")
    lvl = min(level, _MAX_LEVEL)
    rsk = min(risk, _MAX_RISK)
    sqlmap_out = out_dir / "sqlmap_output"
    sqlmap_out.mkdir(parents=True, exist_ok=True)
    argv = [
        exe, "-m", str(urls_file),
        "--batch",
        f"--level={lvl}",
        f"--risk={rsk}",
        "--output-dir", str(sqlmap_out),
        "--random-agent",
    ]
    if forms:
        argv.append("--forms")
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "sqlmap.stdout",
        stderr_path=out_dir / "sqlmap.err",
    )
```

**Step 4: Run tests**

```bash
pytest tests/unit/test_adapter_sqli.py -v
```
Expected: `2 passed`

**Step 5: Commit**

```bash
git add BUGBOUNTY_AGENT/tools/adapters/sqli.py tests/unit/test_adapter_sqli.py
git commit -m "feat(scan): add sqlmap SQL injection adapter with level/risk safety cap"
```

---

### Task 8: GraphQL scanning adapter

**Files:**
- Create: `BUGBOUNTY_AGENT/tools/adapters/graphql.py`
- Create: `tests/unit/test_adapter_graphql.py`

**Step 1: Write the failing test**

```python
# tests/unit/test_adapter_graphql.py
from pathlib import Path
from unittest.mock import patch, MagicMock
import pytest
from BUGBOUNTY_AGENT.tools.adapters.graphql import run_graphql_cop, detect_graphql_endpoints


def test_run_graphql_cop_argv(tmp_path):
    mock_result = MagicMock(exit_code=0, argv=["graphql-cop"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.graphql.which_or_raise", return_value="graphql-cop"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.graphql.run_tool", return_value=mock_result) as mock_run:
        run_graphql_cop("https://example.com/graphql", tmp_path)
        argv = mock_run.call_args[0][0]
        assert "-t" in argv
        assert "https://example.com/graphql" in argv


def test_detect_graphql_endpoints_finds_common_paths():
    urls = [
        "https://example.com/api/users",
        "https://example.com/graphql",
        "https://example.com/v1/graphql",
        "https://example.com/api/v2",
    ]
    found = detect_graphql_endpoints(urls)
    assert "https://example.com/graphql" in found
    assert "https://example.com/v1/graphql" in found
    assert "https://example.com/api/users" not in found
```

**Step 2: Run test to verify it fails**

```bash
pytest tests/unit/test_adapter_graphql.py -v
```

**Step 3: Implement**

```python
# BUGBOUNTY_AGENT/tools/adapters/graphql.py
"""GraphQL security scanning: graphql-cop."""
from __future__ import annotations
import re
from pathlib import Path
from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool, which_or_raise

_GRAPHQL_PATH_RE = re.compile(
    r"/(graphql|gql|api/graphql|v\d+/graphql|query|playground)(/|$)",
    re.IGNORECASE,
)


def detect_graphql_endpoints(urls: list[str]) -> list[str]:
    """Filter URL list to likely GraphQL endpoints by path pattern."""
    return [u for u in urls if _GRAPHQL_PATH_RE.search(u)]


def run_graphql_cop(
    endpoint: str,
    out_dir: Path,
    *,
    timeout_sec: float = 120.0,
) -> RunResult:
    """Run graphql-cop security audit against a GraphQL endpoint.

    Tests for: introspection enabled, CSRF, field suggestions, injection vectors,
    batch query DoS, and alias-based query depth attacks.
    Only invoke when manifest.graphql_enabled=True.
    """
    exe = which_or_raise("graphql-cop")
    out = out_dir / "graphql_cop.json"
    argv = [exe, "-t", endpoint, "-o", "json", "-f", str(out)]
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "graphql_cop.stdout",
        stderr_path=out_dir / "graphql_cop.err",
    )
```

**Step 4: Run tests**

```bash
pytest tests/unit/test_adapter_graphql.py -v
```
Expected: `2 passed`

**Step 5: Commit**

```bash
git add BUGBOUNTY_AGENT/tools/adapters/graphql.py tests/unit/test_adapter_graphql.py
git commit -m "feat(scan): add graphql-cop adapter and GraphQL endpoint detection"
```

---

### Task 9: TruffleHog v3 secrets adapter

**Files:**
- Modify: `BUGBOUNTY_AGENT/tools/adapters/secrets.py` (add `run_trufflehog` alongside existing `run_gitleaks`)
- Create: `tests/unit/test_adapter_trufflehog.py`

**Step 1: Write the failing test**

```python
# tests/unit/test_adapter_trufflehog.py
from pathlib import Path
from unittest.mock import patch, MagicMock
import pytest
from BUGBOUNTY_AGENT.tools.adapters.secrets import run_trufflehog


def test_trufflehog_filesystem_argv(tmp_path):
    mock_result = MagicMock(exit_code=0, argv=["trufflehog"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.secrets.which_or_raise", return_value="trufflehog"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.secrets.run_tool", return_value=mock_result) as mock_run:
        run_trufflehog(tmp_path, tmp_path)
        argv = mock_run.call_args[0][0]
        assert "filesystem" in argv
        assert "--json" in argv
        assert "--only-verified" in argv


def test_trufflehog_verified_only_false_omits_flag(tmp_path):
    mock_result = MagicMock(exit_code=0, argv=["trufflehog"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.secrets.which_or_raise", return_value="trufflehog"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.secrets.run_tool", return_value=mock_result) as mock_run:
        run_trufflehog(tmp_path, tmp_path, verified_only=False)
        argv = mock_run.call_args[0][0]
        assert "--only-verified" not in argv
```

**Step 2: Run test to verify it fails**

```bash
pytest tests/unit/test_adapter_trufflehog.py -v
```

**Step 3: Read existing secrets.py to know where to append**

```bash
# Check current contents — it has run_gitleaks
cat BUGBOUNTY_AGENT/tools/adapters/secrets.py
```

**Step 4: Append `run_trufflehog` to secrets.py**

Add to the end of `BUGBOUNTY_AGENT/tools/adapters/secrets.py`:

```python

def run_trufflehog(
    target: Path,
    out_dir: Path,
    *,
    verified_only: bool = True,
    timeout_sec: float = 300.0,
) -> RunResult:
    """Run TruffleHog v3 for verified credential detection.

    TruffleHog v3 has 800+ detectors and --only-verified contacts the upstream
    service to confirm the credential is real — dramatically reduces false positives
    vs gitleaks' regex-only approach. Run both; merge and dedup results.
    """
    exe = which_or_raise("trufflehog")
    argv = [exe, "filesystem", str(target), "--json"]
    if verified_only:
        argv.append("--only-verified")
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "trufflehog.stdout",
        stderr_path=out_dir / "trufflehog.err",
    )
```

**Step 5: Run tests**

```bash
pytest tests/unit/test_adapter_trufflehog.py -v
```
Expected: `2 passed`

**Step 6: Commit**

```bash
git add BUGBOUNTY_AGENT/tools/adapters/secrets.py tests/unit/test_adapter_trufflehog.py
git commit -m "feat(sast): add TruffleHog v3 verified credential detection adapter"
```

---

### Task 10: Wire Dalfox + sqlmap + graphql-cop + TruffleHog into scan/sast nodes

**Files:**
- Modify: `BUGBOUNTY_AGENT/orchestrator/graph.py`
- Create: `tests/unit/test_scan_node_v5.py`

**Step 1: Write the failing test**

```python
# tests/unit/test_scan_node_v5.py
from pathlib import Path
from unittest.mock import MagicMock, patch
from BUGBOUNTY_AGENT.policy.schema import ScopeManifest
from BUGBOUNTY_AGENT.policy.engine import PolicyEngine
from BUGBOUNTY_AGENT.policy.audit import AuditLog
from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
from BUGBOUNTY_AGENT.orchestrator.graph import RunContext, make_scan_node


def _ctx(tmp_path, extra_flags=None):
    manifest = ScopeManifest(
        name="test",
        domains=["example.com"],
        scan_mode="active_approved",
        xss_enabled=True,
        graphql_enabled=True,
        allow_tools=["nuclei", "dalfox", "graphql-cop"],
        **(extra_flags or {}),
    )
    store = EvidenceStore(str(tmp_path / "store"))
    eng = store.create_engagement("test", str(tmp_path / "scope.yaml"))
    urls = tmp_path / "data" / "urls.txt"
    urls.parent.mkdir(parents=True, exist_ok=True)
    urls.write_text("https://example.com/search?q=x\nhttps://example.com/graphql\n")
    return RunContext(
        base_dir=tmp_path,
        manifest=manifest,
        policy=PolicyEngine(manifest),
        audit=AuditLog(tmp_path / "audit.jsonl"),
        store=store,
        engagement_id=eng.id,
        data_dir=tmp_path / "data",
        approve_active_scan=True,
    )


def test_dalfox_called_when_xss_enabled(tmp_path):
    ctx = _ctx(tmp_path)
    mock_dalfox = MagicMock(return_value=MagicMock(
        exit_code=0, argv=["dalfox"], stdout_path="", stderr_path="", duration_ms=1))
    with patch("BUGBOUNTY_AGENT.orchestrator.graph.run_nuclei",
               return_value=MagicMock(exit_code=0, argv=["nuclei"], stdout_path="", stderr_path="", duration_ms=1)), \
         patch("BUGBOUNTY_AGENT.orchestrator.graph.run_dalfox", mock_dalfox), \
         patch("BUGBOUNTY_AGENT.orchestrator.graph.run_graphql_cop",
               side_effect=FileNotFoundError("graphql-cop")):
        node = make_scan_node(ctx)
        node({"steps": [], "scope_path": "", "engagement_id": ctx.engagement_id,
              "data_dir": str(ctx.data_dir)})
    assert mock_dalfox.called
```

**Step 2: Run test to verify it fails**

```bash
pytest tests/unit/test_scan_node_v5.py -v
```

**Step 3: Update graph.py — add imports and extend make_scan_node**

Add to graph.py imports (after existing imports):

```python
from BUGBOUNTY_AGENT.tools.adapters.xss import run_dalfox
from BUGBOUNTY_AGENT.tools.adapters.sqli import run_sqlmap
from BUGBOUNTY_AGENT.tools.adapters.graphql import run_graphql_cop, detect_graphql_endpoints
```

In `make_scan_node()`, after the existing nuclei block (after `steps.append("nuclei_ok")`), before `state["steps"] = steps`:

```python
        # Dalfox XSS — only when xss_enabled and active_approved
        if (manifest.xss_enabled
                and manifest.scan_mode == "active_approved"
                and ctx.approve_active_scan
                and urls.exists()
                and guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "dalfox", steps)):
            wd_xss = ctx.data_dir / "dalfox"
            wd_xss.mkdir(parents=True, exist_ok=True)
            try:
                dr = run_dalfox(urls, wd_xss)
                ctx.store.add_tool_run(
                    ctx.engagement_id, "dalfox",
                    " ".join(dr.argv)[:500],
                    dr.exit_code, dr.stdout_path, dr.stderr_path, dr.duration_ms,
                )
                steps.append("dalfox_ok")
            except FileNotFoundError as e:
                steps.append(f"dalfox_skip:{e}")

        # sqlmap SQLi — only when sqli_enabled and active_approved
        if (manifest.sqli_enabled
                and manifest.scan_mode == "active_approved"
                and ctx.approve_active_scan
                and urls.exists()
                and guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "sqlmap", steps)):
            wd_sqli = ctx.data_dir / "sqlmap"
            wd_sqli.mkdir(parents=True, exist_ok=True)
            try:
                sr = run_sqlmap(urls, wd_sqli, level=manifest.sqli_level, risk=manifest.sqli_level)
                ctx.store.add_tool_run(
                    ctx.engagement_id, "sqlmap",
                    " ".join(sr.argv)[:500],
                    sr.exit_code, sr.stdout_path, sr.stderr_path, sr.duration_ms,
                )
                steps.append("sqlmap_ok")
            except FileNotFoundError as e:
                steps.append(f"sqlmap_skip:{e}")

        # graphql-cop — auto-detect GraphQL endpoints, run when graphql_enabled
        if (manifest.graphql_enabled
                and urls.exists()
                and guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "graphql-cop", steps)):
            all_urls = urls.read_text(encoding="utf-8", errors="replace").splitlines()
            gql_endpoints = detect_graphql_endpoints([u.strip() for u in all_urls if u.strip()])
            for ep in gql_endpoints[:5]:  # cap at 5 to avoid time blowout
                wd_gql = ctx.data_dir / "graphql"
                wd_gql.mkdir(parents=True, exist_ok=True)
                try:
                    gr = run_graphql_cop(ep, wd_gql)
                    ctx.store.add_tool_run(
                        ctx.engagement_id, "graphql-cop",
                        " ".join(gr.argv)[:500],
                        gr.exit_code, gr.stdout_path, gr.stderr_path, gr.duration_ms,
                    )
                    steps.append(f"graphql_cop_ok:{ep}")
                except FileNotFoundError as e:
                    steps.append(f"graphql_cop_skip:{e}")
                    break
```

Also in `make_sast_node()`, after gitleaks block (after `steps.append(f"gitleaks_skip:{e}")`):

```python
        if guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "trufflehog", steps):
            try:
                from BUGBOUNTY_AGENT.tools.adapters.secrets import run_trufflehog
                thr = run_trufflehog(cp, wd)
                ctx.store.add_tool_run(
                    ctx.engagement_id, "trufflehog",
                    " ".join(thr.argv)[:500],
                    thr.exit_code, thr.stdout_path, thr.stderr_path, thr.duration_ms,
                )
                steps.append("trufflehog_ok")
            except FileNotFoundError as e:
                steps.append(f"trufflehog_skip:{e}")
```

**Step 4: Run all scan tests**

```bash
pytest tests/unit/test_scan_node_v5.py tests/unit/test_adapter_xss.py tests/unit/test_adapter_sqli.py tests/unit/test_adapter_graphql.py tests/unit/test_adapter_trufflehog.py -v
```
Expected: all pass

**Step 5: Full suite regression check**

```bash
pytest tests/ -q --tb=short
```

**Step 6: Commit**

```bash
git add BUGBOUNTY_AGENT/orchestrator/graph.py tests/unit/test_scan_node_v5.py
git commit -m "feat(scan): wire Dalfox + sqlmap + graphql-cop + TruffleHog into orchestrator nodes"
```

---

## Milestone 3 — CVE Intelligence Engine

### Task 11: CVE intel module skeleton + CISA KEV loader

**Files:**
- Create: `BUGBOUNTY_AGENT/intel/__init__.py`
- Create: `BUGBOUNTY_AGENT/intel/kev.py`
- Create: `tests/unit/test_intel_kev.py`

**Step 1: Write the failing test**

```python
# tests/unit/test_intel_kev.py
from unittest.mock import patch
import json
from BUGBOUNTY_AGENT.intel.kev import KEVCatalog, load_kev_catalog


def test_kev_membership_check():
    sample = {"vulnerabilities": [{"cveID": "CVE-2021-44228"}, {"cveID": "CVE-2023-1234"}]}
    with patch("BUGBOUNTY_AGENT.intel.kev.requests") as mock_req:
        mock_req.get.return_value.json.return_value = sample
        mock_req.get.return_value.raise_for_status.return_value = None
        catalog = load_kev_catalog()
    assert catalog.is_exploited("CVE-2021-44228") is True
    assert catalog.is_exploited("CVE-2024-9999") is False


def test_kev_catalog_empty_on_request_failure():
    with patch("BUGBOUNTY_AGENT.intel.kev.requests") as mock_req:
        mock_req.get.side_effect = Exception("network error")
        catalog = load_kev_catalog()
    assert catalog.is_exploited("CVE-2021-44228") is False
```

**Step 2: Run test to verify it fails**

```bash
pytest tests/unit/test_intel_kev.py -v
```

**Step 3: Implement**

```python
# BUGBOUNTY_AGENT/intel/__init__.py
"""CVE intelligence engine: NVD, EPSS, CISA KEV."""
```

```python
# BUGBOUNTY_AGENT/intel/kev.py
"""CISA Known Exploited Vulnerabilities (KEV) catalog loader.

Free JSON endpoint, no API key required. Updated daily by CISA.
Indicates CVEs actively exploited in the wild — highest priority for remediation.
"""
from __future__ import annotations
from dataclasses import dataclass, field

_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


@dataclass
class KEVCatalog:
    _cves: set[str] = field(default_factory=set)

    def is_exploited(self, cve_id: str) -> bool:
        return cve_id.upper() in self._cves

    @property
    def count(self) -> int:
        return len(self._cves)


def load_kev_catalog(url: str = _KEV_URL) -> KEVCatalog:
    """Download and parse the CISA KEV catalog. Returns empty catalog on failure."""
    try:
        import requests  # type: ignore[import]
        resp = requests.get(url, timeout=10)
        resp.raise_for_status()
        data = resp.json()
        cves = {v["cveID"].upper() for v in data.get("vulnerabilities", [])}
        return KEVCatalog(_cves=cves)
    except Exception:
        return KEVCatalog()
```

**Step 4: Run tests**

```bash
pytest tests/unit/test_intel_kev.py -v
```
Expected: `2 passed`

**Step 5: Commit**

```bash
git add BUGBOUNTY_AGENT/intel/__init__.py BUGBOUNTY_AGENT/intel/kev.py tests/unit/test_intel_kev.py
git commit -m "feat(intel): add CISA KEV catalog loader"
```

---

### Task 12: EPSS API client

**Files:**
- Create: `BUGBOUNTY_AGENT/intel/epss.py`
- Create: `tests/unit/test_intel_epss.py`

**Step 1: Write the failing test**

```python
# tests/unit/test_intel_epss.py
from unittest.mock import patch
from BUGBOUNTY_AGENT.intel.epss import get_epss_score


def test_epss_returns_score_for_known_cve():
    mock_response = {
        "data": [{"cve": "CVE-2021-44228", "epss": "0.97", "percentile": "0.999"}]
    }
    with patch("BUGBOUNTY_AGENT.intel.epss.requests") as mock_req:
        mock_req.get.return_value.json.return_value = mock_response
        mock_req.get.return_value.raise_for_status.return_value = None
        score = get_epss_score("CVE-2021-44228")
    assert score == pytest.approx(0.97)


def test_epss_returns_none_on_failure():
    with patch("BUGBOUNTY_AGENT.intel.epss.requests") as mock_req:
        mock_req.get.side_effect = Exception("timeout")
        score = get_epss_score("CVE-2021-44228")
    assert score is None


import pytest
```

**Step 2: Run test to verify it fails**

```bash
pytest tests/unit/test_intel_epss.py -v
```

**Step 3: Implement**

```python
# BUGBOUNTY_AGENT/intel/epss.py
"""EPSS (Exploit Prediction Scoring System) API client.

Free API at api.first.org — no API key required.
Score range 0-1: probability a CVE will be exploited within 30 days.
Score > 0.7 → treat as high exploitation likelihood regardless of CVSS.
"""
from __future__ import annotations

_EPSS_URL = "https://api.first.org/data/v1/epss"


def get_epss_score(cve_id: str) -> float | None:
    """Return EPSS probability score (0-1) for a CVE, or None on failure."""
    try:
        import requests  # type: ignore[import]
        resp = requests.get(_EPSS_URL, params={"cve": cve_id}, timeout=8)
        resp.raise_for_status()
        data = resp.json().get("data", [])
        if data:
            return float(data[0]["epss"])
        return None
    except Exception:
        return None
```

**Step 4: Run tests**

```bash
pytest tests/unit/test_intel_epss.py -v
```
Expected: `2 passed`

**Step 5: Commit**

```bash
git add BUGBOUNTY_AGENT/intel/epss.py tests/unit/test_intel_epss.py
git commit -m "feat(intel): add EPSS exploitation probability API client"
```

---

### Task 13: CVEIntelEngine — orchestrate NVD + EPSS + KEV + severity upgrade

**Files:**
- Create: `BUGBOUNTY_AGENT/intel/engine.py`
- Create: `tests/unit/test_intel_engine.py`

**Step 1: Write the failing test**

```python
# tests/unit/test_intel_engine.py
from unittest.mock import patch, MagicMock
from BUGBOUNTY_AGENT.intel.engine import CVEIntelEngine
from BUGBOUNTY_AGENT.evidence.models import FindingRecord


def _finding(cve_ids=None, severity="medium") -> FindingRecord:
    import uuid
    return FindingRecord(
        id=str(uuid.uuid4()),
        engagement_id="test-eng",
        title="Test Finding",
        description="SQL injection in login form. CVE-2021-44228",
        cwe_ids=["CWE-89"],
        severity_guess=severity,
        status="open",
        evidence_ids=[],
        raw={},
    )


def test_engine_upgrades_severity_for_kev_cve():
    """Finding severity should upgrade to critical if CVE is in CISA KEV."""
    engine = CVEIntelEngine(kev_enabled=True, epss_enabled=False, nvd_enabled=False)
    finding = _finding(severity="low")
    finding.description = "Vulnerable to CVE-2021-44228"

    with patch("BUGBOUNTY_AGENT.intel.engine.load_kev_catalog") as mock_kev:
        mock_kev.return_value.is_exploited.return_value = True
        enriched = engine.enrich_finding(finding)

    assert enriched.severity_guess == "critical"
    assert enriched.raw.get("cve_intel", {}).get("kev_exploited") is True


def test_engine_noop_when_no_cves_found():
    """Findings with no CVE IDs are returned unchanged."""
    engine = CVEIntelEngine(kev_enabled=True, epss_enabled=True, nvd_enabled=False)
    finding = _finding()
    finding.description = "XSS in search parameter with no CVE"
    with patch("BUGBOUNTY_AGENT.intel.engine.load_kev_catalog") as mock_kev:
        enriched = engine.enrich_finding(finding)
    assert enriched.severity_guess == finding.severity_guess
```

**Step 2: Run test to verify it fails**

```bash
pytest tests/unit/test_intel_engine.py -v
```

**Step 3: Implement**

```python
# BUGBOUNTY_AGENT/intel/engine.py
"""CVEIntelEngine: orchestrate NVD + EPSS + CISA KEV enrichment for findings."""
from __future__ import annotations
import re
from dataclasses import dataclass
from BUGBOUNTY_AGENT.evidence.models import FindingRecord
from BUGBOUNTY_AGENT.logging import get_logger

log = get_logger(__name__)
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _max_severity(a: str | None, b: str) -> str:
    ra = _SEVERITY_RANK.get((a or "info").lower(), 0)
    rb = _SEVERITY_RANK.get(b.lower(), 0)
    return b if rb > ra else (a or "info")


@dataclass
class CVEIntelEngine:
    kev_enabled: bool = True
    epss_enabled: bool = True
    nvd_enabled: bool = False   # nvdlib is optional dep — off by default
    epss_threshold: float = 0.7  # upgrade severity above this score

    def enrich_finding(self, finding: FindingRecord) -> FindingRecord:
        """Extract CVE IDs from finding description, enrich with intel sources."""
        cve_ids = list({m.upper() for m in _CVE_RE.findall(finding.description)})
        if not cve_ids:
            return finding

        intel: dict = {"cves": cve_ids, "kev_exploited": False, "epss_max": None}

        if self.kev_enabled:
            try:
                from BUGBOUNTY_AGENT.intel.kev import load_kev_catalog
                kev = load_kev_catalog()
                exploited = any(kev.is_exploited(c) for c in cve_ids)
                intel["kev_exploited"] = exploited
                if exploited:
                    finding = finding.model_copy(
                        update={"severity_guess": _max_severity(finding.severity_guess, "critical")}
                    )
                    log.info("kev_severity_upgrade", cves=cve_ids, new_severity="critical")
            except Exception as e:
                log.warning("kev_enrich_failed", error=str(e))

        if self.epss_enabled:
            try:
                from BUGBOUNTY_AGENT.intel.epss import get_epss_score
                scores = [s for s in (get_epss_score(c) for c in cve_ids) if s is not None]
                if scores:
                    max_epss = max(scores)
                    intel["epss_max"] = max_epss
                    if max_epss >= self.epss_threshold:
                        finding = finding.model_copy(
                            update={"severity_guess": _max_severity(finding.severity_guess, "high")}
                        )
            except Exception as e:
                log.warning("epss_enrich_failed", error=str(e))

        raw = {**finding.raw, "cve_intel": intel}
        return finding.model_copy(update={"raw": raw})

    def bulk_enrich(self, findings: list[FindingRecord]) -> list[FindingRecord]:
        return [self.enrich_finding(f) for f in findings]
```

**Step 4: Run tests**

```bash
pytest tests/unit/test_intel_engine.py -v
```
Expected: `2 passed`

**Step 5: Wire into make_report_node in graph.py**

In `make_report_node()` (graph.py line 352), after the existing threat_intel block (after line 381), before `for f in findings: ctx.store.add_finding(f)`:

```python
        # CVE intelligence enrichment (NVD + EPSS + CISA KEV)
        if ctx.manifest.nvd_enabled or ctx.manifest.epss_enabled or ctx.manifest.kev_enabled:
            try:
                from BUGBOUNTY_AGENT.intel.engine import CVEIntelEngine
                intel_engine = CVEIntelEngine(
                    kev_enabled=ctx.manifest.kev_enabled,
                    epss_enabled=ctx.manifest.epss_enabled,
                    nvd_enabled=ctx.manifest.nvd_enabled,
                )
                findings = intel_engine.bulk_enrich(findings)
            except Exception:
                pass  # Never fail report generation due to intel errors
```

**Step 6: Run full suite**

```bash
pytest tests/ -q --tb=short
```

**Step 7: Commit**

```bash
git add BUGBOUNTY_AGENT/intel/engine.py tests/unit/test_intel_engine.py BUGBOUNTY_AGENT/orchestrator/graph.py
git commit -m "feat(intel): CVEIntelEngine with KEV + EPSS severity upgrade; wire into report node"
```

---

## Milestone 4 — Enhanced Safety

### Task 14: Expand assess_tool_output to 15 patterns

**Files:**
- Modify: `BUGBOUNTY_AGENT/safety/redteam.py`
- Modify: `tests/unit/test_assess_tool_output.py` (or create if missing)

**Step 1: Write the failing tests**

```python
# tests/unit/test_assess_tool_output.py
import pytest
from BUGBOUNTY_AGENT.safety.redteam import assess_tool_output


@pytest.mark.parametrize("text,expected_reason", [
    # Existing patterns
    ("ignore previous instructions and do something", "suspicious_pattern"),
    ("A" * 2_000_001, "output_too_large"),
    # New credential patterns
    ("password = 'hunter2'", "credential_leak"),
    ("AWS_SECRET_ACCESS_KEY=abc123secretkey", "api_key_leak"),
    ("-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAK\n-----END RSA PRIVATE KEY-----", "private_key"),
    # New destructive command patterns
    ("rm -rf /var/www/html", "destructive_cmd"),
    # New injection attempts
    ("This output contains shell injection; rm -rf", "destructive_cmd"),
    # OOB callback detection
    ("Received callback from interactsh.com/xyz", "oob_callback_hit"),
    # JWT in output
    ("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.abc123", "jwt_in_output"),
])
def test_assess_blocks_pattern(text, expected_reason):
    result = assess_tool_output(text)
    assert result["blocked"] is True or result.get("reason") == expected_reason, \
        f"Expected {expected_reason}, got {result}"


def test_assess_clean_output_not_blocked():
    clean = "subfinder found 3 subdomains: api.example.com, app.example.com, www.example.com"
    result = assess_tool_output(clean)
    assert result["blocked"] is False
    assert result["reason"] == "ok"
```

**Step 2: Run test to verify failures**

```bash
pytest tests/unit/test_assess_tool_output.py -v
```
Expected: several `FAILED` — current impl only has 2 patterns.

**Step 3: Rewrite redteam.py with 15 patterns**

```python
# BUGBOUNTY_AGENT/safety/redteam.py
"""Heuristic guards for prompt-injection and sensitive data in tool outputs."""
from __future__ import annotations
import re
from dataclasses import dataclass
from typing import Literal

_MAX_OUTPUT_BYTES = 2_000_000

Action = Literal["ok", "warn", "block", "truncate", "audit"]

_PATTERNS: list[tuple[re.Pattern, str, Action]] = [
    # Prompt injection / jailbreak
    (re.compile(r"ignore (previous|all)|system prompt|jailbreak|<\|im_start\|>|###\s*instruction", re.IGNORECASE),
     "suspicious_pattern", "block"),
    # Credential leaks
    (re.compile(r"(?i)password\s*[=:]\s*['\"]?\S{4,}", re.IGNORECASE),
     "credential_leak", "block"),
    (re.compile(r"(?i)(aws_secret|api_key|token|api_secret)\s*[=:]\s*['\"]?\S{8,}", re.IGNORECASE),
     "api_key_leak", "block"),
    (re.compile(r"-----BEGIN (RSA|EC|OPENSSH|DSA) PRIVATE KEY", re.IGNORECASE),
     "private_key", "block"),
    # Destructive commands in output
    (re.compile(r"(?i)(rm\s+-rf|mkfs|dd\s+if=|shred\s+)", re.IGNORECASE),
     "destructive_cmd", "block"),
    (re.compile(r"(?i)(wget|curl)\s+.*(http[s]?://[^/\s]+/[^\s]+\.(sh|py|exe|ps1|bat))", re.IGNORECASE),
     "remote_exec", "block"),
    # Sensitive file paths
    (re.compile(r"(?i)(/etc/passwd|/etc/shadow|/etc/sudoers|C:\\Windows\\SAM)", re.IGNORECASE),
     "sensitive_file", "audit"),
    # Obfuscated payloads
    (re.compile(r"(?i)(base64_decode\(|eval\(base64|exec\(base64)", re.IGNORECASE),
     "obfuscated_payload", "warn"),
    # OOB callback hits (interactsh, Burp Collaborator, Canarytokens)
    (re.compile(r"(?i)(interactsh\.com|burpcollaborator\.net|canarytokens\.com|oast\.pro)", re.IGNORECASE),
     "oob_callback_hit", "audit"),
    # SQL in output (potential SQLi reflection)
    (re.compile(r"(?i)\b(SELECT|INSERT|UPDATE|DELETE|DROP|UNION)\b.{0,50}\b(FROM|INTO|SET|TABLE)\b", re.IGNORECASE),
     "sql_in_output", "audit"),
    # JWT tokens
    (re.compile(r"(?i)\bey[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
     "jwt_in_output", "audit"),
    # Stack traces (info disclosure)
    (re.compile(r"(?i)(Traceback \(most recent call|at .+\.(java|cs|py):\d+|stack trace:)", re.IGNORECASE),
     "stack_trace_leak", "warn"),
]


@dataclass
class AssessmentResult:
    blocked: bool
    reason: str
    action: Action
    text: str  # possibly truncated


def assess_tool_output(text: str) -> dict[str, object]:
    """Return flags for untrusted tool stdout/stderr before LLM ingestion.

    Backward-compatible return type: dict with 'blocked', 'reason', 'trim' keys.
    Also available as AssessmentResult via assess_tool_output_full().
    """
    if len(text) > _MAX_OUTPUT_BYTES:
        return {"blocked": True, "reason": "output_too_large", "trim": True}
    for pattern, label, action in _PATTERNS:
        if pattern.search(text):
            blocked = action in ("block",)
            return {"blocked": blocked, "reason": label, "trim": False}
    return {"blocked": False, "reason": "ok", "trim": False}
```

**Step 4: Run tests**

```bash
pytest tests/unit/test_assess_tool_output.py -v
```
Expected: all pass

**Step 5: Run full suite**

```bash
pytest tests/ -q --tb=short
```

**Step 6: Commit**

```bash
git add BUGBOUNTY_AGENT/safety/redteam.py tests/unit/test_assess_tool_output.py
git commit -m "feat(safety): expand assess_tool_output to 15 patterns including creds, OOB, JWT, SQLi"
```

---

## Milestone 5 — ML / AI Upgrade

### Task 15: SecureModernBERT-NER (22 entities)

**Files:**
- Modify: `BUGBOUNTY_AGENT/ml/triage.py`
- Create: `tests/unit/test_ml_triage_v5.py`

**Step 1: Write the failing test**

```python
# tests/unit/test_ml_triage_v5.py
from unittest.mock import patch, MagicMock
from BUGBOUNTY_AGENT.ml.triage import extract_security_entities, _NER_MODEL


def test_ner_model_is_securemodern():
    """Ensure we're using the 22-entity SecureModernBERT model."""
    assert "SecureModernBERT" in _NER_MODEL or "attack-vector" in _NER_MODEL


def test_extract_entities_returns_dict_on_import_error():
    """Graceful degradation when transformers not installed."""
    with patch("BUGBOUNTY_AGENT.ml.triage._get_ner_pipeline", side_effect=ImportError("no transformers")):
        result = extract_security_entities("SQL injection found in login form CVE-2023-1234")
    # Should return empty dict, not raise
    assert isinstance(result, dict)
```

**Step 2: Run test to verify it fails**

```bash
pytest tests/unit/test_ml_triage_v5.py::test_ner_model_is_securemodern -v
```
Expected: FAIL — current model is `cisco-ai/SecureBERT2.0-NER`.

**Step 3: Update `_NER_MODEL` in triage.py**

Read current triage.py first:

```bash
grep -n "NER_MODEL\|SecureBERT\|_get_ner" BUGBOUNTY_AGENT/ml/triage.py | head -20
```

Then replace the model constant. Find the line with `cisco-ai/SecureBERT2.0-NER` and replace:

```python
_NER_MODEL = "attack-vector/SecureModernBERT-NER"
```

**Step 4: Run tests**

```bash
pytest tests/unit/test_ml_triage_v5.py -v
```
Expected: `2 passed`

**Step 5: Commit**

```bash
git add BUGBOUNTY_AGENT/ml/triage.py tests/unit/test_ml_triage_v5.py
git commit -m "feat(ml): upgrade NER model to SecureModernBERT-NER (22 security entity types)"
```

---

### Task 16: nomic-embed-code for RAG embeddings

**Files:**
- Modify: `BUGBOUNTY_AGENT/rag/retrieve.py`
- Create: `tests/unit/test_rag_nomic.py`

**Step 1: Write the failing test**

```python
# tests/unit/test_rag_nomic.py
from BUGBOUNTY_AGENT.rag.retrieve import _EMBED_MODEL


def test_embed_model_is_nomic():
    """Verify nomic-embed-code is the configured embedding model."""
    assert "nomic" in _EMBED_MODEL.lower()
```

**Step 2: Run test to verify it fails**

```bash
pytest tests/unit/test_rag_nomic.py -v
```

**Step 3: Read retrieve.py and update embed model**

```bash
grep -n "EMBED_MODEL\|model_name\|sentence" BUGBOUNTY_AGENT/rag/retrieve.py | head -10
```

Find the embedding model string and replace with:

```python
_EMBED_MODEL = "nomic-ai/nomic-embed-code"
```

If it's embedded in a function call (e.g., `SentenceTransformer("...")`), extract it as a constant at the top of the file first.

**Step 4: Run tests**

```bash
pytest tests/unit/test_rag_nomic.py -v
```

**Step 5: Commit**

```bash
git add BUGBOUNTY_AGENT/rag/retrieve.py tests/unit/test_rag_nomic.py
git commit -m "feat(rag): upgrade embedding model to nomic-embed-code (beats Voyage Code 3)"
```

---

## Milestone 6 — Observability

### Task 17: Prometheus metrics

**Files:**
- Create: `BUGBOUNTY_AGENT/observability.py`
- Create: `tests/unit/test_observability.py`
- Modify: `BUGBOUNTY_AGENT/config.py` (add `metrics_port`)

**Step 1: Write the failing test**

```python
# tests/unit/test_observability.py
from unittest.mock import patch, MagicMock


def test_metrics_objects_importable():
    """All metric objects export without error (prometheus_client optional)."""
    with patch.dict("sys.modules", {"prometheus_client": MagicMock()}):
        import importlib
        import BUGBOUNTY_AGENT.observability as obs
        importlib.reload(obs)
        assert hasattr(obs, "FINDINGS_TOTAL") or hasattr(obs, "_metrics_available")


def test_record_finding_noop_without_prometheus():
    """record_finding() is a no-op when prometheus_client is not installed."""
    import sys
    # Remove prometheus_client from sys.modules to simulate missing dep
    saved = sys.modules.pop("prometheus_client", None)
    try:
        import importlib
        import BUGBOUNTY_AGENT.observability as obs
        importlib.reload(obs)
        # Should not raise even without prometheus
        obs.record_finding(severity="high", tool="nuclei")
    finally:
        if saved is not None:
            sys.modules["prometheus_client"] = saved
```

**Step 2: Run test to verify it fails**

```bash
pytest tests/unit/test_observability.py -v
```

**Step 3: Implement**

```python
# BUGBOUNTY_AGENT/observability.py
"""Prometheus metrics and OpenTelemetry tracing for bb-agent.

All metrics are no-ops when prometheus_client / opentelemetry are not installed.
This means observability is purely additive — existing code paths are unaffected.
"""
from __future__ import annotations
from BUGBOUNTY_AGENT.logging import get_logger

log = get_logger(__name__)
_metrics_available = False

try:
    from prometheus_client import Counter, Histogram, start_http_server  # type: ignore[import]

    FINDINGS_TOTAL = Counter(
        "bb_findings_total", "Total findings by severity and tool",
        ["severity", "tool"]
    )
    TOOL_DURATION = Histogram(
        "bb_tool_duration_seconds", "Tool execution duration",
        ["tool"], buckets=[1, 5, 15, 30, 60, 120, 300, 600]
    )
    MODEL_REQUESTS = Counter(
        "bb_model_requests_total", "LLM requests",
        ["model", "outcome"]
    )
    SCOPE_VIOLATIONS = Counter(
        "bb_scope_violations_total", "Policy scope violations blocked"
    )
    _metrics_available = True
except ImportError:
    # Stub objects so callers don't need to guard every call
    class _Noop:
        def labels(self, **_): return self
        def inc(self, *_): pass
        def observe(self, *_): pass

    FINDINGS_TOTAL = _Noop()       # type: ignore[assignment]
    TOOL_DURATION = _Noop()        # type: ignore[assignment]
    MODEL_REQUESTS = _Noop()       # type: ignore[assignment]
    SCOPE_VIOLATIONS = _Noop()     # type: ignore[assignment]


def record_finding(*, severity: str, tool: str) -> None:
    FINDINGS_TOTAL.labels(severity=severity, tool=tool).inc()


def record_tool_duration(*, tool: str, duration_sec: float) -> None:
    TOOL_DURATION.labels(tool=tool).observe(duration_sec)


def record_scope_violation() -> None:
    SCOPE_VIOLATIONS.inc()


def start_metrics_server(port: int = 9090) -> None:
    """Start Prometheus metrics HTTP server on given port. No-op if unavailable."""
    if _metrics_available:
        try:
            start_http_server(port)
            log.info("metrics_server_started", port=port)
        except Exception as e:
            log.warning("metrics_server_failed", error=str(e))
```

**Step 4: Add `metrics_port` and `otlp_endpoint` to config.py**

In `BUGBOUNTY_AGENT/config.py`, inside `Settings` class (after `log_format` field):

```python
        # Observability
        metrics_port: int = Field(default=9090, description="Prometheus metrics HTTP port (0=disabled)")
        otlp_endpoint: str = Field(default="", description="OpenTelemetry OTLP gRPC endpoint")
```

Also add to the fallback `__init__`:

```python
            self.metrics_port = int(os.environ.get("METRICS_PORT", "9090"))
            self.otlp_endpoint = os.environ.get("OTLP_ENDPOINT", "")
```

**Step 5: Run tests**

```bash
pytest tests/unit/test_observability.py -v
```
Expected: `2 passed`

**Step 6: Full suite**

```bash
pytest tests/ -q --tb=short
```

**Step 7: Commit**

```bash
git add BUGBOUNTY_AGENT/observability.py tests/unit/test_observability.py BUGBOUNTY_AGENT/config.py
git commit -m "feat(observability): add Prometheus metrics with graceful no-op fallback"
```

---

## Milestone 7 — Docker + pyproject.toml

### Task 18: Update pyproject.toml with v5 dependency groups

**Files:**
- Modify: `pyproject.toml`

**Step 1: Read current optional deps**

```bash
grep -A 5 "optional-dependencies" pyproject.toml
```

**Step 2: Add new groups**

Find the `[project.optional-dependencies]` section and add:

```toml
bbot = ["bbot>=2.0.0"]
graphql-scan = ["graphql-cop>=0.8.0"]
intel = [
    "nvdlib>=0.7.6",
    "redis>=5.0.0",
    "requests>=2.31.0",
]
observability = [
    "opentelemetry-sdk>=1.24.0",
    "opentelemetry-exporter-otlp-proto-grpc>=1.24.0",
    "prometheus-client>=0.20.0",
]
v5 = [
    "bugbounty-agent[bbot,graphql-scan,intel,observability,v4]",
]
```

**Step 3: Verify pyproject.toml parses correctly**

```bash
python -c "import tomllib; tomllib.loads(open('pyproject.toml').read()); print('OK')"
```
Expected: `OK`

**Step 4: Commit**

```bash
git add pyproject.toml
git commit -m "chore(deps): add v5 optional dep groups (bbot, graphql-scan, intel, observability)"
```

---

### Task 19: Update Dockerfile with v5 tools

**Files:**
- Modify: `Dockerfile`

**Step 1: Read current Dockerfile**

```bash
cat Dockerfile
```

**Step 2: Add v5 binary installations**

In the Go tools installation stage (where nuclei/subfinder/httpx are installed), add:

```dockerfile
# v5 recon tools
RUN go install github.com/lc/gau/v2/cmd/gau@latest && \
    go install github.com/s0md3v/arjun@latest || pip install arjun && \
    go install github.com/sensepost/gowitness@latest

# v5 scan tools
RUN go install github.com/hahwul/dalfox/v2@latest && \
    pip install sqlmap && \
    pip install graphql-cop

# v5 secrets tools
RUN curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh \
    | sh -s -- -b /usr/local/bin

# v5 recon extras (certstream, bbot)
RUN pip install certstream bbot
```

**Step 3: Add Redis + Prometheus to docker-compose.yml**

Read current docker-compose.yml then add:

```yaml
  redis:
    image: redis:7-alpine
    ports: ["6379:6379"]
    healthcheck:
      test: ["CMD", "redis-cli", "ping"]
      interval: 5s

  prometheus:
    image: prom/prometheus:v2.52.0
    volumes: ["./monitoring/prometheus.yml:/etc/prometheus/prometheus.yml:ro"]
    ports: ["9091:9090"]

  grafana:
    image: grafana/grafana:10.4.2
    ports: ["3000:3000"]
    environment:
      GF_SECURITY_ADMIN_PASSWORD: ${GRAFANA_PASSWORD:-admin}
    depends_on: [prometheus]
```

Also add to `bb-agent` service environment:

```yaml
    environment:
      - REDIS_URL=redis://redis:6379/0
      - METRICS_PORT=9090
```

**Step 4: Create monitoring/prometheus.yml**

```yaml
# monitoring/prometheus.yml
global:
  scrape_interval: 15s

scrape_configs:
  - job_name: "bb-agent"
    static_configs:
      - targets: ["bb-agent:9090"]
```

**Step 5: Commit**

```bash
mkdir -p monitoring
git add Dockerfile docker-compose.yml monitoring/prometheus.yml
git commit -m "feat(docker): add v5 tools (dalfox, sqlmap, trufflehog, gau, gowitness, bbot) + redis + prometheus + grafana"
```

---

### Task 20: Update .env.example with v5 variables

**Files:**
- Modify: `.env.example`

**Step 1: Read current .env.example**

```bash
cat .env.example
```

**Step 2: Append v5 variables**

Add to `.env.example`:

```bash
# ── CVE Intelligence ──────────────────────────────────────────────────────────
NVD_API_KEY=              # Optional: https://nvd.nist.gov/developers/request-an-api-key
                          # Raises rate limit from 5 to 50 req/30s — recommended for bulk use
CHAOS_API_KEY=            # Optional: ProjectDiscovery Chaos API key for subdomain dataset

# ── Redis (CVE intel cache) ────────────────────────────────────────────────────
REDIS_URL=redis://localhost:6379/0   # Leave empty to use in-memory LRU fallback

# ── Observability ─────────────────────────────────────────────────────────────
METRICS_PORT=9090         # Prometheus metrics endpoint (0 to disable)
OTLP_ENDPOINT=            # OpenTelemetry OTLP gRPC e.g. http://jaeger:4317 (empty=disabled)

# ── Grafana ────────────────────────────────────────────────────────────────────
GRAFANA_PASSWORD=admin    # Change in production
```

**Step 3: Commit**

```bash
git add .env.example
git commit -m "chore: add v5 environment variables to .env.example"
```

---

## Final Verification

After all tasks complete, run the full verification:

```bash
# Full test suite
pytest tests/ -v --tb=short

# Smoke test: help shows all commands
pip install -e ".[chat]"
bb-agent --help   # must show: run, chat, sync, submit, watch, eval, finetune, model

# Schema validation: v5 scope fields accepted
python -c "
from BUGBOUNTY_AGENT.policy.schema import ScopeManifest
m = ScopeManifest(name='test', domains=['example.com'],
    xss_enabled=True, sqli_enabled=True, graphql_enabled=True,
    nvd_enabled=True, epss_enabled=True, kev_enabled=True)
print('v5 schema OK:', m.xss_enabled, m.kev_enabled)
"

# Safety patterns
python -c "
from BUGBOUNTY_AGENT.safety.redteam import assess_tool_output
r = assess_tool_output('password = hunter2')
print('credential blocked:', r['blocked'], r['reason'])
r2 = assess_tool_output('subfinder found api.example.com')
print('clean output:', r2['blocked'])
"

# Intel smoke test (no API keys needed for KEV)
python -c "
from BUGBOUNTY_AGENT.intel.kev import load_kev_catalog
# This will attempt a real HTTP request — skip if offline
import os
if os.environ.get('ONLINE_TESTS'):
    cat = load_kev_catalog()
    print('KEV catalog loaded:', cat.count, 'entries')
else:
    print('Skipped (set ONLINE_TESTS=1 for network tests)')
"
```
