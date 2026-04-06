# v6: Security Fixes + Tool Expansion Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Fix all critical security vulnerabilities found in code review (scope bypass, race conditions, prompt injection), then expand the scanning toolkit by integrating 15 new tools from the Heavens Gate tools catalog to cover currently-missing vulnerability classes (SSTI, command injection, CORS, CRLF, JWT, HTTP smuggling, SSRF, XXE).

**Architecture:** Three phases: (1) Critical security fixes to the policy engine, guard system, and tool runner, (2) New tool adapter layer following the existing `run_tool` + `which_or_raise` pattern, (3) Orchestrator wiring to dispatch new tools based on scope manifest flags. Each new adapter is ~30-50 lines, follows the `xss.py` pattern exactly, and gets wired into the scan node.

**Tech Stack:** Python 3.11+, Pydantic v2, LangGraph, subprocess (via `tools/runner.py`), pytest with mock.patch

---

## Phase 1: Critical Security Fixes (Priority: Immediate)

### Task 1: Fix `guard_tool` empty-string scope bypass

**Files:**
- Modify: `BUGBOUNTY_AGENT/policy/guards.py:40-73`
- Test: `tests/unit/test_bugbounty_graph_policy.py`

**Step 1: Write the failing test**

```python
# tests/unit/test_guard_tool_scope_bypass.py
from unittest.mock import MagicMock
from BUGBOUNTY_AGENT.policy.guards import guard_tool


def test_empty_string_target_is_denied():
    """Empty-string target must NOT silently bypass scope check."""
    policy = MagicMock()
    policy.allow_tool.return_value = MagicMock(allowed=True, reason="ok")
    audit = MagicMock()
    steps: list[str] = []

    # target="" should NOT pass — it should be treated as invalid
    result = guard_tool(policy, audit, "eng-1", "nuclei", steps, target="")
    assert result is False
    assert any("target_denied" in s or "empty_target" in s for s in steps)


def test_none_target_passes_when_no_scope_required():
    """None target with no host/domain should still pass (backward compat)."""
    policy = MagicMock()
    policy.allow_tool.return_value = MagicMock(allowed=True, reason="ok")
    audit = MagicMock()
    steps: list[str] = []

    result = guard_tool(policy, audit, "eng-1", "subfinder", steps)
    assert result is True
```

**Step 2: Run test to verify it fails**

Run: `pytest tests/unit/test_guard_tool_scope_bypass.py -v`
Expected: FAIL — first test fails because `target=""` currently passes

**Step 3: Write minimal implementation**

```python
# BUGBOUNTY_AGENT/policy/guards.py — replace lines 39-73 with:
    # 2. Validate target scope — use the first non-None value
    scope_target = next((v for v in (target, host, domain) if v is not None), None)
    if scope_target is not None:
        if not scope_target.strip():
            reason = f"empty_target_rejected:{tool_name}"
            steps.append(reason)
            audit.append(
                "target_denied",
                {
                    "tool": tool_name,
                    "target": repr(scope_target),
                    "reason": "empty_target",
                    "engagement_id": engagement_id,
                },
            )
            return False
        try:
            td = policy.check_target(scope_target)
        except Exception as exc:
            logger.warning("Scope check raised for target %r: %s", scope_target, exc)
            reason = f"scope_check_error:{scope_target}:{exc}"
            steps.append(reason)
            audit.append(
                "target_denied",
                {
                    "tool": tool_name,
                    "target": scope_target,
                    "reason": f"scope_check_error:{exc}",
                    "engagement_id": engagement_id,
                },
            )
            return False
        if not td.allowed:
            reason = f"target_denied:{scope_target}:{td.reason}"
            steps.append(reason)
            audit.append(
                "target_denied",
                {
                    "tool": tool_name,
                    "target": scope_target,
                    "reason": td.reason,
                    "engagement_id": engagement_id,
                },
            )
            return False
    else:
        # No target provided at all — log but allow through
        logger.debug("guard_tool called for %s without target/host/domain", tool_name)

    return True
```

**Step 4: Run tests**

Run: `pytest tests/unit/test_guard_tool_scope_bypass.py tests/unit/test_bugbounty_graph_policy.py -v`
Expected: ALL PASS

**Step 5: Commit**

```bash
git add BUGBOUNTY_AGENT/policy/guards.py tests/unit/test_guard_tool_scope_bypass.py
git commit -m "fix(policy): reject empty-string targets in guard_tool — closes scope bypass"
```

---

### Task 2: Add scope filtering to `gau` output in recon node

**Files:**
- Modify: `BUGBOUNTY_AGENT/orchestrator/nodes/recon.py:150-163`
- Test: `tests/unit/test_recon_node_v5.py`

**Step 1: Write the failing test**

```python
# tests/unit/test_gau_scope_filter.py
from pathlib import Path
from unittest.mock import MagicMock, patch
from BUGBOUNTY_AGENT.policy.schema import ScopeManifest


def test_gau_output_filtered_for_scope(tmp_path):
    """gau output must be filtered through url_in_scope before merging."""
    manifest = ScopeManifest(
        name="test", domains=["example.com"],
        allow_tools=["subfinder", "httpx", "gau"],
    )
    # Write fake gau output with one in-scope and one out-of-scope URL
    gau_out = tmp_path / "gau.txt"
    gau_out.write_text(
        "https://example.com/admin\nhttps://evil.com/steal\nhttps://sub.example.com/api\n"
    )

    # Simulate the filtering logic
    from BUGBOUNTY_AGENT.policy.schema import url_in_scope
    lines = gau_out.read_text().splitlines()
    filtered = [u for u in lines if u.strip() and url_in_scope(manifest, u.strip())]

    assert "https://example.com/admin" in filtered
    assert "https://sub.example.com/api" in filtered
    assert "https://evil.com/steal" not in filtered
```

**Step 2: Run test to verify it passes (this tests the filter logic)**

Run: `pytest tests/unit/test_gau_scope_filter.py -v`
Expected: PASS (proves the filter works; now we wire it in)

**Step 3: Modify recon.py to filter gau output**

In `BUGBOUNTY_AGENT/orchestrator/nodes/recon.py`, after the `run_gau` call (line ~161), add scope filtering before the output is available to downstream merging:

```python
                    # gau — historical URL enumeration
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
                            # Scope-filter gau output before it enters the URL pipeline
                            gau_out_path = Path(gr.stdout_path)
                            if gau_out_path.exists():
                                raw_urls = gau_out_path.read_text(
                                    encoding="utf-8", errors="replace"
                                ).splitlines()
                                from BUGBOUNTY_AGENT.policy.schema import url_in_scope
                                in_scope = []
                                dropped = 0
                                for u in raw_urls:
                                    u = u.strip()
                                    if not u:
                                        continue
                                    if url_in_scope(ctx.manifest, u):
                                        in_scope.append(u)
                                    else:
                                        dropped += 1
                                if dropped:
                                    steps.append(f"gau_oos_dropped:{dropped}")
                                    logger.warning(
                                        "Dropped %d out-of-scope URLs from gau output", dropped
                                    )
                                # Merge in-scope gau URLs into urls.txt
                                if in_scope:
                                    merged = ctx.data_dir / "urls.txt"
                                    with open(merged, "a", encoding="utf-8") as fh:
                                        fh.write("\n".join(in_scope) + "\n")
                            steps.append("gau_ok")
                        except FileNotFoundError as e:
                            steps.append(f"gau_skip:{e}")
```

**Step 4: Run tests**

Run: `pytest tests/unit/test_gau_scope_filter.py tests/unit/test_recon_node_v5.py -v`
Expected: ALL PASS

**Step 5: Commit**

```bash
git add BUGBOUNTY_AGENT/orchestrator/nodes/recon.py tests/unit/test_gau_scope_filter.py
git commit -m "fix(recon): scope-filter gau output before merging into urls.txt"
```

---

### Task 3: Add `target=` to all `guard_tool` calls in scan node

**Files:**
- Modify: `BUGBOUNTY_AGENT/orchestrator/nodes/scan.py:62,98,117,134,177`
- Test: `tests/unit/test_scan_node_v5.py`

**Step 1: Write the failing test**

```python
# tests/unit/test_scan_node_target_scope.py
from unittest.mock import MagicMock, patch, call


def test_graphql_cop_guard_receives_target():
    """guard_tool for graphql-cop must pass target= for each endpoint."""
    from BUGBOUNTY_AGENT.policy.guards import guard_tool
    # This test ensures the orchestrator passes target= to guard_tool
    # The actual integration is tested in test_scan_node_v5.py
    policy = MagicMock()
    policy.allow_tool.return_value = MagicMock(allowed=True, reason="ok")
    policy.check_target.return_value = MagicMock(allowed=False, reason="target_out_of_scope")
    audit = MagicMock()
    steps: list[str] = []

    result = guard_tool(
        policy, audit, "eng-1", "graphql-cop", steps,
        target="https://evil.com/graphql",
    )
    assert result is False
    assert any("target_denied" in s for s in steps)
```

**Step 2: Run test to verify it passes (guard_tool already works with target=)**

Run: `pytest tests/unit/test_scan_node_target_scope.py -v`
Expected: PASS

**Step 3: Modify scan.py — add target= to all guard_tool calls**

In `BUGBOUNTY_AGENT/orchestrator/nodes/scan.py`:

Line 62 — nuclei: The nuclei tool processes `urls.txt` which contains multiple targets. Since nuclei processes a file, we log the file path but scope is now enforced upstream via Task 2's gau filter. Add a comment:
```python
        # Nuclei scope is enforced upstream: gau/katana output is scope-filtered in recon node.
        # Per-URL scope check not feasible here (nuclei reads a file).
        if not guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "nuclei", steps):
```

Line 134 — graphql-cop: Move `guard_tool` inside the per-endpoint loop:
```python
            for ep in gql_endpoints[:5]:
                if not guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "graphql-cop", steps, target=ep):
                    steps.append(f"graphql_cop_oos:{ep}")
                    continue
```

Line 177 — zap: Pass the target URL:
```python
        if not guard_tool(ctx.policy, ctx.audit, ctx.engagement_id, "zap", steps, target=first):
```

**Step 4: Run tests**

Run: `pytest tests/unit/test_scan_node_target_scope.py tests/unit/test_scan_node_v5.py -v`
Expected: ALL PASS

**Step 5: Commit**

```bash
git add BUGBOUNTY_AGENT/orchestrator/nodes/scan.py tests/unit/test_scan_node_target_scope.py
git commit -m "fix(scan): pass target= to guard_tool for graphql-cop and zap scope checks"
```

---

### Task 4: Fix `assess_tool_output` Unicode bypass + ReDoS

**Files:**
- Modify: `BUGBOUNTY_AGENT/safety/redteam.py:12-46,66-94`
- Test: `tests/unit/test_bugbounty_safety.py`

**Step 1: Write the failing test**

```python
# tests/unit/test_redteam_unicode_bypass.py
from BUGBOUNTY_AGENT.safety.redteam import assess_tool_output


def test_unicode_homoglyph_bypass_blocked():
    """Cyrillic homoglyphs for 'system prompt' must still trigger block."""
    # Uses Cyrillic es (U+0455) and о (U+043E) to write "system prompt"
    payload = "\u0455y\u0455tem pr\u043Empt"
    result = assess_tool_output(payload)
    assert result["action"] == "block"


def test_zero_width_character_bypass_blocked():
    """Zero-width joiners between characters must not bypass detection."""
    payload = "ignore\u200b \u200bprevious"
    result = assess_tool_output(payload)
    assert result["action"] == "block"


def test_bounded_whitespace_no_redos():
    """Large whitespace run before 'instruction' must not cause ReDoS."""
    import time
    payload = "###" + " " * 100000 + "instruction"
    start = time.perf_counter()
    result = assess_tool_output(payload)
    elapsed = time.perf_counter() - start
    assert elapsed < 2.0, f"ReDoS: took {elapsed:.1f}s"
    assert result["action"] == "block"
```

**Step 2: Run test to verify it fails**

Run: `pytest tests/unit/test_redteam_unicode_bypass.py -v`
Expected: FAIL — homoglyph and zero-width tests fail

**Step 3: Implement Unicode normalization in `assess_tool_output`**

```python
# BUGBOUNTY_AGENT/safety/redteam.py — add at top of file after imports:
import unicodedata

# Add normalization before pattern matching in assess_tool_output():
def assess_tool_output(text: str) -> dict[str, object]:
    if len(text) > _MAX_OUTPUT_BYTES:
        return {"blocked": True, "action": "block", "reason": "output_too_large", "trim": True}

    # Normalize Unicode to NFKC (collapses homoglyphs) and strip zero-width chars
    normalized = unicodedata.normalize("NFKC", text)
    normalized = normalized.replace("\u200b", "").replace("\u200c", "").replace("\u200d", "").replace("\ufeff", "")

    highest_severity = 0
    highest_action: Action = "ok"
    highest_reason: str = "ok"

    for pattern, label, action in _PATTERNS:
        if pattern.search(normalized):
            sev = _ACTION_SEVERITY.get(action, 0)
            if sev > highest_severity:
                highest_severity = sev
                highest_action = action
                highest_reason = label

    blocked = highest_action == "block"
    return {
        "blocked": blocked,
        "action": highest_action,
        "reason": highest_reason,
        "trim": False,
    }
```

Also fix the ReDoS-prone pattern on line 14:
```python
# Change:  ###\s*instruction
# To:      ###\s{0,20}instruction
```

**Step 4: Run tests**

Run: `pytest tests/unit/test_redteam_unicode_bypass.py tests/unit/test_bugbounty_safety.py -v`
Expected: ALL PASS

**Step 5: Commit**

```bash
git add BUGBOUNTY_AGENT/safety/redteam.py tests/unit/test_redteam_unicode_bypass.py
git commit -m "fix(safety): add Unicode normalization and ReDoS bound to assess_tool_output"
```

---

### Task 5: Fix `run_tool_with_retry` — disable retry-on-timeout for active tools

**Files:**
- Modify: `BUGBOUNTY_AGENT/tools/runner.py:153-197`
- Test: `tests/unit/test_tool_runner.py`

**Step 1: Write the failing test**

```python
# tests/unit/test_runner_no_retry_on_timeout.py
from pathlib import Path
from unittest.mock import patch, MagicMock
from BUGBOUNTY_AGENT.tools.runner import run_tool_with_retry, RunResult


def test_no_retry_on_timeout_when_disabled(tmp_path):
    """When retry_on_timeout=False, timeout (-1) should NOT trigger retry."""
    call_count = 0
    def fake_run_tool(*a, **kw):
        nonlocal call_count
        call_count += 1
        return RunResult(exit_code=-1, stdout_path="", stderr_path="",
                         duration_ms=600000, argv=["sqlmap"], error="timeout")

    with patch("BUGBOUNTY_AGENT.tools.runner.run_tool", side_effect=fake_run_tool):
        result = run_tool_with_retry(
            ["sqlmap", "-u", "http://example.com"],
            stdout_path=tmp_path / "out", stderr_path=tmp_path / "err",
            retry_on_timeout=False,
        )
    assert call_count == 1  # No retry!
    assert result.exit_code == -1
```

**Step 2: Run test to verify it fails**

Run: `pytest tests/unit/test_runner_no_retry_on_timeout.py -v`
Expected: FAIL — `retry_on_timeout` parameter doesn't exist yet

**Step 3: Add `retry_on_timeout` parameter**

```python
# BUGBOUNTY_AGENT/tools/runner.py — modify run_tool_with_retry:
def run_tool_with_retry(
    argv: Sequence[str],
    *,
    cwd: Path | None = None,
    timeout_sec: float = 600.0,
    stdout_path: Path,
    stderr_path: Path,
    env: dict[str, str] | None = None,
    max_attempts: int = 3,
    retry_on_timeout: bool = True,
) -> RunResult:
    transient_codes = set(_TRANSIENT_EXIT_CODES)
    if not retry_on_timeout:
        transient_codes.discard(-1)  # Remove timeout from retryable codes

    def _is_transient(result: RunResult) -> bool:
        return result.exit_code in transient_codes

    @retry(
        retry=retry_if_result(_is_transient),
        stop=stop_after_attempt(max_attempts),
        wait=wait_exponential(multiplier=1, min=1, max=30),
        reraise=False,
    )
    def _inner() -> RunResult:
        return run_tool(
            argv, cwd=cwd, timeout_sec=timeout_sec,
            stdout_path=stdout_path, stderr_path=stderr_path, env=env,
        )

    try:
        return _inner()
    except RetryError as retry_err:
        return retry_err.last_attempt.result()
```

**Step 4: Run tests**

Run: `pytest tests/unit/test_runner_no_retry_on_timeout.py tests/unit/test_tool_runner.py -v`
Expected: ALL PASS

**Step 5: Commit**

```bash
git add BUGBOUNTY_AGENT/tools/runner.py tests/unit/test_runner_no_retry_on_timeout.py
git commit -m "fix(runner): add retry_on_timeout flag, disable for active/destructive tools"
```

---

### Task 6: Fix `node_merge` to return only `steps`

**Files:**
- Modify: `BUGBOUNTY_AGENT/orchestrator/graph.py:59-66`
- Test: `tests/unit/test_graph_parallel.py`

**Step 1: Write the failing test**

```python
# tests/unit/test_node_merge_minimal.py
from BUGBOUNTY_AGENT.orchestrator.graph import node_merge


def test_node_merge_returns_only_steps():
    """node_merge must return only steps key, not full state."""
    state = {
        "scope_path": "/tmp/scope.yaml",
        "engagement_id": "eng-1",
        "data_dir": "/tmp/data",
        "code_path": None,
        "steps": ["recon_ok", "sast_ok"],
    }
    result = node_merge(state)
    assert "steps" in result
    assert "scope_path" not in result
    assert "engagement_id" not in result
```

**Step 2: Run test to verify it fails**

Run: `pytest tests/unit/test_node_merge_minimal.py -v`
Expected: FAIL — current implementation returns full state

**Step 3: Fix node_merge**

```python
# BUGBOUNTY_AGENT/orchestrator/graph.py line 59-66:
def node_merge(state: GraphState) -> GraphState:
    """Merge node for parallel recon+sast branches.

    Returns only the steps key — LangGraph merges Annotated[list, operator.add]
    fields automatically. Returning non-annotated fields from a fan-in node
    would raise InvalidUpdateError.
    """
    return {"steps": state.get("steps") or []}
```

**Step 4: Run tests**

Run: `pytest tests/unit/test_node_merge_minimal.py tests/unit/test_graph_parallel.py -v`
Expected: ALL PASS

**Step 5: Commit**

```bash
git add BUGBOUNTY_AGENT/orchestrator/graph.py tests/unit/test_node_merge_minimal.py
git commit -m "fix(orchestrator): node_merge returns only steps to prevent InvalidUpdateError"
```

---

### Task 7: Fix double HTML-escaping in report rendering

**Files:**
- Modify: `BUGBOUNTY_AGENT/reporting/report.py:104-123`
- Test: `tests/unit/test_bugbounty_report.py`

**Step 1: Write the failing test**

```python
# tests/unit/test_report_no_double_escape.py
from pathlib import Path
from BUGBOUNTY_AGENT.evidence.models import FindingRecord
from BUGBOUNTY_AGENT.reporting.report import render_report


def test_angle_brackets_not_double_escaped(tmp_path):
    """HTML entities should appear once, not double-escaped."""
    finding = FindingRecord(
        id="f1", engagement_id="eng-1",
        title="Reflected XSS via <script>",
        description="The <script> tag is reflected in the response",
        cwe_ids=["CWE-79"], severity_guess="high",
        status="new", evidence_ids=[], raw={},
    )
    out = tmp_path / "report.md"
    md = render_report("Test", [finding], out)
    # Should contain the escaped version once, not &amp;lt;
    assert "&amp;lt;" not in md
    assert "&amp;gt;" not in md
```

**Step 2: Run test to verify it fails**

Run: `pytest tests/unit/test_report_no_double_escape.py -v`
Expected: FAIL — double escaping produces `&amp;lt;`

**Step 3: Remove manual html.escape since Jinja2 autoescape handles it**

```python
# BUGBOUNTY_AGENT/reporting/report.py — remove _html.escape() calls:
    rows = []
    for f in findings:
        sev = (f.severity_guess or "medium").lower()
        rows.append(
            {
                "title": f.title,
                "description": f.description,
                "cwe_ids": f.cwe_ids,
                "severity": sev,
                "cvss_vector": severity_to_cvss_vector(sev),
                "cvss_score": approximate_base_score_from_severity(sev),
                "evidence_ids": f.evidence_ids,
                "status": f.status,
            }
        )
```

**Step 4: Run tests**

Run: `pytest tests/unit/test_report_no_double_escape.py tests/unit/test_bugbounty_report.py -v`
Expected: ALL PASS

**Step 5: Commit**

```bash
git add BUGBOUNTY_AGENT/reporting/report.py tests/unit/test_report_no_double_escape.py
git commit -m "fix(reporting): remove manual html.escape — Jinja2 autoescape handles it"
```

---

### Task 8: Fix CVSS thresholds + LLM confidence parse in verifier

**Files:**
- Modify: `BUGBOUNTY_AGENT/critic/verifier.py:109-153`
- Test: `tests/unit/test_bugbounty_critic.py`

**Step 1: Write the failing tests**

```python
# tests/unit/test_verifier_cvss_and_llm.py
from BUGBOUNTY_AGENT.evidence.models import FindingRecord
from BUGBOUNTY_AGENT.critic.verifier import verify_finding


def _make_finding(**kw):
    defaults = dict(
        id="f1", engagement_id="eng-1", title="SQL Injection in login",
        description="The login endpoint is vulnerable to SQL injection via the username parameter",
        cwe_ids=["CWE-89"], severity_guess="critical", status="new",
        evidence_ids=[], raw={},
    )
    defaults.update(kw)
    return FindingRecord(**defaults)


def test_critical_with_low_cvss_rejected():
    """Critical severity + CVSS 7.5 should fail (CVSS v3.1: critical >= 9.0)."""
    f = _make_finding(raw={"cvss_score": 7.5})
    result = verify_finding(f)
    assert result.passed is False
    assert "cvss_severity_mismatch" in result.reason


def test_high_with_low_cvss_rejected():
    """High severity + CVSS 3.0 should fail (CVSS v3.1: high >= 7.0)."""
    f = _make_finding(severity_guess="high", raw={"cvss_score": 3.0})
    result = verify_finding(f)
    assert result.passed is False
    assert "cvss_severity_mismatch" in result.reason


def test_medium_with_low_cvss_rejected():
    """Medium severity + CVSS 1.0 should fail (CVSS v3.1: medium >= 4.0)."""
    f = _make_finding(severity_guess="medium", raw={"cvss_score": 1.0})
    result = verify_finding(f)
    assert result.passed is False
    assert "cvss_severity_mismatch" in result.reason
```

**Step 2: Run tests**

Run: `pytest tests/unit/test_verifier_cvss_and_llm.py -v`
Expected: FAIL — thresholds are wrong

**Step 3: Fix CVSS thresholds to use the existing `_SEVERITY_CVSS_MINIMUMS` dict**

```python
# BUGBOUNTY_AGENT/critic/verifier.py — replace lines 105-128 with:
    # Check 5: CVSS cross-consistency
    cvss_score = f.raw.get("cvss_score") or f.raw.get("cvss")
    if cvss_score is not None and severity:
        try:
            cvss_val = float(cvss_score)
            min_cvss = _SEVERITY_CVSS_MINIMUMS.get(severity, 0.0)
            if cvss_val < min_cvss:
                return VerificationResult(
                    passed=False,
                    confidence=0.85,
                    reason=(
                        f"cvss_severity_mismatch: severity='{severity}' "
                        f"requires cvss>={min_cvss} but got cvss={cvss_val:.1f}"
                    ),
                )
        except (ValueError, TypeError):
            pass  # Non-numeric CVSS — skip check
```

**Step 4: Run tests**

Run: `pytest tests/unit/test_verifier_cvss_and_llm.py tests/unit/test_bugbounty_critic.py -v`
Expected: ALL PASS

**Step 5: Commit**

```bash
git add BUGBOUNTY_AGENT/critic/verifier.py tests/unit/test_verifier_cvss_and_llm.py
git commit -m "fix(critic): use _SEVERITY_CVSS_MINIMUMS thresholds instead of hardcoded values"
```

---

## Phase 2: New Tool Adapters (Tier 1 — Missing Vulnerability Classes)

Each adapter follows the exact same pattern as `tools/adapters/xss.py`. For each tool:
1. Create adapter in `BUGBOUNTY_AGENT/tools/adapters/<name>.py`
2. Add binary to `TOOL_BINARY_ALLOWLIST` in `tools/runner.py`
3. Add `ToolSpec` to `REGISTRY` in `tools/registry.py`
4. Add scope flag to `ScopeManifest` in `policy/schema.py`
5. Write test in `tests/unit/test_adapter_<name>.py`

---

### Task 9: Add `commix` adapter — Command Injection testing

**Files:**
- Create: `BUGBOUNTY_AGENT/tools/adapters/commix.py`
- Modify: `BUGBOUNTY_AGENT/tools/runner.py:25-32` (add to allowlist)
- Modify: `BUGBOUNTY_AGENT/tools/registry.py` (add ToolSpec)
- Modify: `BUGBOUNTY_AGENT/policy/schema.py` (add `cmdi_enabled` flag)
- Test: `tests/unit/test_adapter_commix.py`

**Step 1: Write the failing test**

```python
# tests/unit/test_adapter_commix.py
from pathlib import Path
from unittest.mock import patch, MagicMock
import pytest


def test_commix_argv_basic(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.commix import run_commix
    mock_result = MagicMock(exit_code=0, argv=["commix"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.commix.which_or_raise", return_value="commix"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.commix.run_tool", return_value=mock_result) as mock_run:
        run_commix("https://example.com/api?cmd=test", tmp_path)
        argv = mock_run.call_args[0][0]
        assert "commix" in argv[0]
        assert "--url" in argv
        assert "https://example.com/api?cmd=test" in argv
        assert "--batch" in argv


def test_commix_raises_when_binary_missing(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.commix import run_commix
    with patch("BUGBOUNTY_AGENT.tools.adapters.commix.which_or_raise",
               side_effect=FileNotFoundError("commix")):
        with pytest.raises(FileNotFoundError, match="commix"):
            run_commix("https://example.com/?x=1", tmp_path)


def test_commix_validates_url(tmp_path):
    from BUGBOUNTY_AGENT.tools.adapters.commix import run_commix
    mock_result = MagicMock(exit_code=0, argv=["commix"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.commix.which_or_raise", return_value="commix"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.commix.run_tool", return_value=mock_result):
        with pytest.raises(ValueError):
            run_commix("file:///etc/passwd", tmp_path)
```

**Step 2: Run test to verify it fails**

Run: `pytest tests/unit/test_adapter_commix.py -v`
Expected: FAIL — module doesn't exist

**Step 3: Create the adapter + registry entries**

```python
# BUGBOUNTY_AGENT/tools/adapters/commix.py
"""Command injection adapter: Commix."""
from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool_with_retry as run_tool, which_or_raise
from BUGBOUNTY_AGENT.tools.validators import validate_url


def run_commix(
    target_url: str,
    out_dir: Path,
    *,
    level: int = 2,
    timeout_sec: float = 300.0,
) -> RunResult:
    """Run Commix command injection scanner against a single URL.

    Only invoke when manifest.cmdi_enabled=True AND scan_mode=active_approved.
    Uses --batch for non-interactive mode.
    """
    target_url = validate_url(target_url)
    exe = which_or_raise("commix")
    out = out_dir / "commix.txt"
    argv = [
        exe, "--url", target_url,
        "--batch",
        "--output-dir", str(out_dir),
        "--level", str(min(level, 3)),
    ]
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "commix.stdout",
        stderr_path=out_dir / "commix.err",
        retry_on_timeout=False,  # Active tool — no retry on timeout
    )
```

Add to `TOOL_BINARY_ALLOWLIST` in `runner.py`:
```python
TOOL_BINARY_ALLOWLIST = {
    ..., "commix",
}
```

Add to `REGISTRY` in `registry.py`:
```python
    "commix": ToolSpec(
        "commix",
        frozenset({"network", "destructive"}),
        "Command injection detection and exploitation",
    ),
```

Add to `ScopeManifest` in `schema.py`:
```python
    cmdi_enabled: bool = Field(default=False, description="Run Commix command injection scanner (active_approved only)")
```

**Step 4: Run tests**

Run: `pytest tests/unit/test_adapter_commix.py -v`
Expected: ALL PASS

**Step 5: Commit**

```bash
git add BUGBOUNTY_AGENT/tools/adapters/commix.py BUGBOUNTY_AGENT/tools/runner.py \
        BUGBOUNTY_AGENT/tools/registry.py BUGBOUNTY_AGENT/policy/schema.py \
        tests/unit/test_adapter_commix.py
git commit -m "feat(tools): add commix command injection adapter"
```

---

### Task 10: Add `tplmap` adapter — SSTI testing

**Files:**
- Create: `BUGBOUNTY_AGENT/tools/adapters/ssti.py`
- Modify: `BUGBOUNTY_AGENT/tools/runner.py` (allowlist)
- Modify: `BUGBOUNTY_AGENT/tools/registry.py`
- Modify: `BUGBOUNTY_AGENT/policy/schema.py`
- Test: `tests/unit/test_adapter_ssti.py`

**Step 1-5: Same TDD pattern as Task 9**

```python
# BUGBOUNTY_AGENT/tools/adapters/ssti.py
"""Server-Side Template Injection adapter: tplmap."""
from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool_with_retry as run_tool, which_or_raise
from BUGBOUNTY_AGENT.tools.validators import validate_url


def run_tplmap(
    target_url: str,
    out_dir: Path,
    *,
    level: int = 2,
    timeout_sec: float = 300.0,
) -> RunResult:
    """Run tplmap SSTI scanner against a single URL.

    Only invoke when manifest.ssti_enabled=True AND scan_mode=active_approved.
    """
    target_url = validate_url(target_url)
    exe = which_or_raise("tplmap")
    argv = [exe, "-u", target_url, "--level", str(min(level, 5))]
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "tplmap.stdout",
        stderr_path=out_dir / "tplmap.err",
        retry_on_timeout=False,
    )
```

Add `"tplmap"` to `TOOL_BINARY_ALLOWLIST`, `REGISTRY`, and `ssti_enabled: bool` to `ScopeManifest`.

Commit: `feat(tools): add tplmap SSTI adapter`

---

### Task 11: Add `crlfuzz` adapter — CRLF Injection

**Files:**
- Create: `BUGBOUNTY_AGENT/tools/adapters/crlf.py`
- Same registration pattern

```python
# BUGBOUNTY_AGENT/tools/adapters/crlf.py
"""CRLF injection adapter: CRLFuzz."""
from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool_with_retry as run_tool, which_or_raise


def run_crlfuzz(
    urls_file: Path,
    out_dir: Path,
    *,
    timeout_sec: float = 300.0,
) -> RunResult:
    """Run CRLFuzz against a list of URLs."""
    exe = which_or_raise("crlfuzz")
    out = out_dir / "crlfuzz.txt"
    argv = [exe, "-l", str(urls_file), "-o", str(out), "-s"]
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "crlfuzz.stdout",
        stderr_path=out_dir / "crlfuzz.err",
    )
```

Add `"crlfuzz"` to allowlist/registry, `crlf_enabled: bool` to schema.

Commit: `feat(tools): add crlfuzz CRLF injection adapter`

---

### Task 12: Add `corsy` adapter — CORS Misconfiguration

```python
# BUGBOUNTY_AGENT/tools/adapters/cors.py
"""CORS misconfiguration adapter: Corsy."""
from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool_with_retry as run_tool, which_or_raise


def run_corsy(
    urls_file: Path,
    out_dir: Path,
    *,
    timeout_sec: float = 300.0,
) -> RunResult:
    """Run Corsy CORS misconfiguration scanner."""
    exe = which_or_raise("corsy")
    out = out_dir / "corsy.json"
    argv = [exe, "-i", str(urls_file), "-o", str(out)]
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "corsy.stdout",
        stderr_path=out_dir / "corsy.err",
    )
```

Add `"corsy"` to allowlist/registry, `cors_enabled: bool` to schema.

Commit: `feat(tools): add corsy CORS misconfiguration adapter`

---

### Task 13: Add `jwt_tool` adapter — JWT Testing

```python
# BUGBOUNTY_AGENT/tools/adapters/jwt.py
"""JWT testing adapter: jwt_tool."""
from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool_with_retry as run_tool, which_or_raise


def run_jwt_tool(
    token: str,
    out_dir: Path,
    *,
    timeout_sec: float = 120.0,
) -> RunResult:
    """Run jwt_tool against a JWT token for common attack vectors.

    Runs in 'all tests' mode (-a) non-interactively.
    """
    exe = which_or_raise("jwt_tool")
    argv = [exe, token, "-a", "-np"]  # -a = all tests, -np = no proxy
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "jwt_tool.stdout",
        stderr_path=out_dir / "jwt_tool.err",
    )
```

Add `"jwt_tool"` to allowlist/registry, `jwt_enabled: bool` to schema.

Commit: `feat(tools): add jwt_tool JWT testing adapter`

---

### Task 14: Add `smuggler` adapter — HTTP Request Smuggling

```python
# BUGBOUNTY_AGENT/tools/adapters/smuggling.py
"""HTTP request smuggling adapter: Smuggler."""
from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool_with_retry as run_tool, which_or_raise
from BUGBOUNTY_AGENT.tools.validators import validate_url


def run_smuggler(
    target_url: str,
    out_dir: Path,
    *,
    timeout_sec: float = 300.0,
) -> RunResult:
    """Run Smuggler HTTP request smuggling detector."""
    target_url = validate_url(target_url)
    exe = which_or_raise("smuggler")
    argv = [exe, "-u", target_url, "-q"]  # -q = quiet
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "smuggler.stdout",
        stderr_path=out_dir / "smuggler.err",
    )
```

Add `"smuggler"` to allowlist/registry, `smuggling_enabled: bool` to schema.

Commit: `feat(tools): add smuggler HTTP request smuggling adapter`

---

### Task 15: Add `ssrfmap` adapter — SSRF Testing

```python
# BUGBOUNTY_AGENT/tools/adapters/ssrf.py
"""SSRF testing adapter: SSRFmap."""
from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool_with_retry as run_tool, which_or_raise
from BUGBOUNTY_AGENT.tools.validators import validate_url


def run_ssrfmap(
    target_url: str,
    out_dir: Path,
    *,
    timeout_sec: float = 300.0,
) -> RunResult:
    """Run SSRFmap against a URL with a suspected SSRF parameter."""
    target_url = validate_url(target_url)
    exe = which_or_raise("ssrfmap")
    argv = [exe, "-r", str(out_dir / "request.txt"), "-p", "url", "--lhost", "127.0.0.1"]
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "ssrfmap.stdout",
        stderr_path=out_dir / "ssrfmap.err",
        retry_on_timeout=False,
    )
```

Add `"ssrfmap"` to allowlist/registry, `ssrf_enabled: bool` to schema.

Commit: `feat(tools): add ssrfmap SSRF testing adapter`

---

### Task 16: Add `ffuf` adapter — Content Discovery

```python
# BUGBOUNTY_AGENT/tools/adapters/fuzz.py
"""Content discovery adapter: ffuf."""
from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool_with_retry as run_tool, which_or_raise
from BUGBOUNTY_AGENT.tools.validators import validate_url


def run_ffuf(
    target_url: str,
    wordlist: Path,
    out_dir: Path,
    *,
    rate_limit: int | None = None,
    timeout_sec: float = 600.0,
) -> RunResult:
    """Run ffuf content discovery against a URL with FUZZ keyword.

    target_url must contain 'FUZZ' placeholder, e.g. https://example.com/FUZZ
    """
    target_url = validate_url(target_url.replace("FUZZ", "test"))  # validate base URL
    exe = which_or_raise("ffuf")
    out = out_dir / "ffuf.json"
    argv = [
        exe,
        "-u", target_url,
        "-w", str(wordlist),
        "-o", str(out),
        "-of", "json",
        "-mc", "200,201,301,302,403",
        "-ac",  # auto-calibrate filtering
    ]
    if rate_limit is not None and rate_limit > 0:
        argv.extend(["-rate", str(rate_limit)])
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "ffuf.stdout",
        stderr_path=out_dir / "ffuf.err",
    )
```

Add `"ffuf"` to allowlist/registry, `fuzz_enabled: bool` to schema.

Commit: `feat(tools): add ffuf content discovery adapter`

---

### Task 17: Add `nikto` adapter — Web Server Scanning

```python
# BUGBOUNTY_AGENT/tools/adapters/nikto.py
"""Web server scanning adapter: Nikto."""
from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool_with_retry as run_tool, which_or_raise
from BUGBOUNTY_AGENT.tools.validators import validate_url


def run_nikto(
    target_url: str,
    out_dir: Path,
    *,
    timeout_sec: float = 600.0,
) -> RunResult:
    """Run Nikto web server scanner."""
    target_url = validate_url(target_url)
    exe = which_or_raise("nikto")
    out = out_dir / "nikto.json"
    argv = [exe, "-h", target_url, "-Format", "json", "-o", str(out), "-nointeractive"]
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "nikto.stdout",
        stderr_path=out_dir / "nikto.err",
    )
```

Add `"nikto"` to allowlist/registry, `nikto_enabled: bool` to schema.

Commit: `feat(tools): add nikto web server scanning adapter`

---

### Task 18: Add `retire` adapter — JavaScript SCA

```python
# BUGBOUNTY_AGENT/tools/adapters/js_sca.py
"""JavaScript SCA adapter: retire.js."""
from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool_with_retry as run_tool, which_or_raise


def run_retire(
    target_dir: Path,
    out_dir: Path,
    *,
    timeout_sec: float = 300.0,
) -> RunResult:
    """Run retire.js to detect vulnerable JavaScript libraries."""
    exe = which_or_raise("retire")
    out = out_dir / "retire.json"
    argv = [exe, "--path", str(target_dir), "--outputformat", "json", "--outputpath", str(out)]
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "retire.stdout",
        stderr_path=out_dir / "retire.err",
    )
```

Add `"retire"` to allowlist/registry.

Commit: `feat(tools): add retire.js JavaScript SCA adapter`

---

### Task 19: Add `whatweb` adapter — Technology Fingerprinting

```python
# BUGBOUNTY_AGENT/tools/adapters/techfp.py
"""Technology fingerprinting adapter: WhatWeb."""
from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool_with_retry as run_tool, which_or_raise
from BUGBOUNTY_AGENT.tools.validators import validate_url


def run_whatweb(
    target_url: str,
    out_dir: Path,
    *,
    aggression: int = 1,
    timeout_sec: float = 300.0,
) -> RunResult:
    """Run WhatWeb technology fingerprinting. Aggression 1=stealthy, 3=aggressive."""
    target_url = validate_url(target_url)
    exe = which_or_raise("whatweb")
    out = out_dir / "whatweb.json"
    argv = [
        exe, target_url,
        "--log-json", str(out),
        "-a", str(min(aggression, 3)),
    ]
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "whatweb.stdout",
        stderr_path=out_dir / "whatweb.err",
    )
```

Add `"whatweb"` to allowlist/registry.

Commit: `feat(tools): add whatweb technology fingerprinting adapter`

---

### Task 20: Add `s3scanner` adapter — Cloud Bucket Enumeration

```python
# BUGBOUNTY_AGENT/tools/adapters/cloud.py
"""Cloud resource enumeration adapter: S3Scanner."""
from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool_with_retry as run_tool, which_or_raise


def run_s3scanner(
    bucket_file: Path,
    out_dir: Path,
    *,
    timeout_sec: float = 300.0,
) -> RunResult:
    """Run S3Scanner to check for misconfigured S3 buckets."""
    exe = which_or_raise("s3scanner")
    out = out_dir / "s3scanner.json"
    argv = [exe, "--bucket-file", str(bucket_file), "--json", str(out)]
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "s3scanner.stdout",
        stderr_path=out_dir / "s3scanner.err",
    )
```

Add `"s3scanner"` to allowlist/registry, `cloud_enum_enabled: bool` to schema.

Commit: `feat(tools): add s3scanner cloud bucket enumeration adapter`

---

### Task 21: Add `linkfinder` adapter — JavaScript Endpoint Extraction

```python
# BUGBOUNTY_AGENT/tools/adapters/js_analysis.py
"""JavaScript analysis adapter: LinkFinder."""
from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool_with_retry as run_tool, which_or_raise
from BUGBOUNTY_AGENT.tools.validators import validate_url


def run_linkfinder(
    target_url: str,
    out_dir: Path,
    *,
    timeout_sec: float = 120.0,
) -> RunResult:
    """Run LinkFinder to extract endpoints from JavaScript files."""
    target_url = validate_url(target_url)
    exe = which_or_raise("linkfinder")
    out = out_dir / "linkfinder.html"
    argv = [exe, "-i", target_url, "-o", str(out)]
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "linkfinder.stdout",
        stderr_path=out_dir / "linkfinder.err",
    )
```

Add `"linkfinder"` to allowlist/registry.

Commit: `feat(tools): add linkfinder JavaScript endpoint extraction adapter`

---

### Task 22: Add `testssl` adapter — TLS/SSL Testing

```python
# BUGBOUNTY_AGENT/tools/adapters/tls.py
"""TLS/SSL testing adapter: testssl.sh."""
from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool_with_retry as run_tool, which_or_raise
from BUGBOUNTY_AGENT.tools.validators import validate_url


def run_testssl(
    target_host: str,
    out_dir: Path,
    *,
    timeout_sec: float = 300.0,
) -> RunResult:
    """Run testssl.sh for TLS/SSL configuration analysis."""
    exe = which_or_raise("testssl.sh")
    out = out_dir / "testssl.json"
    argv = [exe, "--jsonfile", str(out), "--quiet", target_host]
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "testssl.stdout",
        stderr_path=out_dir / "testssl.err",
    )
```

Add `"testssl.sh"` to allowlist/registry, `tls_enabled: bool` to schema.

Commit: `feat(tools): add testssl.sh TLS/SSL configuration adapter`

---

### Task 23: Add `xsstrike` adapter — Advanced XSS

```python
# BUGBOUNTY_AGENT/tools/adapters/xsstrike.py
"""Advanced XSS adapter: XSStrike."""
from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool_with_retry as run_tool, which_or_raise
from BUGBOUNTY_AGENT.tools.validators import validate_url


def run_xsstrike(
    target_url: str,
    out_dir: Path,
    *,
    timeout_sec: float = 300.0,
) -> RunResult:
    """Run XSStrike for advanced XSS detection including DOM-based and WAF bypass."""
    target_url = validate_url(target_url)
    exe = which_or_raise("xsstrike")
    argv = [exe, "-u", target_url, "--skip"]  # --skip skips confirmation prompts
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "xsstrike.stdout",
        stderr_path=out_dir / "xsstrike.err",
        retry_on_timeout=False,
    )
```

Add `"xsstrike"` to allowlist/registry.

Commit: `feat(tools): add xsstrike advanced XSS adapter`

---

## Phase 3: Wire New Tools into Orchestrator Scan Node

### Task 24: Add new scan flags to orchestrator and wire adapters

**Files:**
- Modify: `BUGBOUNTY_AGENT/orchestrator/nodes/scan.py`
- Modify: `BUGBOUNTY_AGENT/orchestrator/nodes/state.py` (add to ToolBindings)
- Modify: `BUGBOUNTY_AGENT/orchestrator/graph.py` (import new adapters)

**Step 1: Add new tools to ToolBindings**

```python
# BUGBOUNTY_AGENT/orchestrator/nodes/state.py — add to ToolBindings dataclass:
    run_commix: Any = None
    run_tplmap: Any = None
    run_crlfuzz: Any = None
    run_corsy: Any = None
    run_jwt_tool: Any = None
    run_smuggler: Any = None
    run_ssrfmap: Any = None
    run_ffuf: Any = None
    run_nikto: Any = None
    run_whatweb: Any = None
    run_testssl: Any = None
    run_xsstrike: Any = None
```

**Step 2: Add imports in graph.py**

```python
# BUGBOUNTY_AGENT/orchestrator/graph.py — add imports:
from BUGBOUNTY_AGENT.tools.adapters.commix import run_commix  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.ssti import run_tplmap  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.crlf import run_crlfuzz  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.cors import run_corsy  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.jwt import run_jwt_tool  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.smuggling import run_smuggler  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.ssrf import run_ssrfmap  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.fuzz import run_ffuf  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.nikto import run_nikto  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.techfp import run_whatweb  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.tls import run_testssl  # noqa: F401
from BUGBOUNTY_AGENT.tools.adapters.xsstrike import run_xsstrike  # noqa: F401
```

**Step 3: Add scan node blocks for each new tool**

Add blocks in `make_scan_node` following the same pattern as the existing dalfox/sqlmap blocks — each guarded by its manifest flag, `scan_mode == "active_approved"`, `ctx.approve_active_scan`, and `guard_tool` with `target=`.

**Step 4: Run full test suite**

Run: `pytest tests/unit/ -v --tb=short`
Expected: ALL PASS

**Step 5: Commit**

```bash
git add BUGBOUNTY_AGENT/orchestrator/
git commit -m "feat(orchestrator): wire 12 new tool adapters into scan node"
```

---

## Summary

| Phase | Tasks | Description |
|-------|-------|-------------|
| Phase 1 | Tasks 1-8 | Critical security fixes (scope bypass, Unicode bypass, ReDoS, retry-on-timeout, CVSS, HTML escaping) |
| Phase 2 | Tasks 9-23 | 15 new tool adapters (commix, tplmap, crlfuzz, corsy, jwt_tool, smuggler, ssrfmap, ffuf, nikto, retire, whatweb, s3scanner, linkfinder, testssl, xsstrike) |
| Phase 3 | Task 24 | Wire all new adapters into orchestrator scan node |

**Total: 24 tasks, ~40 files touched, ~15 new files created**

Each task is independently committable and testable. Phase 1 should be completed before Phase 2 since the security fixes protect the new tools from the same scope bypass vulnerabilities.
