# BugBounty-Agent v5.0.0: Production Upgrade Design

**Date:** 2026-04-01
**Status:** Approved
**Scope:** Power Researcher configuration — CLI-first, single-user / small team (2-3 hunters)
**Approach:** Deep integration — swap in best-of-breed components, stay CLI-native, maximize finding yield

---

## Overview

v5.0.0 compresses the best tools and models from the 2025 bug-bounty ecosystem into the existing architecture.
Every component upgrade was selected from GitHub stars > 1k, active maintenance, and proven yield improvement.

The architecture does **not** change: LangGraph DAG, PolicyEngine, AuditLog, EvidenceStore all unchanged.
v5 is a component-upgrade + capability-expansion, not a rewrite.

---

## Upgrade Summary by Layer

| Layer | Current | v5 |
|---|---|---|
| Recon | subfinder + dnsx + katana | BBOT (subfinder/dnsx/katana absorbed) + gau + Arjun + GoWitness + Chaos API + certstream |
| DAST | nuclei + ZAP + naabu | + Dalfox (XSS) + sqlmap (SQLi) + graphql-cop + InQL + interactsh (OOB) |
| Traffic analysis | pyshark (passive only) | + mitmproxy (Python addon, headless mitmdump) + proxify |
| SAST | semgrep + gitleaks | + TruffleHog v3 (verified creds, 800+ detectors) |
| ML/NER | SecureBERT 2.0-NER (5 entities) | SecureModernBERT-NER (22 entities, attack-vector/SecureModernBERT-NER) |
| Local LLM | Qwen2.5-Coder-7B | + Foundation-Sec-8B (fdtn-ai/Foundation-Sec-8B) as primary security model |
| RAG embeddings | sentence-transformers default | nomic-ai/nomic-embed-code (beats Voyage Code 3) |
| Training data | BigVul | DiverseVul (18,945 fns, 150 CWEs) + CVEfixes (211K stmts) |
| CVE intelligence | Shodan + VirusTotal + Censys | + NVD API v2 (nvdlib) + EPSS API + CISA KEV catalog |
| Safety | 2 assess patterns | 15+ patterns, OOB interactsh detection, credential leak check |
| Observability | structlog | + OpenTelemetry spans + Prometheus metrics + health endpoint |

---

## Architecture (unchanged skeleton, upgraded internals)

```
bb-agent chat / bb-agent run / bb-agent run-auto
        ↓
  EngagementBrain
   ├─ ReconOrchestrator       ← BBOT + gau + Arjun + GoWitness + Chaos API
   ├─ ScanOrchestrator        ← nuclei + Dalfox + sqlmap + graphql-cop + interactsh
   ├─ TrafficAnalyzer         ← mitmproxy addon + proxify JSONL
   ├─ SASTOrchestrator        ← semgrep + TruffleHog v3
   ├─ CVEIntelEngine          ← NVD v2 + EPSS + CISA KEV + Shodan + VT + Censys (Redis-cached)
   ├─ MLEngine                ← SecureModernBERT-NER + nomic-embed-code + ChromaDB
   ├─ ModelRouter             ← Foundation-Sec-8B (Ollama) → Claude API fallback
   ├─ TrainingPipeline        ← DiverseVul + CVEfixes + platform feedback → QLoRA
   └─ ObservabilityStack      ← OpenTelemetry + Prometheus + structlog
```

**Preserved unchanged:** `PolicyEngine`, `AuditLog`, `EvidenceStore`, `ScopeManifest`,
`guard_tool()`, `assess_tool_output()` (extended, not replaced), chat REPL, platform adapters.

---

## Section 1: Recon Layer Upgrade

### BBOT Integration

**Why:** 20-50% more subdomain coverage than subfinder alone. 80+ modules. BadSecrets built in.
Python-native (not subprocess), runs in-process via `bbot.Scanner` API.

```python
# BUGBOUNTY_AGENT/tools/adapters/bbot_scan.py
from bbot.scanner import Scanner

async def run_bbot(domain: str, out_dir: Path, *,
                   modules: list[str] | None = None,
                   rate_limit: int | None = None) -> RunResult:
    """Run BBOT scanner via Python API (not subprocess)."""
    default_modules = ["subdomain-enum", "httpx", "badsecrets", "nuclei"]
    scanner = Scanner(domain, modules=modules or default_modules,
                      output_modules=["json"], output_dir=str(out_dir))
    async for event in scanner.async_start():
        ...  # stream events to evidence store
```

BBOT **replaces** the standalone subfinder + dnsx + katana calls.
Existing `run_subfinder()` / `run_dnsx()` / `run_katana()` remain as fallbacks if BBOT not installed.

### Additional Recon Tools (subprocess adapters)

**`BUGBOUNTY_AGENT/tools/adapters/url_enum.py`**
```python
def run_gau(domain: str, out_dir: Path, *,
            providers: list[str] | None = None,
            timeout_sec: float = 300.0) -> RunResult
# gau <domain> --json --o gau.jsonl
# Pulls historical URLs from Wayback, AlienVault OTX, Common Crawl, URLScan
# High-value: surfaces forgotten endpoints, old API versions
```

**`BUGBOUNTY_AGENT/tools/adapters/param_discovery.py`**
```python
def run_arjun(urls_file: Path, out_dir: Path, *,
              rate_limit: int | None = None,
              timeout_sec: float = 600.0) -> RunResult
# arjun -i <urls> -oJ arjun.json --stable
```

**`BUGBOUNTY_AGENT/tools/adapters/screenshot.py`**
```python
def run_gowitness(urls_file: Path, out_dir: Path, *,
                  threads: int = 4,
                  timeout_sec: float = 600.0) -> RunResult
# gowitness scan file -f <urls> --screenshot-path <out_dir>/screenshots
# Screenshots saved as evidence blobs, linked to asset records
```

**`BUGBOUNTY_AGENT/tools/adapters/cert_transparency.py`**
```python
async def stream_certstream(domain: str, out_dir: Path,
                             duration_sec: float = 60.0) -> list[str]
# Live subdomain discovery via certificate transparency
# certstream-python (low-footprint websocket client)
```

**`BUGBOUNTY_AGENT/tools/adapters/chaos_api.py`**
```python
def fetch_chaos_subdomains(program_handle: str, out_dir: Path) -> list[str]
# ProjectDiscovery Chaos API (CHAOS_API_KEY env)
# Largest bug bounty subdomain dataset — returns instantly for known programs
```

### Recon Graph Node Changes

`make_recon_node()` in `graph.py`:
1. Try BBOT first (if installed) → single call covers subfinder/dnsx/katana
2. Fallback: existing subfinder → httpx → dnsx → katana chain
3. After hosts discovered: run `gau` + `arjun` (parameter discovery)
4. Run `gowitness` for visual recon
5. If `chaos_enabled` in manifest: `fetch_chaos_subdomains()`
6. If `certstream_enabled` in manifest: `stream_certstream()` for 60s

---

## Section 2: DAST / Scanning Upgrade

### XSS: Dalfox

```python
# BUGBOUNTY_AGENT/tools/adapters/xss.py
def run_dalfox(urls_file: Path, out_dir: Path, *,
               blind_xss_callback: str | None = None,
               rate_limit: int | None = None,
               timeout_sec: float = 600.0) -> RunResult
# dalfox file <urls> -o dalfox.json --format json [--blind <callback>]
# Only on active_approved scan mode
```

### SQL Injection: sqlmap

```python
# BUGBOUNTY_AGENT/tools/adapters/sqli.py
def run_sqlmap(urls_file: Path, out_dir: Path, *,
               forms: bool = True,
               level: int = 2,
               risk: int = 2,
               timeout_sec: float = 900.0) -> RunResult
# sqlmap -m <urls> --batch --forms --level=<n> --risk=<n> --output-dir=<out>
# Only active_approved; level/risk capped at manifest.sqli_level (default: 2)
```

### GraphQL: graphql-cop + InQL

```python
# BUGBOUNTY_AGENT/tools/adapters/graphql.py
def run_graphql_cop(endpoint: str, out_dir: Path, *,
                    timeout_sec: float = 120.0) -> RunResult
# graphql-cop -t <endpoint> -o json > graphql_cop.json
# Tests: introspection enabled, CSRF, field suggestions, injection, DoS vectors

def run_inql(endpoint: str, out_dir: Path, *,
             timeout_sec: float = 120.0) -> RunResult
# inql --target <endpoint> --output-format json
# Generates schema + test queries
```

GraphQL tools activate when `httpx` response contains `content-type: application/graphql`
or endpoint path matches `/graphql`, `/api/graphql`, `/v1/graphql` patterns.

### OOB Detection: interactsh

```python
# BUGBOUNTY_AGENT/tools/adapters/oob.py
class InteractshSession:
    """Manages OOB interaction server session for SSRF/XXE/blind injection detection."""
    def __init__(self, server: str = "oast.pro") -> None
    async def start(self) -> str          # returns unique callback URL
    async def poll(self) -> list[dict]    # poll for interactions
    async def stop(self) -> None

# Used by ExploitAgent: inject interactsh URL into payloads, poll for hits
```

### SAST: TruffleHog v3 alongside gitleaks

```python
# BUGBOUNTY_AGENT/tools/adapters/secrets.py (new file, extends existing gitleaks)
def run_trufflehog(target: str, out_dir: Path, *,
                   verified_only: bool = True,
                   timeout_sec: float = 300.0) -> RunResult
# trufflehog filesystem <path> --json --only-verified
# OR: trufflehog git <url> --json --only-verified
# 800+ detectors, --only-verified filters false positives aggressively
```

TruffleHog runs alongside gitleaks; results merged, deduped by secret type + file.

### Scan Graph Node Changes

`make_scan_node()`:
- After nuclei: detect GraphQL endpoints → run graphql-cop + InQL
- If `xss_enabled`: run Dalfox on parameterized URLs from gau/arjun output
- If `sqli_enabled` and `active_approved`: run sqlmap with manifest.sqli_level cap
- Start InteractshSession at scan node entry; inject callback URL into nuclei `-var oob_url=<url>`; poll at scan exit

---

## Section 3: Traffic Analysis Upgrade

### mitmproxy Python Addon

```python
# BUGBOUNTY_AGENT/tools/adapters/mitm.py
import subprocess

def run_mitmdump(target_host: str, out_dir: Path, *,
                 duration_sec: float = 300.0,
                 port: int = 8080) -> RunResult
# mitmdump -w <out_dir>/traffic.flows --mode upstream:<proxy_url>
# OR passive: mitmdump -r <pcap_path> --save-stream-file <out>

class MitmAddon:
    """Python addon for mitmproxy: extracts auth headers, tokens, cookies."""
    def request(self, flow): ...
    def response(self, flow): ...
    # Detects: Bearer tokens, API keys in headers, JWT, session cookies
    # Writes findings to EvidenceStore directly (no LLM needed)
```

mitmproxy runs as a sidecar in Docker (`depends_on: mitm`) — not bundled in main process.
`analyze_pcap()` (existing pyshark) retained for offline PCAP analysis.

---

## Section 4: ML / AI Upgrade

### SecureModernBERT-NER (22 entities)

```python
# BUGBOUNTY_AGENT/ml/triage.py — replace existing _get_ner_pipeline()
_NER_MODEL = "attack-vector/SecureModernBERT-NER"

# New entity types vs current (5):
# CVE, CWE, VULN, TECH (existing)
# + TOOL, ATTACK_VECTOR, IMPACT, MITIGATION, VERSION, PRODUCT, VENDOR,
#   LOCATION, NETWORK_PROTOCOL, MALWARE, APT, CREDENTIAL, HASH,
#   IP_ADDRESS, DOMAIN, URL, PORT (new)
```

Backward-compatible: `extract_security_entities()` return type unchanged (dict[str, list[str]]),
just more keys available.

### Foundation-Sec-8B (Primary Security LLM)

```python
# BUGBOUNTY_AGENT/model_router/router.py — extend ModelRouter
_FOUNDATION_SEC_MODEL = "fdtn-ai/Foundation-Sec-8B"

# ModelRouter priority (updated):
# 1. Foundation-Sec-8B via Ollama (security-specialized, 8B params, fast)
# 2. Qwen2.5-Coder-7B via Ollama (general code tasks)
# 3. Claude API fallback (complex reasoning, report generation)
```

Foundation-Sec-8B trained on security data → better triage accuracy, fewer false positives
for vulnerability classification vs general-purpose models.

### nomic-embed-code (RAG embeddings)

```python
# BUGBOUNTY_AGENT/rag/retrieve.py — replace default sentence-transformers model
_EMBED_MODEL = "nomic-ai/nomic-embed-code"
# 768-dim, context window 8192 tokens
# Outperforms Voyage Code 3 on code similarity benchmarks
# Drop-in replacement for existing ChromaDB collection
```

### DiverseVul + CVEfixes (Training Data)

```python
# BUGBOUNTY_AGENT/training/collector.py — add dataset loaders
def load_diversevul_sample(n: int = 500) -> list[dict]:
    """Load from bstee615/DiverseVul — 18,945 functions, 150 CWEs.
    Replaces BigVul (25% label accuracy → 95%+ with DiverseVul)."""

def load_cvefixes_sample(n: int = 200) -> list[dict]:
    """Load from meltwater/cvefixes — 211K Python statements.
    High-quality fixing commits with CVE linkage."""
```

EvalHarness `_load_bigvul_sample()` → `_load_diversevul_sample()` (backward compat wrapper kept).

---

## Section 5: CVE Intelligence Engine

### New module: `BUGBOUNTY_AGENT/intel/`

```
intel/
  __init__.py       # CVEIntelEngine export
  nvd.py            # NVD API v2 (nvdlib) — official CVE source
  epss.py           # EPSS API — exploitation probability score
  kev.py            # CISA KEV catalog — actively exploited flags
  cache.py          # Redis-backed cache (55% API cost reduction)
  engine.py         # CVEIntelEngine: orchestrate all sources, merge results
```

**`BUGBOUNTY_AGENT/intel/engine.py`**
```python
class CVEIntelEngine:
    """Enriches findings with CVE data from multiple authoritative sources."""

    def enrich_finding(self, finding: FindingRecord) -> FindingRecord:
        """
        1. Extract CVE IDs from finding.description (via NER or regex)
        2. For each CVE:
           a. NVD API v2 → base score, CVSS vector, description
           b. EPSS API → exploitation probability (0-1)
           c. CISA KEV → is actively exploited in the wild?
        3. Merge into finding.raw["cve_intel"]
        4. Upgrade severity_guess if EPSS > 0.7 or in CISA KEV
        """

    def bulk_enrich(self, findings: list[FindingRecord]) -> list[FindingRecord]:
        """Batch enrichment with Redis caching; one API call per unique CVE."""
```

**`BUGBOUNTY_AGENT/intel/cache.py`**
```python
class IntelCache:
    """Redis-backed cache for CVE data. TTL: 24h for NVD, 1h for EPSS."""
    def get(self, key: str) -> dict | None
    def set(self, key: str, value: dict, ttl_sec: int = 86400) -> None
    # Falls back to in-memory LRU cache if Redis unavailable (no hard dep)
```

**New CLI commands:**
```
bb-agent intel lookup --cve CVE-2024-1234        # single CVE deep dive
bb-agent intel enrich --engagement-id <id>        # enrich all findings in engagement
```

---

## Section 6: Enhanced Safety (`assess_tool_output`)

```python
# BUGBOUNTY_AGENT/safety/redteam.py — replace current 2-pattern impl

_PATTERNS: list[tuple[str, str, str]] = [
    # (pattern, label, action)  action: warn | block | audit
    (r"(?i)password\s*=\s*['\"]?\S+", "credential_leak", "block"),
    (r"(?i)(aws_secret|api_key|token)\s*[:=]\s*['\"]?\S+", "api_key_leak", "block"),
    (r"(?i)-----BEGIN (RSA|EC|OPENSSH) PRIVATE KEY", "private_key", "block"),
    (r"(?i)(passwd|shadow|\.env)\s+file", "sensitive_file", "warn"),
    (r"(?s).{200000,}", "output_too_large", "truncate"),   # 200KB cap
    (r"(?i)(rm\s+-rf|mkfs|dd\s+if=)", "destructive_cmd", "block"),
    (r"(?i)(wget|curl).*(http[s]?://[^/]+/[^\s]+\.(sh|py|exe|ps1))", "remote_exec", "block"),
    (r"(?i)shell.*injection|command.*injection", "injection_attempt", "audit"),
    (r"(?i)(/etc/passwd|/etc/shadow|C:\\Windows\\SAM)", "system_file", "audit"),
    (r"(?i)(base64_decode|eval\(base64)", "obfuscated_payload", "warn"),
    (r"(?i)interactsh\.com|burpcollaborator\.net|canarytokens\.com", "oob_callback_hit", "audit"),
    (r"(?i)(select|insert|update|delete)\s+.*(from|into|set)\s+", "sql_in_output", "audit"),
    (r"\b(\d{1,3}\.){3}\d{1,3}\b.*\b(22|3389|5900)\b", "sensitive_port", "warn"),
    (r"(?i)jwt\s*[=:]\s*ey[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", "jwt_in_output", "audit"),
    (r"(?i)(traceback|stack trace|exception at)", "stack_trace_leak", "warn"),
]
```

`assess_tool_output()` returns `AssessmentResult(action, label, truncated_text)` instead of `str`.
Callers updated to check `action == "block"` → raise `ToolOutputBlockedError`.

---

## Section 7: Observability

### OpenTelemetry + Prometheus

```python
# BUGBOUNTY_AGENT/observability.py (new file)
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from prometheus_client import Counter, Histogram, start_http_server

# Metrics exposed at :9090/metrics when bb-agent run-auto is running
FINDINGS_TOTAL = Counter("bb_findings_total", "Total findings", ["severity", "tool"])
TOOL_DURATION = Histogram("bb_tool_duration_seconds", "Tool run duration", ["tool"])
MODEL_REQUESTS = Counter("bb_model_requests_total", "LLM requests", ["model", "outcome"])
SCOPE_VIOLATIONS = Counter("bb_scope_violations_total", "Policy scope violations")

# OTel spans wrap every agent dispatch, tool run, and LLM call
tracer = trace.get_tracer("bb-agent")
```

`configure_logging()` in `logging.py` extended to also:
- Initialize OTel TracerProvider (OTLP export to Jaeger/Tempo if `OTLP_ENDPOINT` set)
- Start Prometheus metrics server on `METRICS_PORT` (default: 9090)

---

## Section 8: New Dependencies

```toml
[project.optional-dependencies]
bbot = ["bbot>=2.0.0"]
xss = []           # dalfox is a Go binary, installed via Dockerfile
sqli = []          # sqlmap installed via Dockerfile / pip install sqlmap
graphql = ["graphql-cop>=0.8.0"]
intel = [
    "nvdlib>=0.7.6",
    "redis>=5.0.0",
]
observability = [
    "opentelemetry-sdk>=1.24.0",
    "opentelemetry-exporter-otlp-proto-grpc>=1.24.0",
    "prometheus-client>=0.20.0",
]
v5 = [
    "bugbounty-agent[bbot,graphql,intel,observability,v4]",
]
```

---

## New Modules / Files

```
BUGBOUNTY_AGENT/
  intel/
    __init__.py
    nvd.py              # nvdlib wrapper + NVD API v2 queries
    epss.py             # EPSS API client (api.first.org)
    kev.py              # CISA KEV JSON loader + membership check
    cache.py            # Redis-backed intel cache with in-memory fallback
    engine.py           # CVEIntelEngine: orchestrate + merge + severity upgrade
  tools/adapters/
    bbot_scan.py        # BBOT Python API integration
    url_enum.py         # gau subprocess adapter
    param_discovery.py  # arjun subprocess adapter
    screenshot.py       # gowitness subprocess adapter
    cert_transparency.py # certstream-python async stream
    chaos_api.py        # ProjectDiscovery Chaos API client
    xss.py              # dalfox subprocess adapter
    sqli.py             # sqlmap subprocess adapter
    graphql.py          # graphql-cop + InQL adapters
    oob.py              # interactsh session management
    mitm.py             # mitmproxy control + MitmAddon
    secrets.py          # trufflehog v3 subprocess adapter
  observability.py      # OTel + Prometheus init + metric objects
```

### Files to Modify

```
BUGBOUNTY_AGENT/
  ml/triage.py          # SecureModernBERT-NER + Foundation-Sec-8B
  rag/retrieve.py       # nomic-embed-code embedding model
  training/collector.py # DiverseVul + CVEfixes loaders
  training/eval.py      # EvalHarness → DiverseVul (BigVul wrapper kept)
  model_router/router.py # Foundation-Sec-8B priority
  safety/redteam.py     # 15+ pattern assess_tool_output
  orchestrator/graph.py # Wire BBOT, Dalfox, sqlmap, graphql-cop, OOB, intel enrich
  policy/schema.py      # New fields: bbot_enabled, chaos_enabled, xss_enabled, sqli_enabled, graphql_enabled, certstream_enabled
  logging.py            # OTel + Prometheus init
  config.py             # NVD_API_KEY, CHAOS_API_KEY, REDIS_URL, METRICS_PORT, OTLP_ENDPOINT
  Dockerfile            # + dalfox, sqlmap, trufflehog, gowitness, arjun, gau, bbot, mitmdump
  docker-compose.yml    # + mitm sidecar, redis, prometheus, grafana
  pyproject.toml        # New optional dep groups
```

---

## Delivery Milestones

| Milestone | Deliverable |
|-----------|-------------|
| M1 | BBOT adapter + gau + arjun + gowitness; recon node upgrade; DiverseVul training data |
| M2 | Dalfox + sqlmap + graphql-cop + interactsh OOB; scan node upgrade |
| M3 | mitmproxy sidecar + TruffleHog v3 + certstream + Chaos API |
| M4 | CVEIntelEngine (NVD v2 + EPSS + CISA KEV + Redis cache) |
| M5 | SecureModernBERT-NER + Foundation-Sec-8B + nomic-embed-code |
| M6 | Enhanced assess_tool_output (15+ patterns) + observability (OTel + Prometheus) |
| M7 | Docker upgrade + docker-compose (mitm, redis, prometheus, grafana) + .env.example |

---

## Test Coverage

```
tests/unit/
  test_bbot_adapter.py         # mock bbot.Scanner, verify event stream to EvidenceStore
  test_url_enum.py             # gau argv, JSONL parsing
  test_param_discovery.py      # arjun argv, out-of-scope rejection
  test_xss_adapter.py          # dalfox argv, active_approved gate
  test_sqli_adapter.py         # sqlmap argv, level/risk cap, active_approved gate
  test_graphql_adapter.py      # graphql-cop + InQL argv, endpoint detection
  test_oob_session.py          # interactsh start/poll/stop, URL injection
  test_mitm_addon.py           # MitmAddon request/response, credential extraction
  test_secrets_adapter.py      # trufflehog argv, verified-only flag
  test_cve_intel_nvd.py        # nvdlib mock, cache hit/miss
  test_cve_intel_epss.py       # EPSS API mock, score threshold
  test_cve_intel_kev.py        # KEV JSON loader, membership check
  test_intel_engine.py         # bulk_enrich, severity upgrade logic
  test_intel_cache.py          # Redis fallback to in-memory LRU
  test_assess_tool_output.py   # all 15 patterns: block/warn/truncate/audit
  test_observability.py        # metric increment, OTel span creation
  test_ml_triage_v5.py         # SecureModernBERT-NER 22 entities
  test_rag_nomic.py            # nomic-embed-code retrieval
  test_diversevul_loader.py    # DiverseVul/CVEfixes sample loading
```
