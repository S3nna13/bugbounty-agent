"""Web crawling adapter: katana (projectdiscovery).

Katana extends URL discovery beyond httpx by following links and
optionally executing JavaScript. Its output extends urls.txt before
the nuclei scan node, giving nuclei more targets to test.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool_with_retry as run_tool, which_or_raise


def run_katana(
    urls_file: Path,
    out_dir: Path,
    *,
    depth: int = 3,
    rate_limit: int | None = None,
    timeout_sec: float = 900.0,
    js_crawl: bool = False,
) -> RunResult:
    """Run katana web crawler against a list of URLs.

    Outputs JSON lines to katana.jsonl. The graph recon node merges
    discovered endpoints into urls.txt so nuclei scans deeper targets.

    Args:
        urls_file: Path to newline-delimited URL list (httpx output).
        out_dir: Directory for output files.
        depth: Crawl depth limit (1-10).
        rate_limit: Requests per second.
        timeout_sec: Maximum execution time.
        js_crawl: Enable headless JS rendering (requires Chrome/Chromium).

    Requires: katana on PATH
        CGO_ENABLED=1 go install github.com/projectdiscovery/katana/cmd/katana@latest
    """
    exe = which_or_raise("katana")
    out = out_dir / "katana.jsonl"
    err = out_dir / "katana.err"

    depth_clamped = max(1, min(10, depth))

    argv = [
        exe,
        "-list", str(urls_file),
        "-o", str(out),
        "-jsonl",
        "-d", str(depth_clamped),
        "-silent",
    ]

    if js_crawl:
        argv.append("-jc")

    if rate_limit is not None and rate_limit > 0:
        argv.extend(["-rl", str(rate_limit)])

    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "katana.stdout",
        stderr_path=err,
    )


def merge_katana_urls(
    katana_jsonl: Path,
    urls_file: Path,
    scope_check_fn: Callable[[str], bool] | None = None,
) -> int:
    """Append katana-discovered URLs to the existing urls.txt file.

    Args:
        katana_jsonl: Path to katana JSONL output file.
        urls_file: Path to the urls.txt file to append to.
        scope_check_fn: Optional callable that returns True if a URL is in scope.
            When provided, only URLs passing this check are appended.

    Returns the count of new unique URLs appended.
    """
    import json

    if not katana_jsonl.exists():
        return 0

    existing: set[str] = set()
    if urls_file.exists():
        with open(urls_file, encoding="utf-8") as f:
            for raw_line in f:
                existing.add(raw_line.rstrip("\n"))

    new_urls: list[str] = []
    with open(katana_jsonl, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                # katana JSON output has "request.endpoint" or "endpoint" field
                url = obj.get("endpoint") or (obj.get("request") or {}).get("endpoint", "")
                if url and url not in existing:
                    if scope_check_fn is not None and not scope_check_fn(url):
                        continue
                    existing.add(url)
                    new_urls.append(url)
            except (json.JSONDecodeError, AttributeError):
                continue

    if new_urls:
        with urls_file.open("a", encoding="utf-8") as f:
            for url in new_urls:
                f.write(url + "\n")

    return len(new_urls)
