"""Finding deduplication — exact hash first, then semantic similarity.

Exact deduplication is always performed (no ML required).
Semantic deduplication (cosine similarity) is optional and requires
pip install 'bugbounty-agent[ml]'
"""

from __future__ import annotations

import hashlib
import logging
import threading
from typing import Any

from BUGBOUNTY_AGENT.evidence.models import FindingRecord

logger = logging.getLogger(__name__)

_COSINE_THRESHOLD = 0.92  # Findings with similarity > this are considered duplicates

_SEVERITY_ORDER = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}


def _severity_key(finding: FindingRecord) -> int:
    """Return numeric severity for ordering (higher = more severe)."""
    return _SEVERITY_ORDER.get((finding.severity_guess or "").lower(), 0)

# Module-level model cache — avoids reloading SentenceTransformer on every call
_MODEL_CACHE: dict[str, Any] = {}
_MODEL_LOCK = threading.Lock()

_DEFAULT_EMBED_MODEL = "multi-qa-mpnet-base-dot-v1"


def _get_model(model_name: str = _DEFAULT_EMBED_MODEL) -> Any:
    """Return a cached SentenceTransformer instance (thread-safe)."""
    if model_name in _MODEL_CACHE:
        return _MODEL_CACHE[model_name]
    with _MODEL_LOCK:
        if model_name not in _MODEL_CACHE:  # double-check
            from sentence_transformers import SentenceTransformer  # type: ignore[import]
            _MODEL_CACHE[model_name] = SentenceTransformer(model_name)
        return _MODEL_CACHE[model_name]


def deduplicate_findings(findings: list[FindingRecord]) -> list[FindingRecord]:
    """Remove duplicate findings, keeping the one with the richer description.

    Pass 1: Exact hash dedup on (title, description) — always runs.
    Pass 2: Cosine similarity dedup — only if sentence-transformers installed.

    Returns deduplicated list in original severity order.
    """
    if len(findings) <= 1:
        return findings

    # Pass 1: Exact hash dedup
    unique = _exact_dedup(findings)

    # Pass 2: Semantic dedup (optional)
    try:
        from sentence_transformers import SentenceTransformer  # noqa: F401  # type: ignore[import]
        unique = _semantic_dedup(unique)
    except ImportError:
        pass

    return unique


def _exact_dedup(findings: list[FindingRecord]) -> list[FindingRecord]:
    """Remove findings with identical title+description hashes."""
    seen: set[str] = set()
    out: list[FindingRecord] = []
    for f in findings:
        norm_title = f.title.strip().casefold()
        norm_desc = f.description.strip().casefold()
        h = hashlib.sha256(f"{norm_title}\n{norm_desc}".encode()).hexdigest()
        if h not in seen:
            seen.add(h)
            out.append(f)
    return out


def _cosine_similarity_matrix(embeddings: Any) -> Any:
    """Compute pairwise cosine similarity matrix using batched matrix ops."""
    import numpy as np  # type: ignore[import]

    norms = np.linalg.norm(embeddings, axis=1, keepdims=True)
    norms = np.where(norms == 0, 1e-10, norms)
    normalized = embeddings / norms
    return normalized @ normalized.T


class _UnionFind:
    """Disjoint-set / union-find for proper transitive clustering."""

    def __init__(self, n: int) -> None:
        self.parent = list(range(n))
        self.rank = [0] * n

    def find(self, x: int) -> int:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]  # path compression
            x = self.parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra == rb:
            return
        if self.rank[ra] < self.rank[rb]:
            ra, rb = rb, ra
        self.parent[rb] = ra
        if self.rank[ra] == self.rank[rb]:
            self.rank[ra] += 1


def _semantic_dedup(findings: list[FindingRecord]) -> list[FindingRecord]:
    """Remove near-duplicate findings using cosine similarity.

    Uses batched matrix cosine similarity (not O(n^2) loop) and a union-find
    algorithm to correctly handle transitive duplicate clusters.
    """
    if len(findings) <= 1:
        return findings

    try:
        import numpy as np  # type: ignore[import]
    except ImportError:
        return findings

    model = _get_model(_DEFAULT_EMBED_MODEL)
    texts = [f"{f.title} {f.description[:500]}" for f in findings]

    try:
        embeddings = model.encode(texts, show_progress_bar=False)
    except Exception:
        return findings

    # Batched pairwise cosine similarity
    sim_matrix = _cosine_similarity_matrix(np.array(embeddings))

    n = len(findings)
    uf = _UnionFind(n)

    # Pass 1: find ALL similarity edges from the upper triangle
    for i in range(n):
        for j in range(i + 1, n):
            if sim_matrix[i, j] > _COSINE_THRESHOLD:
                uf.union(i, j)

    # Pass 2: for each cluster, keep the finding with the richest description
    clusters: dict[int, list[int]] = {}
    for i in range(n):
        root = uf.find(i)
        clusters.setdefault(root, []).append(i)

    keep_indices: set[int] = set()
    for members in clusters.values():
        # Pick the member with highest severity first, then longest description
        best = max(members, key=lambda idx: (_severity_key(findings[idx]), len(findings[idx].description)))
        keep_indices.add(best)

    return [f for i, f in enumerate(findings) if i in keep_indices]
