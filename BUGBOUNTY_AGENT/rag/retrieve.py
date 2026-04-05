"""RAG retrieval over CWE snippets.

Upgrade path:
- If chromadb + sentence-transformers are installed: semantic vector search
- Otherwise: keyword matching (always available, no external deps)

API is identical regardless of which backend is active — callers always
receive list[tuple[str, str]] (snippet_id, snippet_text).
"""

from __future__ import annotations

import logging
import threading
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_SYNONYM_MAP_RAW: dict[str, list[str]] = {
    "sqli": ["sql injection"],
    "xss": ["cross-site scripting", "cross site scripting"],
    "ssrf": ["server-side request forgery", "server side request forgery"],
    "idor": ["insecure direct object reference"],
    "rce": ["remote code execution"],
    "lfi": ["local file inclusion"],
    "rfi": ["remote file inclusion"],
    "csrf": ["cross-site request forgery"],
    "xxe": ["xml external entity"],
    "ssti": ["server-side template injection"],
    "deserialization": ["insecure deserialization", "unsafe deserialization"],
}


def _build_bidirectional_synonym_map(
    raw: dict[str, list[str]],
) -> dict[str, list[str]]:
    """Build a bidirectional synonym map from a one-directional map."""
    result: dict[str, list[str]] = {}
    for key, expansions in raw.items():
        result.setdefault(key, []).extend(expansions)
        for expansion in expansions:
            if expansion not in result.get(key, []) and key != expansion:
                result.setdefault(expansion, [])
                if key not in result[expansion]:
                    result[expansion].append(key)
    return result


_SYNONYM_MAP: dict[str, list[str]] = _build_bidirectional_synonym_map(_SYNONYM_MAP_RAW)


def _expand_query(query: str) -> str:
    """Expand abbreviations/phrases in query using bidirectional synonym map.

    Checks multi-word phrases first (longest match), then single words.
    """
    lowered = query.lower()
    expanded_parts = [lowered]

    # Check all synonym keys (including multi-word phrases) against the query
    for key, synonyms in _SYNONYM_MAP.items():
        if key in lowered:
            expanded_parts.extend(synonyms)

    return " ".join(expanded_parts)


_CHROMA_CLIENT: Any = None
_CHROMA_COLLECTION: Any = None
_INDEX_BUILT = False
_INDEX_LOCK = threading.Lock()

# Default embedding model — suitable for prose / security text retrieval.
# Can be overridden via RAGRetriever constructor or build_vector_index().
_DEFAULT_EMBED_MODEL = "multi-qa-mpnet-base-dot-v1"

# Module-level model cache — avoids reloading SentenceTransformer on every call
_MODEL_CACHE: dict[str, Any] = {}
_MODEL_LOCK = threading.Lock()

# Minimum cosine similarity for results to be included (configurable)
_DEFAULT_SIMILARITY_THRESHOLD = 0.6

# Snippet cache — invalidated when snippets dir mtime changes
_SNIPPETS_CACHE: dict[str, str] | None = None
_SNIPPETS_MTIME: float | None = None


def _get_model(model_name: str = _DEFAULT_EMBED_MODEL) -> Any:
    """Return a cached SentenceTransformer instance (thread-safe)."""
    if model_name in _MODEL_CACHE:
        return _MODEL_CACHE[model_name]
    with _MODEL_LOCK:
        if model_name not in _MODEL_CACHE:  # double-check
            from sentence_transformers import SentenceTransformer  # type: ignore[import]
            _MODEL_CACHE[model_name] = SentenceTransformer(model_name)
        return _MODEL_CACHE[model_name]


def load_snippets() -> dict[str, str]:
    """Load .md files from the snippets directory (cached, mtime-invalidated)."""
    global _SNIPPETS_CACHE, _SNIPPETS_MTIME

    root = Path(__file__).resolve().parent / "snippets"
    if not root.exists():
        return {}

    current_mtime = root.stat().st_mtime
    if _SNIPPETS_CACHE is not None and current_mtime == _SNIPPETS_MTIME:
        return _SNIPPETS_CACHE

    out: dict[str, str] = {}
    for p in root.glob("*.md"):
        out[p.stem] = p.read_text(encoding="utf-8")

    _SNIPPETS_CACHE = out
    _SNIPPETS_MTIME = current_mtime
    return out


def build_vector_index(
    snippets_dir: Path | None = None,
    index_dir: Path | None = None,
    embed_model: str | None = None,
) -> bool:
    """Build or load the ChromaDB vector index from snippets.

    Args:
        snippets_dir: Override default snippets directory.
        index_dir: Override default ChromaDB persistence directory.
        embed_model: Override default embedding model name.

    Returns:
        True if index was built/loaded successfully, False if chromadb unavailable.
    """
    global _CHROMA_CLIENT, _CHROMA_COLLECTION, _INDEX_BUILT

    if _INDEX_BUILT:
        return _CHROMA_COLLECTION is not None

    with _INDEX_LOCK:
        # Double-check after acquiring lock
        if _INDEX_BUILT:
            return _CHROMA_COLLECTION is not None

        model_name = embed_model or _DEFAULT_EMBED_MODEL

        try:
            import chromadb  # type: ignore[import]
        except ImportError:
            _INDEX_BUILT = True
            return False

        # Default index location: alongside the snippets directory
        chroma_dir = index_dir or (Path(__file__).resolve().parent / "chroma_index")
        chroma_dir.mkdir(parents=True, exist_ok=True)

        try:
            client = chromadb.PersistentClient(path=str(chroma_dir))
            collection = client.get_or_create_collection(
                name="cwe_snippets",
                metadata={"hnsw:space": "cosine"},
            )

            # Only embed if collection is empty (avoid re-embedding on every startup)
            if collection.count() == 0:
                snippets = load_snippets()
                if snippets:
                    model = _get_model(model_name)
                    ids = list(snippets.keys())
                    texts = list(snippets.values())
                    embeddings = model.encode(texts, show_progress_bar=False).tolist()
                    collection.add(
                        ids=ids,
                        documents=texts,
                        embeddings=embeddings,
                    )

            _CHROMA_CLIENT = client
            _CHROMA_COLLECTION = collection
            _INDEX_BUILT = True
            return True

        except Exception as exc:
            logger.warning("Vector index build failed (will retry next call): %s", exc)
            return False


def _chroma_retrieve(
    query: str,
    top_k: int,
    embed_model: str | None = None,
    similarity_threshold: float = _DEFAULT_SIMILARITY_THRESHOLD,
) -> list[tuple[str, str]] | None:
    """Semantic vector search via ChromaDB.

    Returns None if chromadb not installed or index not built.
    Filters out results below the similarity threshold.
    """
    global _INDEX_BUILT

    if not _INDEX_BUILT:
        build_vector_index()

    if _CHROMA_COLLECTION is None:
        return None

    model_name = embed_model or _DEFAULT_EMBED_MODEL

    try:
        model = _get_model(model_name)
        query_embedding = model.encode([query], show_progress_bar=False).tolist()[0]

        results = _CHROMA_COLLECTION.query(
            query_embeddings=[query_embedding],
            n_results=min(top_k, max(1, _CHROMA_COLLECTION.count())),
            include=["documents", "distances"],
        )

        ids = results.get("ids", [[]])[0]
        docs = results.get("documents", [[]])[0]
        distances = results.get("distances", [[]])[0]

        # ChromaDB cosine space returns distances; convert to similarity
        filtered: list[tuple[str, str]] = []
        for sid, doc, dist in zip(ids, docs, distances, strict=False):
            similarity = 1.0 - dist
            if similarity >= similarity_threshold:
                filtered.append((sid, doc))

        return filtered if filtered else None

    except Exception:
        return None


def _keyword_retrieve(query: str, top_k: int) -> list[tuple[str, str]]:
    """Keyword-based retrieval — original MVP implementation."""
    q = query.lower()
    snippets = load_snippets()
    scored: list[tuple[int, str, str]] = []
    for sid, text in snippets.items():
        score = sum(1 for w in q.split() if len(w) > 2 and w in text.lower())
        scored.append((score, sid, text))
    scored.sort(key=lambda x: -x[0])
    return [(s[1], s[2]) for s in scored[:top_k] if s[0] > 0] or [
        (sid, snippets[sid]) for sid in list(snippets.keys())[:top_k]
    ]


def retrieve(
    query: str,
    top_k: int = 3,
    embed_model: str | None = None,
    similarity_threshold: float = _DEFAULT_SIMILARITY_THRESHOLD,
) -> list[tuple[str, str]]:
    """Return (id, text) tuples for the most relevant CWE snippets.

    Tries ChromaDB semantic search first; falls back to keyword search.
    API is stable regardless of which backend is active.

    Args:
        query: The search query text.
        top_k: Maximum number of results to return.
        embed_model: Override the default embedding model name.
        similarity_threshold: Minimum cosine similarity to include a result (0.0-1.0).
    """
    query = _expand_query(query)
    result = _chroma_retrieve(
        query, top_k, embed_model=embed_model, similarity_threshold=similarity_threshold
    )
    if result is not None:
        return result
    return _keyword_retrieve(query, top_k)
