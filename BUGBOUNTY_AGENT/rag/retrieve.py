"""RAG retrieval over CWE snippets.

Upgrade path:
- If chromadb + sentence-transformers are installed: semantic vector search
- Otherwise: keyword matching (always available, no external deps)

API is identical regardless of which backend is active — callers always
receive list[tuple[str, str]] (snippet_id, snippet_text).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

_CHROMA_CLIENT: Any = None
_CHROMA_COLLECTION: Any = None
_INDEX_BUILT = False

_EMBED_MODEL = "nomic-ai/nomic-embed-code"


def load_snippets() -> dict[str, str]:
    """Load .md files from the snippets directory."""
    root = Path(__file__).resolve().parent / "snippets"
    out: dict[str, str] = {}
    if not root.exists():
        return out
    for p in root.glob("*.md"):
        out[p.stem] = p.read_text(encoding="utf-8")
    return out


def build_vector_index(
    snippets_dir: Path | None = None,
    index_dir: Path | None = None,
) -> bool:
    """Build or load the ChromaDB vector index from snippets.

    Args:
        snippets_dir: Override default snippets directory.
        index_dir: Override default ChromaDB persistence directory.

    Returns:
        True if index was built/loaded successfully, False if chromadb unavailable.
    """
    global _CHROMA_CLIENT, _CHROMA_COLLECTION, _INDEX_BUILT

    if _INDEX_BUILT:
        return _CHROMA_COLLECTION is not None

    try:
        import chromadb  # type: ignore[import]
        from sentence_transformers import SentenceTransformer  # type: ignore[import]
    except ImportError:
        _INDEX_BUILT = True
        return False

    # Default index location: alongside the snippets directory
    snippets_root = snippets_dir or (Path(__file__).resolve().parent / "snippets")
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
                model = SentenceTransformer(_EMBED_MODEL)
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

    except Exception:
        _INDEX_BUILT = True
        return False


def _chroma_retrieve(query: str, top_k: int) -> list[tuple[str, str]] | None:
    """Semantic vector search via ChromaDB.

    Returns None if chromadb not installed or index not built.
    """
    global _INDEX_BUILT

    if not _INDEX_BUILT:
        build_vector_index()

    if _CHROMA_COLLECTION is None:
        return None

    try:
        from sentence_transformers import SentenceTransformer  # type: ignore[import]

        model = SentenceTransformer(_EMBED_MODEL)
        query_embedding = model.encode([query], show_progress_bar=False).tolist()[0]

        results = _CHROMA_COLLECTION.query(
            query_embeddings=[query_embedding],
            n_results=min(top_k, max(1, _CHROMA_COLLECTION.count())),
        )

        ids = results.get("ids", [[]])[0]
        docs = results.get("documents", [[]])[0]
        return list(zip(ids, docs))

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


def retrieve(query: str, top_k: int = 3) -> list[tuple[str, str]]:
    """Return (id, text) tuples for the most relevant CWE snippets.

    Tries ChromaDB semantic search first; falls back to keyword search.
    API is stable regardless of which backend is active.
    """
    result = _chroma_retrieve(query, top_k)
    if result is not None:
        return result
    return _keyword_retrieve(query, top_k)
