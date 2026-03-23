"""Minimal RAG: keyword match over packaged CWE snippets (no embedding dependency for MVP)."""

from __future__ import annotations

from pathlib import Path


def load_snippets() -> dict[str, str]:
    root = Path(__file__).resolve().parent / "snippets"
    out: dict[str, str] = {}
    if not root.exists():
        return out
    for p in root.glob("*.md"):
        out[p.stem] = p.read_text(encoding="utf-8")
    return out


def retrieve(query: str, top_k: int = 3) -> list[tuple[str, str]]:
    """Return (id, text) for simple substring relevance."""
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
