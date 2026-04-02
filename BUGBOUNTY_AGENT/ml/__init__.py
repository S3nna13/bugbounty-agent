"""Optional ML-assisted triage (human-in-the-loop)."""

from BUGBOUNTY_AGENT.ml.triage import score_snippet_local, triage_available

__all__ = ["triage_available", "score_snippet_local"]
