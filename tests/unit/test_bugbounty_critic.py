"""Critic tests."""

from BUGBOUNTY_AGENT.critic.verifier import verify_finding
from BUGBOUNTY_AGENT.evidence.models import FindingRecord


def test_critic_rejects_empty_title():
    f = FindingRecord(
        id="1",
        engagement_id="e",
        title=" ",
        description="12345678901",
    )
    ok, _ = verify_finding(f)
    assert ok is False
