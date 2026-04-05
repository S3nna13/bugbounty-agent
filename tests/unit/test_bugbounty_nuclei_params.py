"""Nuclei passive vs active posture from manifest."""

from BUGBOUNTY_AGENT.policy.nuclei_params import (
    PASSIVE_EXCLUDE_TAGS,
    nuclei_effective_options,
)
from BUGBOUNTY_AGENT.policy.schema import ScopeManifest


def test_passive_caps_severity_and_excludes_intrusive_tags():
    m = ScopeManifest(
        name="t",
        domains=["example.com"],
        nuclei_severities=["info", "low", "medium", "high", "critical"],
    )
    o = nuclei_effective_options(m, approve_active_cli=False)
    assert not o.used_active_mode
    assert set(o.severities) <= {"info", "low", "medium"}
    assert PASSIVE_EXCLUDE_TAGS.issubset(set(o.exclude_tags))


def test_active_requires_cli_and_manifest():
    m = ScopeManifest(
        name="t",
        domains=["example.com"],
        scan_mode="active_approved",
        nuclei_severities=["high", "critical"],
    )
    o_no_cli = nuclei_effective_options(m, approve_active_cli=False)
    assert not o_no_cli.used_active_mode
    assert "active_mode_requires_cli_flag" in o_no_cli.notes

    o_ok = nuclei_effective_options(m, approve_active_cli=True)
    assert o_ok.used_active_mode
    assert o_ok.severities == ["high", "critical"]


def test_passive_merges_extra_exclude_tags():
    m = ScopeManifest(
        name="t",
        domains=["example.com"],
        nuclei_exclude_tags=["custom"],
    )
    o = nuclei_effective_options(m, approve_active_cli=False)
    assert "custom" in o.exclude_tags
