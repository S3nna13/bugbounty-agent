"""Nuclei scan parameters from scope manifest + CLI approval (passive vs active)."""

from __future__ import annotations

from dataclasses import dataclass

from BUGBOUNTY_AGENT.policy.schema import ScopeManifest

# Tags commonly used for intrusive / high-impact templates (ProjectDiscovery ecosystem).
PASSIVE_EXCLUDE_TAGS: frozenset[str] = frozenset({"intrusive", "dos", "fuzz"})


@dataclass(frozen=True)
class NucleiEffectiveOptions:
    severities: list[str]
    exclude_tags: list[str]
    used_active_mode: bool
    notes: list[str]


def nuclei_effective_options(
    manifest: ScopeManifest,
    approve_active_cli: bool,
    *,
    approve_dos: bool = False,
) -> NucleiEffectiveOptions:
    """Passive-safe by default; full severities + optional excludes only when active is approved.

    In active mode, dos/fuzz/intrusive exclusions are kept unless *approve_dos* is True.
    User-configured nuclei_exclude_tags are always preserved in both modes.
    """
    notes: list[str] = []
    wants_active = manifest.scan_mode == "active_approved"
    active_ok = wants_active and approve_active_cli
    if wants_active and not approve_active_cli:
        notes.append("active_mode_requires_cli_flag")
    if active_ok:
        # In active mode, keep dos/fuzz/intrusive exclusions unless explicitly approved
        base_excludes: set[str] = set(manifest.nuclei_exclude_tags)
        if not approve_dos:
            base_excludes |= PASSIVE_EXCLUDE_TAGS
            notes.append("dos_fuzz_intrusive_excluded_unless_approve_dos")
        ex = sorted(base_excludes)
        return NucleiEffectiveOptions(
            severities=list(manifest.nuclei_severities),
            exclude_tags=ex,
            used_active_mode=True,
            notes=notes,
        )
    ex = sorted(PASSIVE_EXCLUDE_TAGS | set(manifest.nuclei_exclude_tags))
    sev = [s for s in manifest.nuclei_severities if s in ("info", "low", "medium")]
    if not sev:
        sev = ["info", "low", "medium"]
    return NucleiEffectiveOptions(
        severities=sev,
        exclude_tags=ex,
        used_active_mode=False,
        notes=notes,
    )
