from BUGBOUNTY_AGENT.platforms.adapter import PlatformAdapter, PlatformReport, ReportStatus


def __getattr__(name: str):
    if name == "PlatformBridge":
        from BUGBOUNTY_AGENT.platforms.bridge import PlatformBridge
        return PlatformBridge
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = ["PlatformAdapter", "PlatformReport", "ReportStatus", "PlatformBridge"]
