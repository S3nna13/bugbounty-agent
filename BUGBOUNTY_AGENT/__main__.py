"""Allow `python -m BUGBOUNTY_AGENT` from the repository root without an editable install."""

from __future__ import annotations

from BUGBOUNTY_AGENT.cli import main

if __name__ == "__main__":
    main()
