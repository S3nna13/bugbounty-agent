"""CVE intelligence engine: NVD, EPSS, CISA KEV."""

from BUGBOUNTY_AGENT.intel.engine import CVEIntelEngine
from BUGBOUNTY_AGENT.intel.epss import get_epss_score, get_epss_scores_batch
from BUGBOUNTY_AGENT.intel.kev import KEVCatalog, load_kev_catalog
from BUGBOUNTY_AGENT.intel.nvd import NVDClient

__all__ = [
    "CVEIntelEngine",
    "KEVCatalog",
    "NVDClient",
    "get_epss_score",
    "get_epss_scores_batch",
    "load_kev_catalog",
]
