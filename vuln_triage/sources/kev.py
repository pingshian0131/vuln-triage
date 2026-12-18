"""CISA Known Exploited Vulnerabilities catalog (public, no auth)."""
from __future__ import annotations

from ..cache import DAY, Cache
from ..http import get_json

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def load(cache: Cache) -> dict[str, dict]:
    """CVE id -> KEV entry (dateAdded, dueDate, knownRansomwareCampaignUse, requiredAction, ...)."""
    data = cache.get("kev-catalog", DAY / 4, lambda: get_json(URL, timeout=60))
    return {v["cveID"]: v for v in data.get("vulnerabilities", [])}
