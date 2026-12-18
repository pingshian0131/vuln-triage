"""Recent CVEs from NVD, used to find runtime CVEs before other databases catch up.

NVD often has no CPE data for days ("Received"), so we only use it to discover candidate
CVE ids, then read the affected versions from the CVE record written by the CNA.
"""
from __future__ import annotations

import datetime as dt
import os
import time

from ..cache import HOUR, Cache
from ..http import get_json

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def recent(keyword: str, source_ids: set[str], cache: Cache, days: int = 120) -> list[str]:
    """CVE ids published in the last `days` days that mention `keyword` and come from one of
    `source_ids` (the CNA, e.g. OpenJS for Node.js)."""
    end = dt.datetime.now(dt.timezone.utc)
    start = end - dt.timedelta(days=min(days, 120))  # NVD allows at most 120 days per query
    fmt = "%Y-%m-%dT%H:%M:%S.000"
    headers = {"apiKey": os.environ["NVD_API_KEY"]} if os.environ.get("NVD_API_KEY") else {}

    def fetch():
        out, idx = [], 0
        while True:
            url = (f"{API}?keywordSearch={keyword}&pubStartDate={start.strftime(fmt)}"
                   f"&pubEndDate={end.strftime(fmt)}&startIndex={idx}&resultsPerPage=2000")
            d = get_json(url, headers=headers, timeout=90)
            out += [{"id": v["cve"]["id"], "source": v["cve"].get("sourceIdentifier")}
                    for v in d.get("vulnerabilities", [])]
            idx += d.get("resultsPerPage", 0)
            if idx >= d.get("totalResults", 0) or not d.get("resultsPerPage"):
                return out
            time.sleep(6 if not headers else 1)  # public rate limit: 5 requests / 30 s

    rows = cache.get(f"nvd-recent-{keyword}-{days}", 6 * HOUR, fetch)
    return [r["id"] for r in rows if r["source"] in source_ids]
