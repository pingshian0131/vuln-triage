"""OpenCVE (optional): CVEs for the vendors/products you subscribed to.

Set OPENCVE_USERNAME and OPENCVE_PASSWORD (and OPENCVE_URL for a self-hosted instance).
Without them this source is skipped. It is used for "new advisory for something you
care about" alerts; matching against installed versions is done with OSV and CVE records.
"""
from __future__ import annotations

import base64
import os

from ..cache import HOUR, Cache
from ..http import get_json


def enabled() -> bool:
    return bool(os.environ.get("OPENCVE_USERNAME") and os.environ.get("OPENCVE_PASSWORD"))


def subscribed_cves(cache: Cache, pages: int = 3) -> list[dict]:
    if not enabled():
        return []
    base = os.environ.get("OPENCVE_URL", "https://app.opencve.io").rstrip("/")
    token = base64.b64encode(f"{os.environ['OPENCVE_USERNAME']}:{os.environ['OPENCVE_PASSWORD']}".encode()).decode()
    hdr = {"Authorization": f"Basic {token}"}

    def fetch():
        out = []
        for page in range(1, pages + 1):
            d = get_json(f"{base}/api/cve?page={page}", headers=hdr)
            out += d.get("results", [])
            if not d.get("next"):
                break
        return out
    return cache.get("opencve-subscribed", 6 * HOUR, fetch)
