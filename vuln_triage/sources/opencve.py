"""OpenCVE API v2 (optional): CVEs matching the vendors/products a project subscribes to.

Needs an organization API token (Authorization: Bearer opc_org.<id>.<secret>):
  OPENCVE_TOKEN, OPENCVE_ORG, OPENCVE_PROJECT, and OPENCVE_URL for a self-hosted instance.
Without them this source is skipped.

Role in triage: an advisory feed. Subscribed CVEs that match an installed component are tagged
"opencve"; recently updated subscribed CVEs that match nothing installed are listed in the report,
so "we watched it and it does not apply here" is visible instead of silent.
"""
from __future__ import annotations

import datetime as dt
import os
import urllib.parse

from ..cache import HOUR, Cache
from ..http import get_json


def enabled() -> bool:
    return all(os.environ.get(k) for k in ("OPENCVE_TOKEN", "OPENCVE_ORG", "OPENCVE_PROJECT"))


def _base() -> str:
    return os.environ.get("OPENCVE_URL", "https://app.opencve.io").rstrip("/") + "/api/v2"


def _hdr() -> dict:
    return {"Authorization": f"Bearer {os.environ['OPENCVE_TOKEN']}"}


def project_cves(cache: Cache, days: int = 30, max_pages: int = 10) -> list[dict]:
    """Subscribed CVEs updated in the last `days` days: [{cve_id, title, updated_at}]."""
    if not enabled():
        return []
    org = urllib.parse.quote(os.environ["OPENCVE_ORG"])
    proj = urllib.parse.quote(os.environ["OPENCVE_PROJECT"])
    cutoff = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).isoformat()

    def fetch():
        out, url = [], f"{_base()}/organizations/{org}/projects/{proj}/cves?page_size=100"
        for _ in range(max_pages):
            d = get_json(url, headers=_hdr())
            out += [{k: r.get(k) for k in ("cve_id", "title", "updated_at")} for r in d.get("results", [])]
            url = d.get("next")
            if not url:
                break
        return out

    rows = cache.get(f"opencve-project-{org}-{proj}", 6 * HOUR, fetch)
    return [r for r in rows if (r.get("updated_at") or "") >= cutoff]


def subscriptions(cache: Cache) -> dict:
    if not enabled():
        return {}
    org = urllib.parse.quote(os.environ["OPENCVE_ORG"])
    proj = urllib.parse.quote(os.environ["OPENCVE_PROJECT"])
    return cache.get(f"opencve-subs-{org}-{proj}", 6 * HOUR,
                     lambda: get_json(f"{_base()}/organizations/{org}/projects/{proj}/subscriptions", headers=_hdr()))
