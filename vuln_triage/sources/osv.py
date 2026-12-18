"""OSV.dev: package + version -> vulnerabilities, matched server side.

Distro ecosystems (Alpine, Ubuntu, Debian) carry the distro's own fixed versions, so a
backported fix (e.g. 1.2.3-1ubuntu0.4) is not reported as vulnerable.
"""
from __future__ import annotations

import hashlib
from concurrent.futures import ThreadPoolExecutor

from ..cache import DAY, HOUR, Cache
from ..http import get_json, post_json

API = "https://api.osv.dev/v1"
BATCH = 1000


def query(components: list[dict], cache: Cache) -> list[list[str]]:
    """components: [{"name", "version", "ecosystem"}] -> list of OSV ids per component."""
    results: list[list[str]] = []
    for i in range(0, len(components), BATCH):
        chunk = components[i:i + BATCH]
        ident = "\n".join(f'{c["ecosystem"]}|{c["name"]}|{c["version"]}' for c in chunk)
        key = "osv-batch-" + hashlib.sha256(ident.encode()).hexdigest()[:24]
        queries = [{"package": {"name": c["name"], "ecosystem": c["ecosystem"]}, "version": c["version"]}
                   for c in chunk]
        data = cache.get(key, 6 * HOUR, lambda q=queries: post_json(f"{API}/querybatch", {"queries": q}, timeout=60))
        for r in data.get("results", []):
            results.append([v["id"] for v in r.get("vulns", [])])
    return results


def details(ids: list[str], cache: Cache, workers: int = 8) -> dict[str, dict]:
    def one(vid: str):
        return vid, cache.get(f"osv-vuln-{vid}", DAY, lambda: get_json(f"{API}/vulns/{vid}"))
    with ThreadPoolExecutor(workers) as pool:
        return dict(pool.map(one, sorted(set(ids))))
