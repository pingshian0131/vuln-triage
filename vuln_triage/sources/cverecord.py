"""CVE records (CVE 5.x JSON) from the CVE Services API, and helpers to read them."""
from __future__ import annotations

from ..cache import DAY, Cache
from ..http import HttpError, get_json

API = "https://cveawg.mitre.org/api/cve"


def get(cve: str, cache: Cache) -> dict | None:
    def fetch():
        try:
            return get_json(f"{API}/{cve}")
        except HttpError as e:
            if e.status == 404:
                return {}  # cached as "no record", so offline runs and re-runs skip it
            raise
    return cache.get(f"cverecord-{cve}", DAY, fetch) or None


def cvss(record: dict) -> tuple[float | None, str | None]:
    """Highest-version CVSS v3.x from the CNA, then from ADP containers."""
    containers = [record.get("containers", {}).get("cna", {})] + record.get("containers", {}).get("adp", [])
    for c in containers:
        for m in c.get("metrics", []):
            for k in ("cvssV3_1", "cvssV3_0"):
                if k in m:
                    return m[k].get("baseScore"), m[k].get("vectorString")
    return None, None


def summary(record: dict) -> str:
    for d in record.get("containers", {}).get("cna", {}).get("descriptions", []):
        if d.get("lang", "").startswith("en"):
            return d["value"]
    return ""


def references(record: dict) -> list[str]:
    return [r["url"] for r in record.get("containers", {}).get("cna", {}).get("references", [])][:8]
