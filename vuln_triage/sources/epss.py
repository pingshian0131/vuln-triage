"""FIRST EPSS: probability of exploitation in the next 30 days (public, no auth)."""
from __future__ import annotations

from ..cache import DAY, Cache
from ..http import get_json

URL = "https://api.first.org/data/v1/epss"
BATCH = 100


def scores(cves: list[str], cache: Cache) -> dict[str, dict | None]:
    """CVE id -> {"epss": float, "percentile": float} or None when EPSS has no score yet."""
    out: dict[str, dict | None] = {}
    missing = []
    for cve in sorted(set(c for c in cves if c.startswith("CVE-"))):
        hit = cache.peek(f"epss-{cve}", DAY)
        if hit is not None:
            out[cve] = hit or None
        else:
            missing.append(cve)
    for i in range(0, len(missing), BATCH):
        chunk = missing[i:i + BATCH]
        data = get_json(f"{URL}?cve={','.join(chunk)}&limit={BATCH}")
        got = {r["cve"]: {"epss": float(r["epss"]), "percentile": float(r["percentile"])}
               for r in data.get("data", [])}
        for cve in chunk:
            cache.put(f"epss-{cve}", got.get(cve, {}))  # {} = "asked, no score yet"
            out[cve] = got.get(cve)
    return out
