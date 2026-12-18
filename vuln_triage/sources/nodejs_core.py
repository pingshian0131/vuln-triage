"""Node.js core vulnerability database maintained by the Node.js security WG.

Entries carry npm-style ranges: {"vulnerable": "22.x || 24.x", "patched": "^22.23.4 || ^24.22.1"}.
It lags new advisories by days, so recent CVEs come from NVD + the CVE record as well.
"""
from __future__ import annotations

from ..cache import DAY, Cache
from ..http import get_json
from ..versions import satisfies

URL = "https://raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json"


def affecting(version: str, cache: Cache) -> list[dict]:
    db = cache.get("nodejs-core-index", DAY, lambda: get_json(URL))
    hits = []
    for key, e in db.items():
        try:
            vulnerable = satisfies(version, e.get("vulnerable") or "")
            patched = bool(e.get("patched")) and satisfies(version, e["patched"])
        except ValueError:
            continue
        if vulnerable and not patched:
            hits.append({"id": f"nodejs-core-{key}", **e})
    return hits
