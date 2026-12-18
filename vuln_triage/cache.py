"""File cache for API responses, keyed by name, with a max age."""
from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path
from typing import Callable

DEFAULT_DIR = Path(os.environ.get("VULN_TRIAGE_CACHE", Path.home() / ".cache" / "vuln-triage"))


class Cache:
    def __init__(self, root: Path = DEFAULT_DIR, offline: bool = False):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.offline = offline  # use whatever is cached, never fetch

    def _path(self, key: str) -> Path:
        safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in key)[:80]
        return self.root / f"{safe}-{hashlib.sha256(key.encode()).hexdigest()[:12]}.json"

    def get(self, key: str, max_age: float, fetch: Callable[[], object]):
        p = self._path(key)
        if p.exists() and (self.offline or time.time() - p.stat().st_mtime < max_age):
            return json.loads(p.read_text())
        if self.offline:
            raise LookupError(f"offline and not cached: {key}")
        try:
            value = fetch()
        except Exception:
            if p.exists():  # stale beats nothing when an API is down
                return json.loads(p.read_text())
            raise
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(value))
        tmp.replace(p)
        return value


    def peek(self, key: str, max_age: float):
        p = self._path(key)
        if p.exists() and (self.offline or time.time() - p.stat().st_mtime < max_age):
            return json.loads(p.read_text())
        return None

    def put(self, key: str, value) -> None:
        p = self._path(key)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(value))
        tmp.replace(p)


HOUR = 3600
DAY = 24 * HOUR
