"""Shared HTTP client: timeouts, retry with backoff on 429/5xx/network errors, JSON helpers."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from . import __version__

USER_AGENT = f"vuln-triage/{__version__} (+https://github.com/pingshian0131/vuln-triage)"


class HttpError(Exception):
    def __init__(self, url: str, status: int | None, body: str = ""):
        super().__init__(f"{url}: HTTP {status} {body[:200]}")
        self.status = status


def request(url: str, *, method: str = "GET", data: dict | None = None, headers: dict | None = None,
            timeout: int = 30, retries: int = 4, backoff: float = 2.0) -> bytes:
    body = json.dumps(data).encode() if data is not None else None
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if body is not None:
        hdrs["Content-Type"] = "application/json"
    hdrs.update(headers or {})
    last: Exception | None = None
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, data=body, method=method, headers=hdrs)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise HttpError(url, 404) from e
            last = HttpError(url, e.code, e.read().decode(errors="replace"))
            if e.code not in (408, 429) and e.code < 500:
                raise last from e
            wait = float(e.headers.get("Retry-After") or backoff * 2 ** attempt)
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            last = e
            wait = backoff * 2 ** attempt
        if attempt < retries:
            time.sleep(min(wait, 60))
    raise last if last else RuntimeError(url)


def get_json(url: str, **kw):
    return json.loads(request(url, **kw) or b"null")


def post_json(url: str, data: dict, **kw):
    return json.loads(request(url, method="POST", data=data, **kw) or b"null")
