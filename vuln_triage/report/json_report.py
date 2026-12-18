from __future__ import annotations

import collections
import json
from pathlib import Path

from ..models import Finding


def write(path: Path, meta: dict, findings: list[Finding]) -> dict:
    counts = collections.Counter(f.priority for f in findings)
    doc = {"meta": meta, "counts": dict(counts), "findings": [f.to_dict() for f in findings]}
    path.write_text(json.dumps(doc, indent=1, ensure_ascii=False))
    return doc
