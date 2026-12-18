"""Review hook: hand P0 / P1 / NeedsReview (and critical-without-EPSS) findings to a reviewer.

The hook does not make decisions on its own. It writes a review queue (review.json) that an
agent such as OpenClaw reads: an LLM re-checks each item against the advisory, and for items
on a running web service the agent may open a scoped ARTEX verification task.

Optionally, VULN_TRIAGE_REVIEW_CMD names a command that receives the queue on stdin
(for example a script that posts to an OpenClaw webhook). Its stdout is saved next to the report.
"""
from __future__ import annotations

import json
import os
import shlex
import subprocess
from pathlib import Path

from ..models import Finding

QUESTIONS = {
    "P0": "Exploited in the wild and running. Confirm the installed version is affected and that the "
          "vulnerable code path is reachable in this deployment; propose the upgrade.",
    "P1": "Exposed and high risk. Confirm reachability from the internet and whether the vulnerable "
          "feature is used; propose the upgrade window.",
    "NeedsReview": "Automatic rating was not possible. Read the advisory and assign P0-P3 or Filtered, "
                   "with a reason.",
    "P2": "Critical severity without exploitation data yet. Check the advisory for preconditions "
          "(configuration, feature use, deployment) that make it more or less serious here.",
}


def review_queue(findings: list[Finding], scope: dict[str, str]) -> list[dict]:
    items = []
    for f in findings:
        if not f.review:
            continue
        target = scope.get(f.asset.name)
        items.append({
            "vuln_id": f.vuln_id,
            "priority": f.priority,
            "asset": f.asset.name,
            "component": f"{f.component.name} {f.component.version} ({f.component.layer})",
            "exposure": f.asset.exposure,
            "reasons": f.reasons,
            "references": f.references,
            "question": QUESTIONS.get(f.priority, QUESTIONS["NeedsReview"]),
            # Only assets listed in config/assets.toml [scope] may be actively tested.
            "verification_target": target,
            "verification_allowed": bool(target),
        })
    return items


def run(queue: list[dict], out_dir: Path) -> str | None:
    path = out_dir / "review.json"
    path.write_text(json.dumps(queue, indent=2, ensure_ascii=False))
    cmd = os.environ.get("VULN_TRIAGE_REVIEW_CMD")
    if not cmd or not queue:
        return None
    p = subprocess.run(shlex.split(cmd), input=json.dumps(queue), capture_output=True, text=True, timeout=600)
    (out_dir / "review-hook.out").write_text(p.stdout + p.stderr)
    return f"review hook exited {p.returncode}"
