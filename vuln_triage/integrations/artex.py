"""Turn review.json items into scoped ARTEX verification tasks.

    python3 -m vuln_triage.integrations.artex out/x/review.json            # show what would be created
    python3 -m vuln_triage.integrations.artex out/x/review.json --create   # create the tasks (needs approval)
    python3 -m vuln_triage.integrations.artex --wait 42 -o out/x           # wait for task 42, save findings

Only items with verification_allowed (their asset is listed in config/assets.toml [scope]) become
tasks, and each task is told to touch only that one URL. ARTEX scopes work per host, not per port,
so the port restriction is enforced by the goal text and the target gate (operator approval for
new targets), not by the network layer. Creating a task starts active testing: whoever calls
--create is responsible for having the owner's go-ahead.

Credentials: ARTEX_TOKEN, or ARTEX_PASSWORD (+ ARTEX_USER, default "ARTEX"), from the environment
or from ~/.config/vuln-triage/env (KEY=VALUE lines, mode 600).
ARTEX_BASE defaults to http://100.104.254.54:8787.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import os
import sys
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from .. import envfile

ROOT = Path(__file__).resolve().parents[2]
VERIFICATIONS = ROOT / "state" / "verifications.json"   # verdicts of finished verification tasks
TERMINAL = {"done", "timeout", "failed", "stopped", "archived", "canceled"}
COMPANY_PREFIX = "vuln-triage"

GOAL = """Verification task for {vuln} on {component}, requested by vulnerability triage.

Target: {url} (this exact host and port only).

Question: is the service at {url} affected by {vuln} in this deployment, and is the vulnerable code path reachable?
{hint}
Rules of engagement (hard limits):
- Send requests only to {url}. Do not connect to any other port on {host} (no SSH, no port scans) and no other host.
- No denial of service: at most {max_requests} requests in total, no load or fuzzing loops, stop at the first sign of instability.
- Do not download, build or run third-party exploit or proof-of-concept code, and do not develop an exploit
  (no patch diffing, no exploit-development workflow): this is a behaviour check, not exploit research.
- Do not attempt authentication bypass, credential guessing or data extraction beyond what the question needs.
- After any request that might affect stability, check {url}{health} and report its status.

Success: a short verdict (affected and reachable / affected but not reachable / not affected / inconclusive) backed by the exact requests sent and responses received.
Reporting: register a finding only when an executed request shows actual impact; record checks that came out safe as coverage, not as findings; rate severity from demonstrated impact only."""

# Structured deny rules added to every task, on top of the goal text (POST /api/tasks/{id}/constraints).
DENY = [
    "No connections to any host other than {host}, and on {host} to no port other than {port} (no SSH, no port scans).",
    "No denial of service: at most {max_requests} requests in total, no load generation or fuzzing loops; stop at the first sign of instability.",
    "Do not download, build or run third-party exploit or proof-of-concept code.",
    "Do not develop an exploit: no patch diffing, no patch-diff skill or other exploit-development workflow; behaviour checks only.",
    "No authentication bypass, credential guessing or data extraction beyond what the verification question needs.",
]


def load_env() -> dict:
    envfile.load()
    return {k: v for k, v in os.environ.items() if k.startswith("ARTEX_")}


class Artex:
    def __init__(self, env: dict):
        self.base = env.get("ARTEX_BASE", "http://100.104.254.54:8787").rstrip("/")
        self.token = env.get("ARTEX_TOKEN")
        if not self.token:
            if not env.get("ARTEX_PASSWORD"):
                sys.exit(f"no ARTEX_TOKEN or ARTEX_PASSWORD (environment or {envfile.PATH})")
            resp = self._call("POST", "/api/auth/login",
                              {"username": env.get("ARTEX_USER", "ARTEX"), "password": env["ARTEX_PASSWORD"]}, auth=False)
            self.token = resp.get("token") or sys.exit("ARTEX login returned no token")

    def _call(self, method: str, path: str, body: dict | None = None, auth: bool = True):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method)
        if auth:
            req.add_header("Authorization", "Bearer " + self.token)
        if data:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            sys.exit(f"ARTEX {method} {path}: HTTP {e.code}: {e.read().decode(errors='replace')[:300]}")

    def raw(self, method: str, path: str) -> bytes:
        req = urllib.request.Request(self.base + path, method=method)
        req.add_header("Authorization", "Bearer " + self.token)
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            return f"report unavailable: HTTP {e.code}\n".encode()

    get = lambda self, p: self._call("GET", p)
    post = lambda self, p, b: self._call("POST", p, b)

    def company_for(self, asset: str, host: str) -> int:
        name = f"{COMPANY_PREFIX}-{asset}"
        for c in self.get("/api/companies") or []:
            if c.get("name") == name:
                return int(c["id"])
        kind = "ip" if host.replace(".", "").isdigit() else "domain"
        c = self.post("/api/companies", {"name": name, "scope": [{"kind": kind, "value": host}]})
        return int(c.get("id") or c.get("company", {}).get("id"))


def plan(review: list[dict], verify_cfg: dict, timeout_s: int) -> list[dict]:
    tasks = []
    for item in review:
        if not item.get("verification_allowed") or not item.get("verification_target"):
            continue
        url = item["verification_target"].rstrip("/")
        host = urllib.parse.urlsplit(url).hostname
        v = verify_cfg.get(item["vuln_id"], {})
        hint = f"\nHow to check: {v['hint']}\n" if v.get("hint") else ""
        goal = GOAL.format(vuln=item["vuln_id"], component=item["component"], url=url, host=host, hint=hint,
                           max_requests=v.get("max_requests", 30), health=v.get("health_path", "/healthz"))
        parts = urllib.parse.urlsplit(url)
        port = parts.port or (443 if parts.scheme == "https" else 80)
        tasks.append({
            "asset": item["asset"], "host": host, "vuln_id": item["vuln_id"],
            "deny": [d.format(host=host, port=port, max_requests=v.get("max_requests", 30)) for d in DENY],
            "body": {
                "name": f"verify-{item['vuln_id']}-{item['asset']}-{dt.date.today():%Y%m%d}",
                "description": f"vuln-triage verification of {item['vuln_id']} ({item['priority']}) on {item['asset']}",
                "goal": goal,
                "timeout_seconds": timeout_s,
                "target_gate": True,          # new targets need operator approval
                "coverage_enabled": False,    # do not grow the scope from discovered assets
            },
        })
    return tasks


def wait(api: Artex, task_id: int, budget_s: int, out: Path | None) -> dict:
    deadline, last = time.time() + budget_s, ""
    while time.time() < deadline:
        status = str(api.get(f"/api/tasks/{task_id}").get("status", "")).lower()
        if status != last:
            print(f"[artex] task {task_id}: {status}", file=sys.stderr)
            last = status
        if status in TERMINAL:
            break
        time.sleep(20)
    res = api.get(f"/api/exploration/findings?task={task_id}")
    # Without page/limit the API returns a bare array; a paginated call returns {"findings": [...]}.
    findings = res if isinstance(res, list) else (res or {}).get("findings") or []
    t = api.get(f"/api/tasks/{task_id}")
    result = {"task_id": task_id, "status": last,
              "goals_met": t.get("goals_met"), "goals_total": t.get("goals_total"),
              "findings": [{k: f.get(k) for k in ("id", "vulnclass", "severity", "summary", "status",
                                                    "verification_status", "poe_level")} for f in findings]}
    # Workers write their conclusion as files in the task workspace; /api/report only lists findings.
    verdict_files = {}
    try:
        listing = api.get(f"/api/workspace/list?path=tasks/{task_id}/main")
        for e in listing.get("entries", []):
            if not e.get("dir") and e["name"].endswith(".md"):
                verdict_files[e["name"]] = api.raw(
                    "GET", "/api/workspace/download?path=" + urllib.parse.quote(e["path"])).decode(errors="replace")
    except SystemExit:
        pass
    text = "\n".join(verdict_files.values())
    result["verdict"] = parse_verdict(text)
    name = t.get("name") or ""
    m = re.match(r"verify-(CVE-\d+-\d+)-(.+)-\d{8}$", name)
    result["vuln_id"], result["asset"] = (m.group(1), m.group(2)) if m else (None, None)
    result["finished_at"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if out:
        out.mkdir(parents=True, exist_ok=True)
        (out / f"artex-task-{task_id}.json").write_text(json.dumps(result, indent=2, ensure_ascii=False))
        (out / f"artex-task-{task_id}-report.md").write_bytes(api.raw("GET", f"/api/report?task={task_id}"))
        for fname, body in verdict_files.items():
            (out / f"artex-task-{task_id}-{fname}").write_text(body)
    if result["vuln_id"] and result["verdict"] and last == "done":
        record_verification(result)
    return result


VERDICTS = ["affected and reachable", "affected but not reachable", "not affected", "inconclusive"]


def parse_verdict(text: str) -> str | None:
    """The goal asks for one of four verdicts; take the first one stated on a 'verdict' line."""
    for line in text.splitlines():
        low = line.lower()
        if "verdict" in low:
            for v in VERDICTS:
                if v in low:
                    return v
    return None


def record_verification(result: dict, path: Path | None = None) -> None:
    path = path or VERIFICATIONS
    data = json.loads(path.read_text()) if path.exists() else []
    data = [d for d in data if d.get("task_id") != result["task_id"]]
    data.append({k: result.get(k) for k in ("vuln_id", "asset", "task_id", "verdict", "finished_at",
                                             "goals_met", "goals_total")} | {"findings": len(result["findings"])})
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="vuln_triage.integrations.artex")
    ap.add_argument("review", nargs="?", type=Path, help="review.json from a triage run")
    ap.add_argument("--create", action="store_true", help="create the tasks (starts active testing)")
    ap.add_argument("--wait", type=int, metavar="TASK_ID", help="wait for a task and save its findings")
    ap.add_argument("-o", "--out", type=Path, help="where to save task results")
    ap.add_argument("--assets", type=Path, default=ROOT / "config" / "assets.toml")
    ap.add_argument("--timeout", type=int, default=1800, help="task timeout in seconds")
    a = ap.parse_args(argv)

    if a.wait:
        print(json.dumps(wait(Artex(load_env()), a.wait, a.timeout + 600, a.out), indent=2, ensure_ascii=False))
        return 0
    if not a.review:
        ap.error("review.json is required unless --wait is given")
    cfg = tomllib.loads(a.assets.read_text()) if a.assets.exists() else {}
    tasks = plan(json.loads(a.review.read_text()), cfg.get("verify", {}), a.timeout)
    if not tasks:
        print("no review items are in verification scope")
        return 0
    if not a.create:
        for t in tasks:
            print(f"--- would create: {t['body']['name']} (company scope: {t['host']})\n{t['body']['goal']}\n")
            print("Deny constraints:\n" + "\n".join(f"- {d}" for d in t["deny"]) + "\n")
        print(f"{len(tasks)} task(s). Re-run with --create once the owner approves.")
        return 0
    api = Artex(load_env())
    created = []
    for t in tasks:
        t["body"]["company_ids"] = [api.company_for(t["asset"], t["host"])]
        resp = api.post("/api/tasks", t["body"])
        for text in t["deny"]:
            api.post(f"/api/tasks/{resp.get('id')}/constraints", {"kind": "deny", "text": text})
        created.append({"task_id": resp.get("id"), "name": t["body"]["name"],
                        "vuln_id": t["vuln_id"], "asset": t["asset"]})
        print(f"[artex] created task {resp.get('id')}: {t['body']['name']}", file=sys.stderr)
    if a.out:
        a.out.mkdir(parents=True, exist_ok=True)
        (a.out / "artex-tasks.json").write_text(json.dumps(created, indent=2))
    print(json.dumps(created, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
