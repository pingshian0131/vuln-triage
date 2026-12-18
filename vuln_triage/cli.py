"""vuln-triage: collect, match, triage, report.

  vuln-triage collect --ssh rn > context.json      run the collector on a host
  vuln-triage run --context context.json -o out/   triage a collected context
  vuln-triage run --ssh rn -o out/                 both in one go
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import subprocess
import sys
import tomllib
from pathlib import Path

from . import envfile
from .cache import Cache
from .context import inventory
from .report import json_report, markdown
from .triage import hooks, matcher, rules

ROOT = Path(__file__).resolve().parent.parent
COLLECTOR = Path(__file__).resolve().parent / "context" / "collector.py"


def collect(ssh: str | None, ssh_config: str | None) -> dict:
    src = COLLECTOR.read_text()
    if ssh:
        cmd = ["ssh"] + (["-F", ssh_config] if ssh_config else []) + [ssh, "python3", "-"]
    else:
        cmd = [sys.executable, "-"]
    p = subprocess.run(cmd, input=src, capture_output=True, text=True, timeout=900)
    if p.returncode != 0:
        sys.exit(f"collector failed ({p.returncode}): {p.stderr[-500:]}")
    return json.loads(p.stdout)


def load_toml(path: Path) -> dict:
    return tomllib.loads(path.read_text()) if path.exists() else {}


def diff(prev: dict, findings) -> dict:
    """What changed since the previous run: resolved and new findings, ranked P0-P2 plus NeedsReview."""
    key = lambda vid, asset, comp: f"{vid}|{asset}|{comp}"
    now = {key(f.vuln_id, f.asset.name, f.component.name): f for f in findings}
    before = {key(f["vuln_id"], f["asset"]["name"], f["component"]["name"]): f for f in prev.get("findings", [])}
    notable = ("P0", "P1", "P2", "NeedsReview")
    resolved = [{"vuln_id": f["vuln_id"], "asset": f["asset"]["name"], "priority": f["priority"],
                 "component": f"{f['component']['name']} {f['component']['version']}"}
                for k, f in before.items() if k not in now and f["priority"] in notable]
    new = [{"vuln_id": f.vuln_id, "asset": f.asset.name, "priority": f.priority,
            "component": f"{f.component.name} {f.component.version}"}
           for k, f in now.items() if k not in before and f.priority in notable]
    return {"previous": prev.get("meta", {}).get("triaged_at"), "resolved": resolved, "new": new,
            "resolved_total": sum(1 for k in before if k not in now),
            "new_total": sum(1 for k in now if k not in before)}


def triage(ctx: dict, cfg: dict, scope: dict, cache: Cache, out: Path, previous: Path | None = None) -> dict:
    assets, comps, notes = inventory.build(ctx, cfg)
    oc_rows = matcher.fetch_opencve(cache, notes)
    findings = matcher.match_osv(comps, assets, cache) + matcher.match_runtimes(
        comps, assets, cfg, cache, extra_cves=[r["cve_id"] for r in oc_rows or []])
    findings = matcher.merge(findings)
    matcher.enrich(findings, cache)
    watched = matcher.tag_opencve(findings, oc_rows)
    for f in findings:
        rules.decide(f, cfg["thresholds"])
    rules.flag_reviews(findings, cfg)
    vpath = ROOT / "state" / "verifications.json"
    if vpath.exists():
        rules.apply_verifications(findings, json.loads(vpath.read_text()))
    findings.sort(key=rules.sort_key)

    out.mkdir(parents=True, exist_ok=True)
    prev_path = previous or (out / "triage.json")
    prev = json.loads(prev_path.read_text()) if prev_path.exists() else None
    meta = {"host": ctx["host"]["hostname"], "collected_at": ctx["collected_at"],
            "triaged_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "assets": len(assets), "components": len(comps), "notes": notes, "opencve": watched,
            "images": {c["name"]: c.get("image_id") for c in ctx.get("containers", [])}}
    if prev:
        meta["changes"] = diff(prev, findings)
    queue = hooks.review_queue(findings, scope)
    doc = json_report.write(out / "triage.json", meta, findings)
    markdown.write(out / "triage.md", meta, findings, queue)
    status = hooks.run(queue, out)
    print(json.dumps({"counts": doc["counts"], "review": len(queue), "out": str(out), "hook": status}))
    return doc


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="vuln-triage")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect", help="run the collector and print context JSON")
    r = sub.add_parser("run", help="collect (or load) context and triage it")
    for p in (c, r):
        p.add_argument("--ssh", help="ssh host to collect from (default: this machine)")
        p.add_argument("--ssh-config", help="ssh config file")
    r.add_argument("--context", type=Path, help="use a saved context.json instead of collecting")
    r.add_argument("-o", "--out", type=Path, default=ROOT / "out")
    r.add_argument("--config", type=Path, default=ROOT / "config" / "triage.toml")
    r.add_argument("--assets", type=Path, default=ROOT / "config" / "assets.toml")
    r.add_argument("--offline", action="store_true", help="use cached API data only")
    r.add_argument("--previous", type=Path, help="triage.json to compare with (default: the one in --out)")
    a = ap.parse_args(argv)
    envfile.load()

    if a.cmd == "collect":
        json.dump(collect(a.ssh, a.ssh_config), sys.stdout, indent=1)
        return 0
    ctx = json.loads(a.context.read_text()) if a.context else collect(a.ssh, a.ssh_config)
    if not a.context:
        a.out.mkdir(parents=True, exist_ok=True)
        (a.out / "context.json").write_text(json.dumps(ctx, indent=1))
    triage(ctx, load_toml(a.config), load_toml(a.assets).get("scope", {}), Cache(offline=a.offline), a.out, a.previous)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
