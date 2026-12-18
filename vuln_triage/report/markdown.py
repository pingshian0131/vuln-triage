from __future__ import annotations

import collections
from pathlib import Path

from functools import cmp_to_key

from ..dpkgver import compare as _vcmp
from ..models import Finding
from ..triage.rules import PRIORITY_ORDER



def _cell(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def render(meta: dict, findings: list[Finding], review: list[dict]) -> str:
    counts = collections.Counter(f.priority for f in findings)
    L = [f"# Vulnerability triage: {meta['host']}", "",
         f"Collected {meta['collected_at']}, triaged {meta['triaged_at']}. "
         f"{meta['components']} components checked on {meta['assets']} assets.", "",
         "| Priority | Count | Meaning |", "|---|---|---|"]
    meaning = {"P0": "exploited in the wild, running: fix now",
               "P1": "exposed to the internet and high risk: fix within days",
               "NeedsReview": "not enough data to rate automatically",
               "P2": "serious, but not exposed or no exploitation signal: next planned update",
               "P3": "low risk: routine updates",
               "Filtered": "does not apply here (not running, dev-only, unused tooling)"}
    for p in PRIORITY_ORDER:
        L.append(f"| {p} | {counts.get(p, 0)} | {meaning[p]} |")
    ch = meta.get("changes")
    if ch:
        L += ["", f"**Since the previous run** ({ch['previous']}): {ch['resolved_total']} findings resolved, "
                  f"{ch['new_total']} new.", ""]
        for r in ch["resolved"]:
            L.append(f"- ✅ Resolved: **{r['vuln_id']}** ({r['priority']}) in {r['component']} on {r['asset']}")
        for r in ch["new"]:
            L.append(f"- 🆕 New: **{r['vuln_id']}** ({r['priority']}) in {r['component']} on {r['asset']}")
    if meta.get("notes"):
        L += ["", "**Coverage notes**", ""] + [f"- {n}" for n in meta["notes"]]

    for p in PRIORITY_ORDER:
        group = [f for f in findings if f.priority == p]
        if not group:
            continue
        L += ["", f"## {p} ({len(group)})", ""]
        detailed = [f for f in group if p in ("P0", "P1", "NeedsReview") or f.review
                    or any(x.startswith("artex:") for x in f.sources)]
        rest = [f for f in group if f not in detailed]
        if detailed:
            for f in detailed:
                L += [f"### {f.vuln_id}: {f.component.name} {f.component.version} on {f.asset.name}", ""]
                if f.summary:
                    L += [f"> {_cell(f.summary[:300])}", ""]
                L += [f"- **Why {p}:** " + "; ".join(f.reasons),
                      f"- **Component:** {f.component.name} {f.component.version} ({f.component.layer}, {f.component.ecosystem})",
                      f"- **Exposure:** {f.asset.exposure}: " + "; ".join(f.asset.exposure_detail),
                      f"- **Action:** {f.action}"]
                if f.fixed_version:
                    L.append(f"- **Fixed in:** {f.fixed_version}")
                L.append(f"- **Sources:** {', '.join(f.sources)}" + (" · sent to review" if f.review else ""))
                if f.references:
                    L.append(f"- **References:** " + " ".join(f.references[:3]))
                L.append("")
        if rest:
            # Collapse by asset + component: these are long, low-signal lists
            by = collections.defaultdict(list)
            for f in rest:
                tmpl = f.action.replace(f.fixed_version, "{fix}") if f.fixed_version else f.action
                by[(f.asset.name, f.component.name, f.component.version, f.component.layer, tmpl)].append(f)
            L += ["| Asset | Component | Vulns | Max CVSS | Typical reason | Action |", "|---|---|---|---|---|---|"]
            for (asset, name, ver, layer, act), fs in sorted(by.items(), key=lambda kv: (-len(kv[1]), kv[0])):
                top = sorted(fs, key=lambda f: -(f.cvss or 0))
                mx = top[0].cvss or "-"
                ids = ", ".join(f.vuln_id for f in top[:3]) + (f" +{len(fs) - 3}" if len(fs) > 3 else "")
                why = collections.Counter(f.reasons[0] for f in fs).most_common(1)[0][0]
                fixes = [f.fixed_version for f in fs if f.fixed_version]
                if "{fix}" in act:  # one upgrade covers them all: show the highest fixed version
                    act = act.replace("{fix}", max(fixes, key=cmp_to_key(_vcmp)))
                L.append(f"| {asset} | {name} {ver} ({layer}) | {len(fs)}: {_cell(ids)} | {mx} | {_cell(why)} | {_cell(act)} |")

    oc = meta.get("opencve")
    if oc:
        L += ["", "## OpenCVE subscriptions", "",
              f"{oc['updated_30d']} subscribed CVEs were updated in the last 30 days; "
              f"{len(oc['matched'])} match installed software (tagged `opencve` above).", ""]
        if oc["unmatched"]:
            L += ["Watched but not affecting anything installed here:", ""]
            L += [f"- {r['cve_id']}: {_cell(r.get('title') or '')[:120]}" for r in oc["unmatched"][:20]]
            if len(oc["unmatched"]) > 20:
                L.append(f"- … and {len(oc['unmatched']) - 20} more (see triage.json)")

    if review:
        L += ["", "## Sent to review", "",
              "These go to the review hook (LLM re-check; ARTEX verification only for targets in scope).", ""]
        for r in review:
            tgt = r["verification_target"] or "not in scope: no active testing"
            L.append(f"- **{r['vuln_id']}** ({r['priority']}) on {r['asset']}: {r['question']} Target: {tgt}")
    return "\n".join(L) + "\n"


def write(path: Path, meta: dict, findings: list[Finding], review: list[dict]) -> None:
    path.write_text(render(meta, findings, review))
