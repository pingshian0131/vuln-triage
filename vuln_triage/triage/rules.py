"""Hard triage rules. Every decision records the reasons that led to it.

Order matters; the first rule that applies wins:

  Filtered    the component does not matter here: service not running, dev dependency not
              installed in the image, or a tool that ships in the image but the app never loads
              (KEV-listed items are never filtered this way; they go to NeedsReview)
  P0          listed in CISA KEV and the service is running
  P1          exposed to the internet and (EPSS > epss_high or CVSS >= cvss_critical)
  NeedsReview no CVSS and no EPSS: not enough data to decide automatically
  P2          CVSS >= cvss_schedule or EPSS >= epss_schedule, but not exposed / no exploitation signal
  P3          everything else (low severity, or host packages no running service is tied to)

Backported fixes never reach these rules: OSV matches distro packages against the distro's
own fixed versions, so a patched package produces no finding at all.
"""
from __future__ import annotations

import re

from ..dpkgver import compare as dpkg_compare
from ..models import Finding

DISTRO_PREFIXES = ("Ubuntu", "Debian", "Alpine")
AV_TEXT = {"L": "attack vector is local (needs a shell or local file on the host)",
           "P": "attack vector is physical",
           "A": "attack vector is adjacent network (same LAN segment)"}

EXPOSURE_TEXT = {
    "public": "exposed to the internet",
    "lan": "reachable on the local network only",
    "tailnet": "reachable only over the private tailnet",
    "loopback": "bound to localhost only",
    "internal": "not published; reachable only from containers on the same network",
    "local": "runs on the host with no listening socket",
    "unknown": "exposure unknown",
}


def _fmt_epss(f: Finding) -> str:
    if f.epss is None:
        return "no EPSS score yet" if f.vuln_id.startswith("CVE-") else "no EPSS (no CVE id)"
    return f"EPSS {f.epss:.3f} (percentile {f.epss_percentile:.2f})"


def _fmt_cvss(f: Finding) -> str:
    if f.cvss is None:
        return "no CVSS"
    est = " (estimated from severity label)" if (f.cvss_source or "").startswith("estimated") else ""
    return f"CVSS {f.cvss}{est}"


KERNEL_PREFIX = re.compile(r"vulnerability has been resolved:\s*((?:[A-Za-z0-9_./-]+:\s*){1,3})")


def _module_candidates(summary: str) -> list[str]:
    """'block/rnbd-srv: ...' -> ['rnbd_srv', 'rnbd_server', 'block', ...]; most specific first."""
    m = KERNEL_PREFIX.search(summary or "")
    if not m:
        return []
    parts = [p.strip() for p in m.group(1).split(":") if p.strip()]
    names = []
    for p in reversed(parts):                 # "netfilter: nf_conntrack:" -> nf_conntrack first
        for seg in reversed(p.split("/")):     # "IB/isert" -> isert first
            n = seg.lower().replace("-", "_")
            names += [n, n.replace("_srv", "_server"), n.replace("_clt", "_client"), "ib_" + n]
    return list(dict.fromkeys(names))


def kernel_module_state(f: Finding) -> tuple[str, str] | None:
    """('loaded'|'not-loaded', module) when the CVE's subsystem maps to a known module."""
    mods = f.asset.modules
    if not mods:
        return None
    cands = _module_candidates(f.summary)
    for n in cands:
        if n in mods["builtin"] or n in mods["loaded"]:
            return ("loaded", n)
    for n in cands:
        if n in mods["available"]:
            return ("not-loaded", n)
    return None


def attack_vector(f: Finding) -> str | None:
    if f.cvss_vector:
        for part in f.cvss_vector.split("/"):
            if part.startswith("AV:"):
                return part[3:]
    return None


def _upgrade(f: Finding) -> str:
    pend = f.asset.pending_kernel
    if f.component.layer == "kernel" and pend and f.fixed_version:
        try:
            if dpkg_compare(pend, f.fixed_version) >= 0:
                return f"Reboot into the installed kernel {pend} (it contains the fix)"
        except Exception:
            pass
    if not f.fixed_version and f.component.ecosystem.startswith(DISTRO_PREFIXES):
        return "No fixed package from the distro yet; watch for an update"
    target = f"{f.component.name} {f.fixed_version}" if f.fixed_version else f"a fixed {f.component.name} release"
    if f.asset.kind == "container" and f.component.layer in ("os", "runtime"):
        return f"Rebuild the image on a base with {target}"
    where = {"runtime": "base image / runtime", "os": "OS package", "os-unmapped": "OS package",
             "kernel": "kernel", "app": "app dependency", "tooling": "image tooling"}.get(f.component.layer, f.component.layer)
    return f"Upgrade {where} to {target}"


def decide(f: Finding, th: dict) -> None:
    a, c = f.asset, f.component
    exp = EXPOSURE_TEXT.get(a.exposure, a.exposure)
    facts = [_fmt_cvss(f), _fmt_epss(f), "in CISA KEV" if f.kev is not None else "not in CISA KEV", exp]

    def set_(prio: str, why: list[str], action: str):
        f.priority, f.reasons, f.action = prio, why, action

    av = attack_vector(f)
    if av in AV_TEXT:
        facts.append(AV_TEXT[av])
    if f.fixed_version is None and c.ecosystem.startswith(DISTRO_PREFIXES):
        facts.append("no fixed package from the distro yet")

    if c.layer == "vm-firmware":
        return set_("Filtered", [a.exposure_detail[0]] + facts, "None in the guest; the hypervisor provider applies it")
    if not a.running:
        why = a.exposure_detail[0] if a.exposure_detail else "service is not running"
        if f.kev is not None:
            return set_("NeedsReview", [f"KEV-listed, but {why}; confirm nothing starts it"] + facts,
                        _upgrade(f) + ", or remove the package if unused")
        return set_("Filtered", [why] + facts, "None while it stays unused; or remove the package")
    if c.layer == "app-dev":
        if f.kev is not None:
            return set_("NeedsReview", ["KEV-listed, in a devDependency; confirm it is not installed in the image"] + facts,
                        "Confirm the production image is built without dev dependencies")
        return set_("Filtered", ["devDependency: not installed in the production image (npm ci --omit=dev)"] + facts,
                    "None for production; update in the dev toolchain when convenient")
    if c.layer == "tooling":
        if f.kev is not None:
            return set_("NeedsReview", [f"KEV-listed, in tooling shipped with the image ({c.path})"] + facts,
                        "Check whether anything runs this tool at runtime; rebuild on a newer base image")
        return set_("Filtered", [f"ships with the image's npm CLI ({c.path}); the app does not load it"] + facts,
                    "None now; picked up by the next base image upgrade")

    # Exposure only matters for network attack vectors; AV:L/P bugs need access to the box first.
    external = a.exposure == "public" and av in (None, "N")
    downgrade: list[str] = []
    if c.layer == "kernel":
        ms = kernel_module_state(f)
        if ms and ms[0] == "not-loaded":
            facts.append(f"kernel module {ms[1]} is not loaded (it could still be auto-loaded)")
            downgrade.append(f"kernel module {ms[1]} is not loaded")
        elif ms:
            facts.append(f"kernel code {ms[1]} is loaded or built in")
    if f.distro_priority in ("negligible", "unimportant", "low", "medium") and (f.cvss or 0) >= th["cvss_critical"]:
        facts.append(f"{c.ecosystem.split(':')[0]} rates it {f.distro_priority} for its own build")
        downgrade.append(f"the distro rates it {f.distro_priority}")
    if f.kev is not None:
        why = ["listed in CISA KEV: exploited in the wild"]
        if (f.kev or {}).get("knownRansomwareCampaignUse") == "Known":
            why.append("used in ransomware campaigns")
        why += facts
        if c.layer == "os-unmapped":
            return set_("NeedsReview", why + ["host package with no listening process mapped; confirm what uses it"],
                        _upgrade(f) + " (KEV due date " + (f.kev or {}).get("dueDate", "?") + ")")
        return set_("P0", why, _upgrade(f) + " now and restart the service")

    if c.layer == "os-unmapped":
        if (f.cvss or 0) >= th["cvss_critical"] and av == "N" and f.fixed_version:
            return set_("P2", ["critical network-reachable bug in a host library; may be used by an exposed service"]
                        + facts, _upgrade(f) + " in the next planned update")
        return set_("P3", ["host library or tool, not tied to a running service"] + facts,
                    _upgrade(f) + " with routine updates")

    epss_hi = f.epss is not None and f.epss > th["epss_high"]
    cvss_hi = f.cvss is not None and f.cvss >= th["cvss_critical"]
    if downgrade and not epss_hi:
        if (f.cvss or 0) >= th["cvss_schedule"] and not any("not loaded" in d for d in downgrade):
            return set_("P2", [f"critical by CVSS, but {'; '.join(downgrade)}"] + facts, _upgrade(f) + " in the next planned update")
        return set_("P3", [f"{'; '.join(downgrade)}"] + facts, _upgrade(f) + " with routine updates")
    if external and (epss_hi or cvss_hi):
        return set_("P1", (["high exploitation probability"] if epss_hi else ["critical severity"]) + facts,
                    _upgrade(f) + " within days")

    if f.cvss is None and f.epss is None:
        return set_("NeedsReview", ["no CVSS and no EPSS: cannot rate automatically"] + facts,
                    "Read the advisory and rate it by hand")

    if (f.cvss is not None and f.cvss >= th["cvss_schedule"]) or (f.epss is not None and f.epss >= th["epss_schedule"]):
        why = []
        if cvss_hi and not external:
            reason = AV_TEXT.get(av) if a.exposure == "public" and av in AV_TEXT else exp
            why.append(f"critical severity, but {reason}: downgraded from P1")
        if f.epss is None:
            why.append("no exploitation-probability data yet; re-check when EPSS publishes a score")
        return set_("P2", why + facts, _upgrade(f) + " in the next planned update")

    return set_("P3", facts, _upgrade(f) + " with routine updates")


def flag_reviews(findings: list[Finding], cfg: dict) -> None:
    critical_no_epss = cfg.get("review", {}).get("critical_without_epss", True)
    th = cfg["thresholds"]
    for f in findings:
        f.review = f.priority in ("P0", "P1", "NeedsReview") or (
            critical_no_epss and f.priority != "Filtered" and f.cvss is not None
            and f.cvss >= th["cvss_critical"] and f.epss is None)


def apply_verifications(findings: list[Finding], verifications: list[dict]) -> None:
    """Fold verdicts of finished verification tasks (ARTEX) into matching findings.

    A verdict is about one CVE on one asset; it is used while that finding still exists
    (an upgrade makes the finding, and with it the verdict, go away).
    """
    latest: dict[tuple, dict] = {}
    for v in verifications:
        key = (v.get("vuln_id"), v.get("asset"))
        if key not in latest or (v.get("finished_at") or "") > (latest[key].get("finished_at") or ""):
            latest[key] = v
    for f in findings:
        v = latest.get((f.vuln_id, f.asset.name))
        if not v or not v.get("verdict"):
            continue
        note = f"verified by ARTEX task {v['task_id']} ({(v.get('finished_at') or '')[:10]}): {v['verdict']}"
        f.sources = sorted(set(f.sources + [f"artex:{v['task_id']}"]))
        if v["verdict"] == "affected and reachable":
            if f.priority not in ("P0", "P1"):
                f.reasons.insert(0, f"{note}: raised from {f.priority}")
                f.priority = "P1"
            else:
                f.reasons.insert(0, note)
            f.review = True
        elif v["verdict"] in ("affected but not reachable", "not affected"):
            f.reasons.insert(0, note)
            f.review = False  # answered; do not queue it for verification again
        else:
            f.reasons.insert(0, note)


PRIORITY_ORDER = ["P0", "P1", "NeedsReview", "P2", "P3", "Filtered"]


def sort_key(f: Finding):
    return (PRIORITY_ORDER.index(f.priority), -(f.cvss or 0), -(f.epss or 0), f.vuln_id)
