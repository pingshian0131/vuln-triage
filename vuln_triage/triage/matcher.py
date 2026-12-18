"""Match installed components against vulnerability sources and attach intel (KEV, EPSS, CVSS)."""
from __future__ import annotations

import re
import sys
from concurrent.futures import ThreadPoolExecutor

from ..cache import Cache
from ..cvss import LABEL_SCORE, base_score
from ..models import Asset, Component, Finding
from ..sources import cverecord, epss, kev, nodejs_core, nvd, opencve, osv
from ..versions import in_cve_affected

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
OSV_LAYERS = {"os", "os-unmapped", "kernel", "vm-firmware", "app", "app-dev", "tooling"}
# Layers worth one extra CVE-record lookup when OSV has no usable CVSS
CVSS_LOOKUP_LAYERS = {"os", "app", "runtime"}


def log(msg: str) -> None:
    print(f"[match] {msg}", file=sys.stderr)


def _cve_of(vid: str, d: dict) -> tuple[str, list[str]]:
    names = [vid] + d.get("aliases", []) + d.get("upstream", [])
    cves = sorted({m.group(0) for n in names for m in [CVE_RE.search(n)] if m})
    return (cves[0] if cves else vid), sorted(set(names) - {vid})


def _osv_cvss(d: dict) -> tuple[float | None, str | None, str | None]:
    for s in d.get("severity", []):
        if s.get("type") == "CVSS_V3":
            sc = base_score(s["score"])
            if sc is not None:
                return sc, s["score"], "vector"
    labels = [s.get("score", "") for s in d.get("severity", []) if s.get("type") in ("Ubuntu", "Debian")]
    labels.append((d.get("database_specific") or {}).get("severity", ""))
    for aff in d.get("affected", []):
        labels.append((aff.get("ecosystem_specific") or {}).get("severity", ""))
        labels.append((aff.get("database_specific") or {}).get("severity", ""))
    for lab in labels:
        if isinstance(lab, str) and lab.lower() in LABEL_SCORE:
            return LABEL_SCORE[lab.lower()], None, f"estimated-from-label:{lab.lower()}"
    return None, None, None


def _same_ecosystem(osv_eco: str, comp_eco: str) -> bool:
    # Distro ecosystems must match the exact release ("Ubuntu:24.04:LTS"), never another release's fix.
    if ":" in comp_eco:
        return osv_eco == comp_eco
    return osv_eco.split(":")[0] == comp_eco


def _distro_priority(d: dict) -> str | None:
    for s in d.get("severity", []):
        if s.get("type") in ("Ubuntu", "Debian") and isinstance(s.get("score"), str):
            return s["score"].lower()
    return None


def _osv_fixed(d: dict, comp: Component) -> str | None:
    for aff in d.get("affected", []):
        pkg = aff.get("package", {})
        if pkg.get("name") != comp.name or not _same_ecosystem(pkg.get("ecosystem", ""), comp.ecosystem):
            continue
        for r in aff.get("ranges", []):
            fixed = [e["fixed"] for e in r.get("events", []) if "fixed" in e]
            if fixed:
                return fixed[-1]
    return None


def match_osv(comps: list[Component], assets: dict[str, Asset], cache: Cache) -> list[Finding]:
    targets = [c for c in comps if c.layer in OSV_LAYERS]
    log(f"OSV: querying {len(targets)} components")
    ids_per = osv.query([{"name": c.name, "version": c.version, "ecosystem": c.ecosystem} for c in targets], cache)
    all_ids = sorted({i for ids in ids_per for i in ids})
    log(f"OSV: {len(all_ids)} distinct advisories, fetching details")
    det = osv.details(all_ids, cache)
    out = []
    for comp, ids in zip(targets, ids_per):
        for vid in ids:
            d = det.get(vid) or {}
            if d.get("withdrawn"):
                continue
            cve, aliases = _cve_of(vid, d)
            score, vector, src = _osv_cvss(d)
            out.append(Finding(
                vuln_id=cve, aliases=aliases, component=comp, asset=assets[comp.asset],
                summary=(d.get("summary") or d.get("details") or "")[:300],
                cvss=score, cvss_vector=vector, cvss_source=src, fixed_version=_osv_fixed(d, comp),
                distro_priority=_distro_priority(d),
                references=[r["url"] for r in d.get("references", [])][:5], sources=[f"osv:{vid}"]))
    return out


def match_runtimes(comps: list[Component], assets: dict[str, Asset], cfg: dict, cache: Cache,
                   extra_cves: list[str] | None = None) -> list[Finding]:
    """extra_cves: more candidate CVE ids (e.g. OpenCVE subscriptions); their CVE records are checked too."""
    out = []
    for comp in [c for c in comps if c.layer == "runtime"]:
        rcfg = cfg.get("runtimes", {}).get(comp.name)
        if not rcfg:
            continue
        found: dict[str, Finding] = {}
        if rcfg.get("nodejs_core_db") and comp.name == "node":
            for e in nodejs_core.affecting(comp.version, cache):
                for cve in e.get("cve", []) or [e["id"]]:
                    found[cve] = Finding(
                        vuln_id=cve, aliases=[e["id"]], component=comp, asset=assets[comp.asset],
                        summary=e.get("description", ""), fixed_version=e.get("patched"),
                        references=[e["ref"]] if e.get("ref") else [], sources=["nodejs-security-wg"])
                    lab = (e.get("severity") or "").lower()
                    if lab in LABEL_SCORE:
                        found[cve].cvss, found[cve].cvss_source = LABEL_SCORE[lab], f"estimated-from-label:{lab}"
        products = {tuple(p) for p in rcfg.get("products", [])}
        try:
            recent = nvd.recent(rcfg["nvd_keyword"], set(rcfg.get("cna_ids", [])), cache)
        except Exception as e:  # NVD rate limits are common; OpenCVE candidates still get checked
            log(f"runtime {comp.name}: NVD unavailable ({e}); using other candidates only")
            recent = []
        recent = sorted(set(recent) | set(extra_cves or []))
        log(f"runtime {comp.name} {comp.version}: checking {len(recent)} candidate CVE records")
        with ThreadPoolExecutor(8) as pool:
            records = dict(zip(recent, pool.map(lambda c: cverecord.get(c, cache), recent)))
        for cve, rec in records.items():
            if not rec:
                continue
            for aff in rec.get("containers", {}).get("cna", {}).get("affected", []):
                if not _product_match(aff, products):
                    continue
                hits = [in_cve_affected(comp.version, v) for v in aff.get("versions", [])]
                if any(h is True for h in hits):
                    fixed = next((v.get("lessThan") for v in aff.get("versions", [])
                                  if in_cve_affected(comp.version, v)), None)
                    f = found.get(cve) or Finding(vuln_id=cve, aliases=[], component=comp, asset=assets[comp.asset])
                    f.summary = f.summary or cverecord.summary(rec)
                    f.fixed_version = fixed or f.fixed_version
                    f.references = f.references or cverecord.references(rec)
                    f.sources = sorted(set(f.sources + ["cve-record"]))
                    found[cve] = f
        out += found.values()
    return out


def _product_match(aff: dict, products: set[tuple]) -> bool:
    """CNA records sometimes leave the vendor as "n/a" (PostgreSQL does): then match on product alone."""
    vendor, product = aff.get("vendor", "").lower().strip(), aff.get("product", "").lower().strip()
    return any(product == p and (vendor == v or vendor in ("n/a", "", "*")) for v, p in products)


def merge(findings: list[Finding]) -> list[Finding]:
    by: dict[tuple, Finding] = {}
    for f in findings:
        k = (f.asset.name, f.component.name, f.component.layer, f.vuln_id)
        if k in by:
            g = by[k]
            g.sources = sorted(set(g.sources + f.sources))
            g.aliases = sorted(set(g.aliases + f.aliases))
            if g.cvss is None or (g.cvss_source or "").startswith("estimated") and f.cvss_source == "vector":
                g.cvss, g.cvss_vector, g.cvss_source = f.cvss, f.cvss_vector, f.cvss_source
            g.fixed_version = g.fixed_version or f.fixed_version
            g.distro_priority = g.distro_priority or f.distro_priority
        else:
            by[k] = f
    return list(by.values())


def enrich(findings: list[Finding], cache: Cache) -> None:
    catalog = kev.load(cache)
    cves = sorted({f.vuln_id for f in findings if f.vuln_id.startswith("CVE-")})
    log(f"enrich: {len(cves)} CVEs against KEV and EPSS")
    scores = epss.scores(cves, cache)
    need_record = sorted({f.vuln_id for f in findings if f.vuln_id.startswith("CVE-")
                          and f.component.layer in CVSS_LOOKUP_LAYERS
                          and (f.cvss is None or (f.cvss_source or "").startswith("estimated"))})
    with ThreadPoolExecutor(8) as pool:
        records = dict(zip(need_record, pool.map(lambda c: cverecord.get(c, cache), need_record)))
    for f in findings:
        if f.vuln_id in catalog:
            f.kev = catalog[f.vuln_id]
        s = scores.get(f.vuln_id)
        if s:
            f.epss, f.epss_percentile = s["epss"], s["percentile"]
        rec = records.get(f.vuln_id)
        if rec:
            sc, vec = cverecord.cvss(rec)
            if sc is not None:
                f.cvss, f.cvss_vector, f.cvss_source = sc, vec, "cve-record"
            if not f.summary:
                f.summary = cverecord.summary(rec)[:300]


def fetch_opencve(cache: Cache, notes: list[str]) -> list[dict] | None:
    if not opencve.enabled():
        notes.append("OpenCVE not configured (OPENCVE_TOKEN / OPENCVE_ORG / OPENCVE_PROJECT); advisory feed skipped")
        return None
    try:
        return opencve.project_cves(cache)
    except Exception as e:  # an advisory feed outage must not stop triage
        notes.append(f"OpenCVE unavailable: {e}")
        return None


def tag_opencve(findings: list[Finding], rows: list[dict] | None) -> dict | None:
    """Tag findings whose CVE is in the OpenCVE project; return the unmatched watched CVEs."""
    if rows is None:
        return None
    watched = {r["cve_id"]: r for r in rows}
    hit = set()
    for f in findings:
        if f.vuln_id in watched:
            f.sources = sorted(set(f.sources + ["opencve"]))
            hit.add(f.vuln_id)
    unmatched = sorted((r for c, r in watched.items() if c not in hit), key=lambda r: r.get("updated_at") or "", reverse=True)
    log(f"OpenCVE: {len(watched)} subscribed CVEs updated in 30 days, {len(hit)} match installed software")
    return {"updated_30d": len(watched), "matched": sorted(hit), "unmatched": unmatched}
