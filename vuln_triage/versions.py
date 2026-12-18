"""Small semver helpers: compare versions and evaluate npm-style ranges.

Enough for Node.js core advisories ("22.x || 24.x", "^26.12.1", ">=26.0.0 <26.15.1")
and CVE 5.x "affected" entries ({"version": "26.0.0", "lessThan": "26.15.1"}).
Pre-release tags compare lower than the release (27.0.0-alpha.0.4.0 < 27.0.0).
"""
from __future__ import annotations

import re

_NUM = re.compile(r"^v?(\d+)(?:\.(\d+|x|\*))?(?:\.(\d+|x|\*))?(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$")


def parse(v: str) -> tuple:
    m = _NUM.match(v.strip())
    if not m:
        raise ValueError(f"not a semver version: {v!r}")
    major, minor, patch, pre = m.groups()
    nums = tuple(int(x) if x and x.isdigit() else 0 for x in (major, minor, patch))
    pre_key = tuple((0, int(p)) if p.isdigit() else (1, p) for p in pre.split(".")) if pre else None
    return nums, pre_key


def compare(a: str, b: str) -> int:
    (na, pa), (nb, pb) = parse(a), parse(b)
    if na != nb:
        return -1 if na < nb else 1
    if pa == pb:
        return 0
    if pa is None:  # release > pre-release
        return 1
    if pb is None:
        return -1
    return -1 if pa < pb else 1


def _xrange(spec: str) -> list[tuple[str, str]]:
    """'26.x' -> [('>=','26.0.0'), ('<','27.0.0-0')]"""
    parts = spec.split(".")
    if len(parts) == 1 or parts[1] in ("x", "*"):
        major = int(parts[0])
        return [(">=", f"{major}.0.0-0"), ("<", f"{major + 1}.0.0-0")]
    major, minor = int(parts[0]), int(parts[1])
    return [(">=", f"{major}.{minor}.0-0"), ("<", f"{major}.{minor + 1}.0-0")]


def _comparators(group: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    tokens = re.findall(r"(>=|<=|>|<|=|\^|~)?\s*(v?[0-9][0-9A-Za-z.*+-]*|\*|x)", group)
    for op, ver in tokens:
        if ver in ("*", "x"):
            continue
        if re.search(r"\.(x|\*)", ver) or re.fullmatch(r"\d+", ver) or re.fullmatch(r"\d+\.\d+", ver):
            if op in ("", "="):
                out += _xrange(ver)
                continue
            ver = re.sub(r"\.(x|\*)", ".0", ver)
            ver = ver + ".0" * (2 - ver.count("."))
        if op == "^":
            (ma, mi, pa), _ = parse(ver)
            upper = f"{ma + 1}.0.0-0" if ma else (f"0.{mi + 1}.0-0" if mi else f"0.0.{pa + 1}-0")
            out += [(">=", ver), ("<", upper)]
        elif op == "~":
            (ma, mi, _pa), _ = parse(ver)
            out += [(">=", ver), ("<", f"{ma}.{mi + 1}.0-0")]
        else:
            out.append((op or "=", ver))
    return out


def satisfies(version: str, rng: str) -> bool:
    """npm-style range: groups joined by '||', comparators inside a group are ANDed."""
    for group in rng.split("||"):
        comps = _comparators(group.strip())
        if not comps:
            if group.strip() in ("*", "x", ""):
                return True
            continue
        ok = True
        for op, ref in comps:
            c = compare(version, ref)
            if not {"=": c == 0, ">": c > 0, ">=": c >= 0, "<": c < 0, "<=": c <= 0}[op]:
                ok = False
                break
        if ok:
            return True
    return False


def in_cve_affected(version: str, entry: dict) -> bool | None:
    """CVE 5.x affected.versions entry -> True (affected) / False / None (can't tell)."""
    try:
        start = entry.get("version")
        if entry.get("lessThan"):
            lo_ok = not start or start in ("0", "*") or compare(version, start) >= 0
            hit = lo_ok and compare(version, entry["lessThan"]) < 0
        elif entry.get("lessThanOrEqual"):
            lo_ok = not start or start in ("0", "*") or compare(version, start) >= 0
            hit = lo_ok and compare(version, entry["lessThanOrEqual"]) <= 0
        else:
            hit = compare(version, start) == 0
    except (ValueError, TypeError):
        return None
    return hit if entry.get("status", "affected") == "affected" else not hit
