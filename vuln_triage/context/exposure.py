"""Turn listening addresses and published ports into an exposure level."""
from __future__ import annotations

import ipaddress

ORDER = ["internal", "local", "loopback", "unknown", "tailnet", "lan", "public"]  # least to most exposed


def classify(addr: str, tailnet: list[str], host_has_public_ip: bool) -> str:
    if addr in ("0.0.0.0", "::", "*", ""):
        return "public" if host_has_public_ip else "lan"
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return "public"
    if ip.is_loopback:
        return "loopback"
    if any(ip in ipaddress.ip_network(n) for n in tailnet):
        return "tailnet"
    if ip.is_private or ip.is_link_local:
        return "lan"
    return "public"


def widest(levels: list[str]) -> str:
    return max(levels, key=ORDER.index) if levels else "internal"


def host_has_public_ip(ips: list[dict], tailnet: list[str]) -> bool:
    for a in ips:
        try:
            ip = ipaddress.ip_address(a["ip"])
        except (ValueError, KeyError, TypeError):
            continue
        if ip.is_global and not any(ip in ipaddress.ip_network(n) for n in tailnet):
            return True
    return False
