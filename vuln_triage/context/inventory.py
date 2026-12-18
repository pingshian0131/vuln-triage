"""Build assets (what runs, how exposed) and components (what is installed) from context.json."""
from __future__ import annotations

from functools import cmp_to_key

from ..dpkgver import compare as dpkg_compare
from ..models import Asset, Component
from . import exposure


def os_ecosystem(osr: dict) -> str | None:
    distro, ver = osr.get("ID"), osr.get("VERSION_ID", "")
    if distro == "alpine":
        return "Alpine:v" + ".".join(ver.split(".")[:2])
    if distro == "debian":
        return f"Debian:{ver}"
    if distro == "ubuntu":
        return f"Ubuntu:{ver}" + (":LTS" if "LTS" in osr.get("VERSION", "") else "")
    return None


def build(ctx: dict, cfg: dict) -> tuple[dict[str, Asset], list[Component], list[str]]:
    tailnet = cfg["network"]["tailnet"]
    public_host = exposure.host_has_public_ip(ctx["host"].get("ips", []), tailnet)
    assets: dict[str, Asset] = {}
    comps: list[Component] = []
    notes: list[str] = []

    # --- containers
    for c in ctx.get("containers", []):
        levels, detail = [], []
        for p in c.get("published_ports", []):
            lvl = exposure.classify(p.get("host_ip") or "0.0.0.0", tailnet, public_host)
            levels.append(lvl)
            detail.append(f"{p.get('host_ip') or '0.0.0.0'}:{p.get('host_port')} -> {p['container_port']} ({lvl})")
        if not levels:
            detail.append("no published ports (reachable only from containers on the same network)")
        a = Asset("container", c["name"], image=c.get("image"), running=c.get("status") == "running",
                  exposure=exposure.widest(levels), exposure_detail=detail)
        assets[a.name] = a

        eco = os_ecosystem(c.get("os_release", {}))
        if c.get("packages") and eco:
            for p in c["packages"]:
                comps.append(Component(a.name, p["source"], p["source_version"], eco, "os", source_name=p["source"]))
        elif not c.get("packages"):
            notes.append(f"{a.name} ({c.get('image')}): no package inventory (scratch or distroless image); "
                         "its contents were not checked")
        for rt, ver in c.get("runtimes", {}).items():
            comps.append(Component(a.name, rt, ver, f"runtime:{rt}", "runtime"))
        for p in (c.get("app_npm") or {}).get("packages", []):
            comps.append(Component(a.name, p["name"], p["version"], "npm", "app-dev" if p.get("dev") else "app",
                                   path=p.get("path")))
        for p in c.get("tooling_npm", []):
            comps.append(Component(a.name, p["name"], p["version"], "npm", "tooling", path=p.get("path")))

    # --- host
    host = ctx["host"]["hostname"]
    host_eco = os_ecosystem(ctx["host"].get("os_release", {}))
    hcfg = cfg.get("host", {})
    pkg_procs = hcfg.get("package_processes", {})
    kernel_srcs = set(hcfg.get("kernel_sources", []))
    vm_fw = set(hcfg.get("vm_firmware", []))
    virt = ctx.get("virtualization", "none")
    running = set(ctx.get("processes", []))
    have_procs = bool(running)
    by_proc: dict[str, list[str]] = {}
    for l in ctx.get("listeners", []):
        if l.get("process"):
            by_proc.setdefault(l["process"], []).append(l["address"])
    host_levels = [exposure.classify(l["address"], tailnet, public_host) for l in ctx.get("listeners", [])]

    def add_asset(name, **kw):
        if name not in assets:
            assets[name] = Asset(name=name, **kw)
        return assets[name]

    if not host_eco:
        notes.append(f"host OS {ctx['host'].get('os_release', {}).get('ID')} is not supported for package matching")
    by_src: dict[str, list[dict]] = {}
    for p in ctx.get("packages", []) if host_eco else []:
        by_src.setdefault(p["source"], []).append(p)

    # Kernel: only the running kernel matters; a newer installed one means "reboot pending".
    kver = ctx["host"].get("kernel", "")
    kpkgs = [p for src in kernel_srcs for p in by_src.get(src, [])]
    running_k = next((p for p in kpkgs if p["name"] in (f"linux-modules-{kver}", f"linux-image-{kver}")), None)
    if running_k:
        newest = max((p["version"] for p in kpkgs if p["name"].startswith(("linux-modules-", "linux-image-"))
                      and p["name"] != "linux-image-generic"), key=cmp_to_key(dpkg_compare))
        detail = [f"running kernel {kver} ({running_k['version']})"]
        if dpkg_compare(newest, running_k["version"]) > 0:
            detail.append(f"newer kernel {newest} installed, reboot pending")
        a = add_asset(f"{host}:kernel", kind="host-kernel", running=True,
                      exposure=exposure.widest(host_levels), exposure_detail=detail)
        a.pending_kernel = newest if dpkg_compare(newest, running_k["version"]) > 0 else None
        km = ctx.get("kernel_modules") or {}
        if km.get("available"):
            a.modules = {k: set(km.get(k, [])) for k in ("loaded", "available", "builtin")}
        comps.append(Component(a.name, "linux", running_k["version"], host_eco, "kernel", source_name="linux"))
        others = sorted({p["version"] for p in kpkgs if p["version"] != running_k["version"]
                         and p["name"].startswith(("linux-modules-", "linux-image-"))})
        if others:
            notes.append(f"{host}: kernel packages {', '.join(others)} are installed but not running; "
                         "only the running kernel was checked")
    elif kpkgs:
        notes.append(f"{host}: running kernel {kver} not found among installed packages; kernel not checked")

    for src, pkgs in sorted(by_src.items()):
        if src in kernel_srcs:
            continue
        ver = pkgs[0]["source_version"]
        if src in vm_fw and virt not in ("none", ""):
            a = add_asset(f"{host}:firmware", kind="host-firmware", running=False, exposure="internal",
                          exposure_detail=[f"virtual machine ({virt}): microcode and firmware are loaded by the hypervisor"])
            comps.append(Component(a.name, src, ver, host_eco, "vm-firmware", source_name=src))
            continue
        procs = pkg_procs.get(src)
        if procs and have_procs:
            live = [x for x in procs if x in running]
            if not live:
                a = add_asset(f"{host}:not-running", kind="host-package", running=False, exposure="internal",
                              exposure_detail=["installed, but none of its programs run on the host"])
                comps.append(Component(a.name, src, ver, host_eco, "os", source_name=src))
                continue
            addrs = [x for proc in live for x in by_proc.get(proc, [])]
            levels = [exposure.classify(x, tailnet, public_host) for x in addrs]
            detail = [f"{proc} listens on {', '.join(sorted(set(by_proc[proc])))}" for proc in live if proc in by_proc]
            a = add_asset(f"{host}:{src}", kind="host-service", running=True,
                          exposure=exposure.widest(levels) if levels else "local",
                          exposure_detail=detail or [f"{', '.join(live)} running, no listening socket"])
            comps.append(Component(a.name, src, ver, host_eco, "os", source_name=src))
        else:
            a = add_asset(host, kind="host", running=True, exposure="unknown",
                          exposure_detail=["library or tool not tied to a running program"])
            comps.append(Component(a.name, src, ver, host_eco, "os-unmapped", source_name=src))
    if not have_procs:
        notes.append("no host process list: host packages could not be tied to running programs")
    if not any(l.get("process") for l in ctx.get("listeners", [])):
        notes.append("listening sockets have no process names (run the collector with sudo -n available); "
                     "host service exposure is unknown")
    return assets, comps, notes
