#!/usr/bin/env python3
"""Collect the local environment state that vulnerability triage needs.

This file is self-contained on purpose: it uses only the Python standard library so it
can be piped to a remote host and run there without installing anything:

    ssh host 'python3 -' < vuln_triage/context/collector.py > context.json

It only reads state. It never changes anything on the host or in containers.

Output (JSON on stdout):
    host:        hostname, os-release, kernel, IP addresses
    packages:    installed OS packages (dpkg or apk), with source package names
    virtualization: systemd-detect-virt result (kvm, none, ...)
    processes:   process names running on the host (not in containers)
    kernel_modules: loaded / loadable / built-in module names of the running kernel
    services:    running systemd services
    listeners:   listening sockets from `ss` (with process names when sudo -n works)
    containers:  running Docker containers with image, labels, published ports, and for each:
                 OS packages, language runtimes (node, python), the app's npm lockfile
                 and the npm packages that ship with the global npm CLI
"""
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import time

TIMEOUT = 60
CONTAINER_CGROUP = re.compile(r"docker-[0-9a-f]{12,}|/docker/[0-9a-f]{12,}|libpod-|kubepods|/lxc/")


def run(cmd, timeout=TIMEOUT):
    """Run a command, return stdout ('' on any failure)."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.stdout if p.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def parse_os_release(text):
    out = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip('"')
    return out


def dpkg_packages(prefix=()):
    fmt = "${Package}\\t${Version}\\t${source:Package}\\t${source:Version}\\t${db:Status-Abbrev}\\n"
    text = run(list(prefix) + ["dpkg-query", "-W", "-f=" + fmt])
    pkgs = []
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) == 5 and parts[4].startswith("ii"):
            pkgs.append({"name": parts[0], "version": parts[1],
                         "source": parts[2] or parts[0], "source_version": parts[3] or parts[1],
                         "manager": "dpkg"})
    return pkgs


def apk_packages(prefix=()):
    # apk list --installed: "busybox-1.37.0-r20 x86_64 {busybox} (GPL-2.0-only) [installed]"
    text = run(list(prefix) + ["apk", "list", "--installed"])
    pkgs = []
    for line in text.splitlines():
        if "[installed]" not in line:
            continue
        nv = line.split(" ", 1)[0]
        origin = line.split("{", 1)[1].split("}", 1)[0] if "{" in line else None
        # name-version-rREL: version starts at the second-to-last dash
        bits = nv.rsplit("-", 2)
        if len(bits) != 3:
            continue
        name, version = bits[0], bits[1] + "-" + bits[2]
        pkgs.append({"name": name, "version": version, "source": origin or name,
                     "source_version": version, "manager": "apk"})
    return pkgs


def os_packages(prefix=()):
    return dpkg_packages(prefix) or apk_packages(prefix)


def host_ips():
    ips = []
    text = run(["ip", "-j", "addr"])
    try:
        for iface in json.loads(text or "[]"):
            for a in iface.get("addr_info", []):
                ips.append({"iface": iface.get("ifname"), "ip": a.get("local")})
    except ValueError:
        pass
    return ips


def systemd_services():
    text = run(["systemctl", "list-units", "--type=service", "--state=running",
                "--no-legend", "--plain", "--no-pager"])
    return [line.split()[0] for line in text.splitlines() if line.strip()]


def listeners():
    """Listening TCP/UDP sockets. Process names need root; try sudo -n, fall back without."""
    text = run(["sudo", "-n", "ss", "-H", "-tulnp"]) or run(["ss", "-H", "-tuln"])
    out = []
    for line in text.splitlines():
        f = line.split()
        if len(f) < 5:
            continue
        local = f[4]
        addr, _, port = local.rpartition(":")
        proc = ""
        if "users:((" in line:
            proc = line.split('users:(("', 1)[1].split('"', 1)[0]
        # IPv6 looks like "[fd7a::1]%tailscale0:52551": drop the zone, then the brackets
        out.append({"proto": f[0], "address": addr.split("%")[0].strip("[]"),
                    "port": int(port) if port.isdigit() else port, "process": proc})
    return out


NPM_BUNDLED_JS = r"""
const fs = require('fs'), path = require('path');
const roots = ['/usr/local/lib/node_modules', '/usr/lib/node_modules'];
const out = [];
function walk(dir, depth) {
  if (depth > 6) return;
  let entries; try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const e of entries) {
    if (!e.isDirectory()) continue;
    const p = path.join(dir, e.name);
    if (e.name.startsWith('@')) { walk(p, depth); continue; }
    try {
      const pj = JSON.parse(fs.readFileSync(path.join(p, 'package.json'), 'utf8'));
      if (pj.name && pj.version) out.push({ name: pj.name, version: pj.version, path: p });
    } catch {}
    walk(path.join(p, 'node_modules'), depth + 1);
  }
}
for (const r of roots) walk(r, 0);
process.stdout.write(JSON.stringify(out));
"""


def lockfile_packages(lock):
    """Flatten an npm package-lock.json (v2/v3) into name/version/dev entries."""
    pkgs = []
    for key, meta in (lock.get("packages") or {}).items():
        if not key or not isinstance(meta, dict) or "version" not in meta:
            continue
        name = meta.get("name") or key.split("node_modules/")[-1]
        pkgs.append({"name": name, "version": meta["version"], "dev": bool(meta.get("dev")),
                     "path": key})
    return pkgs


def container_details(cid, inspect):
    ex = ["docker", "exec", cid]
    cfg = inspect.get("Config") or {}
    details = {
        "os_release": parse_os_release(run(ex + ["cat", "/etc/os-release"])),
        "packages": os_packages(ex),
        "runtimes": {},
        "app_npm": None,
        "tooling_npm": [],
    }
    for rt, cmd in (("node", ["node", "--version"]), ("python", ["python3", "--version"]),
                    ("postgres", ["postgres", "--version"])):
        v = run(ex + cmd).strip()
        if v:
            details["runtimes"][rt] = v.split()[-1].lstrip("v")

    workdir = cfg.get("WorkingDir") or "/app"
    for cand in dict.fromkeys([workdir, "/app", "/usr/src/app"]):
        text = run(ex + ["cat", cand.rstrip("/") + "/package-lock.json"])
        if text:
            try:
                details["app_npm"] = {"lockfile": cand.rstrip("/") + "/package-lock.json",
                                      "packages": lockfile_packages(json.loads(text))}
                break
            except ValueError:
                pass

    if "node" in details["runtimes"]:
        text = run(ex + ["node", "-e", NPM_BUNDLED_JS])
        try:
            details["tooling_npm"] = json.loads(text or "[]")
        except ValueError:
            pass
    return details


def host_processes():
    """Process names running on the host itself: skips kernel threads and processes in containers."""
    text = run(["ps", "-eo", "ppid=,comm=,cgroup="])
    names = set()
    for line in text.splitlines():
        f = line.split(None, 2)
        if len(f) < 2 or f[0] in ("0", "2"):
            continue  # ppid 2 = kernel thread
        cg = f[2] if len(f) > 2 else ""
        # container scopes, not the docker/containerd daemons themselves (docker.service)
        if CONTAINER_CGROUP.search(cg):
            continue
        names.add(f[1])
    return sorted(names)


def kernel_modules():
    """Loaded modules, loadable module names and built-in names for the running kernel."""
    rel = platform.release()
    norm = lambda n: n.split(".ko")[0].replace("-", "_")
    loaded = sorted({line.split()[0] for line in open("/proc/modules")}) if os.path.exists("/proc/modules") else []
    available, builtin = set(), set()
    base = f"/lib/modules/{rel}"
    for root, _dirs, files in os.walk(os.path.join(base, "kernel")):
        available.update(norm(f) for f in files if ".ko" in f)
    if os.path.exists(os.path.join(base, "modules.builtin")):
        builtin = {norm(os.path.basename(l.strip())) for l in open(os.path.join(base, "modules.builtin")) if l.strip()}
    return {"loaded": loaded, "available": sorted(available), "builtin": sorted(builtin)}


def containers():
    if not shutil.which("docker"):
        return []
    ids = run(["docker", "ps", "-q"]).split()
    out = []
    for cid in ids:
        try:
            ins = json.loads(run(["docker", "inspect", cid]) or "[]")[0]
        except (ValueError, IndexError):
            continue
        ports = []
        for cport, binds in ((ins.get("NetworkSettings") or {}).get("Ports") or {}).items():
            for b in binds or []:
                ports.append({"container_port": cport, "host_ip": b.get("HostIp"),
                              "host_port": b.get("HostPort")})
        cfg = ins.get("Config") or {}
        entry = {
            "id": cid,
            "name": ins.get("Name", "").lstrip("/"),
            "image": cfg.get("Image"),
            "image_id": ins.get("Image"),
            "labels": cfg.get("Labels") or {},
            "status": (ins.get("State") or {}).get("Status"),
            "published_ports": ports,
            "networks": list(((ins.get("NetworkSettings") or {}).get("Networks") or {}).keys()),
        }
        entry.update(container_details(cid, ins))
        out.append(entry)
    return out


def main():
    data = {
        "schema": 1,
        "collected_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "host": {
            "hostname": socket.gethostname(),
            "kernel": platform.release(),
            "os_release": parse_os_release(open("/etc/os-release").read()) if os.path.exists("/etc/os-release") else {},
            "ips": host_ips(),
        },
        "virtualization": run(["systemd-detect-virt"]).strip() or "none",
        "packages": os_packages(),
        "processes": host_processes(),
        "kernel_modules": kernel_modules(),
        "services": systemd_services(),
        "listeners": listeners(),
        "containers": containers(),
    }
    json.dump(data, os.sys.stdout, indent=1)


if __name__ == "__main__":
    main()
