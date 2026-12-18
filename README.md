# vuln-triage

Context-aware vulnerability triage for a small fleet of Docker hosts. It answers
*"which of these hundreds of CVEs matter on this box, and why?"* by combining public
vulnerability intelligence with what is actually installed, running and reachable.

Standard library only (Python 3.11+). The collector runs on the target over SSH with
nothing installed there.

## How it works

```
collector.py ──ssh──▶ context.json ──▶ inventory ──▶ matcher ──▶ rules ──▶ triage.json / triage.md
 (on the host)        packages, kernel,  assets +     OSV, Node.js   P0…P3,      review.json ──▶ review hook
                      processes, ss,     components   core DB, NVD,  Filtered,                   (LLM / ARTEX)
                      containers                      CVE records    NeedsReview
                                                      + KEV, EPSS
```

| Step | What it does |
|---|---|
| **collect** | OS packages (dpkg/apk, with source package names), running kernel and its modules, host processes (not those inside containers), listening sockets, and for every running container: OS packages, language runtimes (`node --version`), the app's `package-lock.json`, and the npm packages that ship with the image's npm CLI. |
| **inventory** | Turns that into *assets* (a container, a host service, the kernel) with an exposure level (`public`, `lan`, `tailnet`, `loopback`, `local`, `internal`), and *components* tagged by layer (`os`, `kernel`, `runtime`, `app`, `app-dev`, `tooling`, `vm-firmware`). |
| **match** | OSV.dev for distro and npm packages (distro ecosystems carry the distro's own fixed versions, so backported fixes are not reported). Language runtimes are matched separately against the Node.js security WG database and recent CVE records from the runtime's CNA, because scanners that rely on package managers miss runtimes copied into the image. |
| **enrich** | CISA KEV, FIRST EPSS, and CVSS from the CVE record when OSV has none. |
| **rules** | Priority with written reasons (below). |
| **report** | `triage.json` (everything), `triage.md` (detail for what matters, collapsed tables for the rest), `review.json` (the review queue). |

## Priorities

| Priority | Rule |
|---|---|
| **P0** | In CISA KEV and the service is running. |
| **P1** | Exposed to the internet, network attack vector, and EPSS > 0.5 or CVSS ≥ 9.0. |
| **NeedsReview** | No CVSS and no EPSS; or a KEV-listed item that would otherwise be filtered. |
| **P2** | CVSS ≥ 7 or EPSS ≥ 0.1, but not exposed, local attack vector, module not loaded, or the distro rates it lower. |
| **P3** | The rest, including host libraries not tied to a running program. |
| **Filtered** | Not running, devDependency not in the image, tooling the app never loads, or firmware/microcode on a VM. |

Context that moves a finding down is always stated in its reasons:

- the **attack vector** (an `AV:L` bug needs a shell first, whatever the exposure);
- a **kernel module that is not loaded** (`block/rnbd-srv: …` → `rnbd_server`), noting it could still be auto-loaded;
- the **distro's own rating** when it disagrees with the NVD score;
- a **newer kernel already installed**: the action becomes "reboot", not "upgrade".

Thresholds live in `config/triage.toml`.

## Usage

```bash
python3 -m vuln_triage run --ssh myhost -o out/myhost          # collect + triage
python3 -m vuln_triage collect --ssh myhost > context.json     # collect only
python3 -m vuln_triage run --context context.json -o out/x     # triage a saved snapshot
python3 -m vuln_triage run --context context.json --offline    # cached API data only
python3 -m unittest                                            # offline tests
```

API responses are cached in `~/.cache/vuln-triage` (KEV 6 h, EPSS and OSV advisories 1 day,
OSV queries 6 h). If an API fails, a stale cached copy is used rather than nothing.

Secrets go in `~/.config/vuln-triage/env` (KEY=VALUE lines, `chmod 600`; the tools refuse a
file other users can read). Values already set in the environment take precedence.

| Variable | Use |
|---|---|
| `OPENCVE_TOKEN`, `OPENCVE_ORG`, `OPENCVE_PROJECT` | OpenCVE API v2 organization token (`opc_org.…`) and the project whose subscriptions to read. `OPENCVE_URL` for a self-hosted instance. |
| `ARTEX_PASSWORD` (or `ARTEX_TOKEN`), `ARTEX_BASE` | ARTEX server for verification tasks. |
| `NVD_API_KEY` | Higher NVD rate limit for runtime CVE discovery. |
| `VULN_TRIAGE_REVIEW_CMD` | Command that receives `review.json` on stdin (e.g. a script that notifies an agent). |

**OpenCVE** is used as an advisory feed: subscribed CVEs that match installed software are tagged
`opencve`, and subscribed CVEs updated in the last 30 days that match nothing installed are listed
in the report, so a watched advisory that does not apply is visible rather than silent.

## Review hook and active verification

Findings rated P0, P1 or NeedsReview, and critical findings with no EPSS score yet, are written
to `review.json` with a question for a reviewer (an LLM agent).

Only assets listed in `config/assets.toml` `[scope]` are marked `verification_allowed`. For those,
`vuln_triage.integrations.artex` turns review items into ARTEX tasks:

```bash
python3 -m vuln_triage.integrations.artex out/x/review.json            # print the tasks it would create
python3 -m vuln_triage.integrations.artex out/x/review.json --create   # create them (owner approval first)
python3 -m vuln_triage.integrations.artex --wait <task-id> -o out/x    # wait, save findings
```

Each task is pinned to one URL and carries hard rules: no other ports or hosts, a request budget,
no denial of service, no third-party exploit code, a health check after risky requests. Optional
per-CVE guidance (`[verify."CVE-…"]` in `assets.toml`) tells it what to check. ARTEX scopes work per
host, not per port, so the port limit relies on the goal text plus ARTEX's target gate (operator
approval for new targets) and `coverage_enabled: false` (no scope growth). Tasks are never created
without `--create`.

## Known limits

- Images with no package database (scratch, distroless) are reported as not checked.
- Host libraries are rated without exposure, since a library cannot be tied to one process.
- Without `sudo -n ss -p`, listening sockets have no process names and host service exposure is unknown.
- Runtime detection covers Node.js and PostgreSQL (both are built from source in their official images, so
  package scanners do not see them). Others need a `[runtimes.<name>]` entry in `config/triage.toml`.
- Libraries bundled inside a runtime (for example undici inside Node.js) are only covered when the runtime's own
  advisories list them.
