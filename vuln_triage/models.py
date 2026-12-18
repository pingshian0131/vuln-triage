"""Data passed between the sources, the matcher, the rules and the reports."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field


@dataclass
class Asset:
    """Something that runs: a container or the host itself."""
    kind: str                      # container | host-service | host-kernel | host-package | host-firmware | host
    name: str
    image: str | None = None
    running: bool = True
    exposure: str = "unknown"      # public | lan | tailnet | loopback | local | internal | unknown
    exposure_detail: list[str] = field(default_factory=list)
    pending_kernel: str | None = None   # newer kernel installed but not booted
    modules: dict | None = None         # kernel assets: {"loaded": set, "available": set, "builtin": set}


@dataclass
class Component:
    """An installed piece of software found on an asset."""
    asset: str
    name: str
    version: str
    ecosystem: str                 # e.g. "Alpine:v3.25", "Ubuntu:24.04:LTS", "npm", "runtime:node"
    layer: str                     # os | os-unmapped | kernel | vm-firmware | app | app-dev | tooling | runtime
    source_name: str | None = None
    path: str | None = None


@dataclass
class Finding:
    """One vulnerability affecting one component, with all the evidence we gathered."""
    vuln_id: str                   # preferred CVE id, else the source id
    aliases: list[str]
    component: Component
    asset: Asset
    summary: str = ""
    cvss: float | None = None
    cvss_vector: str | None = None
    cvss_source: str | None = None # "vector" | "cve-record" | "estimated-from-label"
    fixed_version: str | None = None
    distro_priority: str | None = None  # the distro's own rating (Ubuntu/Debian priority, Alpine has none)
    kev: dict | None = None        # KEV entry when listed
    epss: float | None = None
    epss_percentile: float | None = None
    references: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    priority: str = ""             # P0 | P1 | P2 | P3 | Filtered | NeedsReview
    reasons: list[str] = field(default_factory=list)
    action: str = ""
    review: bool = False           # send to the review hook (LLM / ARTEX)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["asset"].pop("modules", None)  # large module lists stay out of every finding
        return d
