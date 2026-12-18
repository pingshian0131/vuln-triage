"""Load secrets from ~/.config/vuln-triage/env (KEY=VALUE lines, must be mode 600).

Values already in the environment win. Used for OPENCVE_* and ARTEX_* so tokens never
have to appear on a command line or in a config file in the repo.
"""
from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

PATH = Path(os.environ.get("VULN_TRIAGE_ENV", Path.home() / ".config" / "vuln-triage" / "env"))


def load(path: Path = PATH) -> None:
    if not path.exists():
        return
    if path.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        sys.exit(f"{path} is readable by other users; run: chmod 600 {path}")
    for line in path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))
