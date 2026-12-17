#!/usr/bin/env python3
"""ADR Gatekeeper — require an ADR update when architecturally significant paths change.

Usage: python scripts/adr_gate.py <base-ref>

Compares the current branch against <base-ref> and fails when protected
paths (gatekeeper/app/, config/, docker-compose.yml, Dockerfile, scripts/)
are modified without at least one change under docs/adr/.
"""
from __future__ import annotations

import subprocess
import sys

PROTECTED_PATHS = (
    "gatekeeper/app/",
    "config/",
    "docker-compose.yml",
    "Dockerfile",
    "scripts/",
)
ADR_DIR = "docs/adr/"


def changed_files(base_ref: str) -> list[str]:
    proc = subprocess.run(
        ["git", "diff", "--name-only", f"{base_ref}...HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        print(f"ERROR: git diff failed: {proc.stderr.strip()}", file=sys.stderr)
        sys.exit(2)
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def main() -> None:
    if len(sys.argv) < 2:
        print("Usage: adr_gate.py <base-ref>", file=sys.stderr)
        sys.exit(2)
    base_ref = sys.argv[1]
    files = changed_files(base_ref)
    protected = [
        f for f in files if any(f.startswith(p) or f == p for p in PROTECTED_PATHS)
    ]
    adr_touched = [f for f in files if f.startswith(ADR_DIR)]
    if protected and not adr_touched:
        listing = "\n".join(f"  - {f}" for f in protected[:20])
        print(
            "ADR GATE FAILED: this PR modifies architecturally significant paths:\n"
            f"{listing}\n\n"
            "Add or update an ADR under docs/adr/ describing the decision\n"
            "(see docs/adr/README.md and the adr-governance-orchestrator skill).",
            file=sys.stderr,
        )
        sys.exit(1)
    print(
        f"ADR gate passed: {len(protected)} protected path(s) changed, "
        f"{len(adr_touched)} ADR file(s) updated."
    )


if __name__ == "__main__":
    main()