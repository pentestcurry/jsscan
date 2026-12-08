#!/usr/bin/env python3
"""Record the detector registry types that are not yet in the jsdetect pack.

This is the visible gap: validate.py fails if a registry type is in neither the pack
nor this list. It is generated, then reviewed — not a second source of truth.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # JS_SCANNER/
RESEARCH = ROOT / "research" / "knowledge"
OUT = RESEARCH / "jsdetect" / "unmigrated.json"


def registry() -> set[str]:
    """The Rust registry is the source now; the CLI prints one type per line."""
    result = subprocess.run(
        [
            "cargo", "run", "-q", "-p", "jsscan-cli",
            "--bin", "jsscan-triage", "--", "registry", "--types",
        ],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    return {line.strip() for line in result.stdout.splitlines() if line.strip()}


def packed() -> set[str]:
    types = set()
    for path in sorted((RESEARCH / "jsdetect" / "detectors").glob("*.md")):
        for block in re.findall(r"```json\s*(.*?)\s*```", path.read_text(encoding="utf-8"), re.S):
            try:
                data = json.loads(block)
            except json.JSONDecodeError:
                continue
            if data.get("type"):
                types.add(data["type"])
    return types


def main() -> int:
    reg, pack = registry(), packed()
    unknown = sorted(pack - reg)
    if unknown:
        print(f"packed types not in registry: {unknown}", file=sys.stderr)
        return 1
    missing = sorted(reg - pack)
    payload = {
        "schema_version": 1,
        "generated_from": "the jsscan-secrets registry (jsscan-triage registry --types)",
        "note": "Each type needs a detector record or a stated reason before it leaves this list.",
        "types": missing,
        "reasons": {name: "detector record not yet authored" for name in missing},
    }
    OUT.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(f"registry={len(reg)} packed={len(pack)} unmigrated={len(missing)} -> {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
