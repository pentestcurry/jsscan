#!/usr/bin/env python3
"""Validate the authoring surface and the compiled artifact."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build  # noqa: E402

ROOT = build.ROOT
RESEARCH = build.RESEARCH
OUT = build.OUT

errors: list[str] = []


def check(condition: bool, message: str) -> None:
    if not condition:
        errors.append(message)


def validate_manifest() -> None:
    path = OUT / "manifest.json"
    if not path.exists():
        errors.append("missing data/knowledge/manifest.json")
        return
    manifest = json.loads(path.read_text(encoding="utf-8"))
    check(manifest.get("schema_version") == build.SCHEMA_VERSION, "manifest: schema_version")
    for pack, info in manifest.get("packs", {}).items():
        file = OUT / info["file"]
        check(file.exists(), f"{pack}: missing {info['file']}")
        if not file.exists():
            continue
        digest = hashlib.sha256(file.read_bytes()).hexdigest()
        check(digest == info["sha256"], f"{pack}: manifest sha256 mismatch")
        catalog = json.loads(file.read_text(encoding="utf-8"))
        check(catalog.get("knowledge_version") == info["knowledge_version"], f"{pack}: version mismatch")
        check(len(catalog.get("rows", [])) == info["rows"], f"{pack}: row count mismatch")
        check(catalog.get("schema_version") == build.SCHEMA_VERSION, f"{pack}: catalog schema")
    legacy = ROOT / "data" / "vapt" / "approaches.json"
    if legacy.exists():
        data = json.loads(legacy.read_text(encoding="utf-8"))
        check("_generated" in data, "legacy shim: missing _generated marker")
        check(len(data.get("approaches", [])) > 0, "legacy shim: empty")


def validate_pack(pack: str) -> None:
    if pack == "netvapt":
        rows = []
        for path in sorted((RESEARCH / "netvapt" / "ports").glob("*.md")):
            if not path.name.startswith("reversible"):
                rows.extend(build.port_rows(path))
        rows.extend(build.rule_rows(RESEARCH / "netvapt" / "rules" / "implemented.md"))
        rows.extend(build.lead_rows(RESEARCH / "netvapt" / "leads" / "cve-leads.md"))
        rows.extend(build.negative_rows(RESEARCH / "netvapt" / "negative-results.md", "netvapt"))
        build.validate_rows(rows, "netvapt")
        build.validate_port_numbering()
        methods = build.method_rows(RESEARCH / "netvapt" / "methods.md")
        check(len(methods) >= 100, f"netvapt: {len(methods)} methods (<100)")
        profiles, default_ports = build.profile_rows(RESEARCH / "netvapt" / "profiles" / "scan-profiles.md")
        check(len(profiles) >= 9, "netvapt: fewer than 9 profiles")
        check(default_ports, "netvapt: missing default_ports")
        check(len({p["id"] for p in profiles}) == len(profiles), "netvapt: duplicate profile id")
    else:
        rows = []
        for path in sorted((RESEARCH / "jsdetect" / "detectors").glob("*.md")):
            rows.extend(build.jsdetect_rows(path))
        rows.extend(build.negative_rows(RESEARCH / "jsdetect" / "negative-results.md", "jsdetect"))
        build.validate_rows(rows, "jsdetect")
        registry = set()
        for path in (ROOT / "internal" / "secrets").glob("*.go"):
            text = path.read_text(encoding="utf-8", errors="ignore")
            for match in __import__("re").finditer(r'typeName:\s+"([a-z0-9_]+)"', text):
                registry.add(match.group(1))
        if registry:
            packed = {r.get("type") for r in rows if r.get("kind") == "detector"}
            unmigrated_path = RESEARCH / "jsdetect" / "unmigrated.json"
            unmigrated = set()
            if unmigrated_path.exists():
                unmigrated = set(json.loads(unmigrated_path.read_text(encoding="utf-8")).get("types", []))
            missing = registry - packed - unmigrated
            check(not missing, f"jsdetect: registry types not recorded: {sorted(missing)[:10]}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pack", choices=["netvapt", "jsdetect"])
    parser.add_argument("--all", action="store_true")
    args = parser.parse_args()
    if not args.all and not args.pack:
        parser.error("pass --pack or --all")
    packs = ["netvapt", "jsdetect"] if args.all else [args.pack]
    for pack in packs:
        validate_pack(pack)
    validate_manifest()
    if errors:
        print("FAIL", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1
    manifest = json.loads((OUT / "manifest.json").read_text(encoding="utf-8"))
    for pack in packs:
        info = manifest["packs"][pack]
        print(f"{pack}: {info['rows']} rows, {info['knowledge_version']}")
    print("PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
