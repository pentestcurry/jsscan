#!/usr/bin/env python3
"""One-time pass: add contract columns to every port scenario table.

Idempotent. Rows that already carry the columns are left alone. The classifier only
proposes a safety class; every migrated row is status=manual (never runnable), so an
imprecise proposal cannot cause an automatic action.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]  # research/
PORTS = ROOT / "knowledge" / "netvapt" / "ports"

HEADER = (
    "| # | Scenario | Check | Signal | Severity | Source | Safety | Status | "
    "Reviewed | Gain | Tools | Rollback |"
)
SEPARATOR = "|---|---|---|---|---|---|---|---|---|---|---|---|"

STATE = re.compile(
    r"\b(write|create|upload|delete|remove|drop|flush|modify|change|enable|disable|"
    r"grant|revoke|rename|mount|unmount|configure|rotate|deploy|install|"
    r"uninstall|insert|update|chmod|chown)\b",
    re.I,
)
OBSERVE = re.compile(
    r"^(read|record|observe|review|identify|determine|check|verify|enumerate|list|query|"
    r"detect|inspect|compare|measure|map|discover|fingerprint|collect|capture|decode)",
    re.I,
)


def split_row(line: str) -> list[str]:
    body = line.strip()
    if body.startswith("|"):
        body = body[1:]
    if body.endswith("|"):
        body = body[:-1]
    return [p.replace(r"\|", "|").strip() for p in re.split(r"(?<!\\)\|", body)]


def classify(check: str, scenario: str) -> tuple[str, bool]:
    text = f"{scenario} {check}"
    state = bool(STATE.search(text))
    observe = bool(OBSERVE.match(check.strip()))
    if state and observe:
        return "state_changing", True
    if state:
        return "state_changing", False
    if observe:
        return "passive", False
    return "safe", False


def annotate(path: Path, review: list[str]) -> tuple[int, int]:
    lines = path.read_text(encoding="utf-8").splitlines()
    out: list[str] = []
    in_table = False
    changed = 0
    total = 0
    for line in lines:
        if line.startswith("|") and "Scenario" in line and line.strip().startswith("| #"):
            in_table = True
            out.append(HEADER)
            continue
        if in_table and re.fullmatch(r"\|[\s:|-]+\|?", line.strip()):
            out.append(SEPARATOR)
            continue
        if in_table and line.startswith("|"):
            cs = split_row(line)
            if len(cs) >= 12:
                # Reclassify only untouched manual rows; a promoted row is human-set.
                if cs[7] == "manual" and cs[10] == "-" and cs[0].isdigit():
                    safety, ambiguous = classify(cs[2], cs[1])
                    if ambiguous:
                        review.append(f"{path.name}#{cs[0]}: {cs[1][:90]}")
                    cs[6] = safety
                    cs[11] = "reversibility-and-cleanup.md" if safety == "state_changing" else "-"
                    out.append("| " + " | ".join(cs) + " |")
                    changed += 1
                    continue
                out.append(line)
                continue
            if len(cs) == 6 and cs[0].isdigit():
                total += 1
                safety, ambiguous = classify(cs[2], cs[1])
                if ambiguous:
                    review.append(f"{path.name}#{cs[0]}: {cs[1][:90]}")
                rollback = "-"
                if safety == "state_changing":
                    rollback = "reversibility-and-cleanup.md"
                cs.extend([safety, "manual", "", "medium", "-", rollback])
                out.append("| " + " | ".join(cs) + " |")
                changed += 1
                continue
        if in_table and not line.startswith("|"):
            in_table = False
        out.append(line)
    if changed:
        path.write_text("\n".join(out) + "\n", encoding="utf-8")
    return changed, total


def main() -> int:
    review: list[str] = []
    files = 0
    rows = 0
    for path in sorted(PORTS.glob("*.md")):
        if path.name.startswith("reversible"):
            continue
        changed, total = annotate(path, review)
        if changed:
            files += 1
            rows += changed
        print(f"{path.name}: {changed}/{total} annotated")
    report = ROOT / "knowledge" / "netvapt" / "migration-review.md"
    body = [
        "# Migration review — safety classifications",
        "",
        f"Rows annotated: **{rows}** across **{files}** files.",
        "Every migrated row is `status=manual` (never runnable). Rows listed below matched both",
        "a state-changing verb and an observation verb; confirm the class before promoting any of",
        "them.",
        "",
    ]
    body.extend(f"- {line}" for line in review) if review else body.append("No ambiguous rows.")
    report.write_text("\n".join(body) + "\n", encoding="utf-8")
    print(f"review: {report} ({len(review)} ambiguous)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
