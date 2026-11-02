#!/usr/bin/env python3
"""Promote a reviewed incoming row into the pack.

Refuses an unreviewed row, an implemented row without tools/pattern, and any
state-changing row that claims to be implemented. The promoted file is still
Markdown; the build compiles it.
"""

from __future__ import annotations

import argparse
import sys
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build  # noqa: E402

ROOT = build.ROOT
RESEARCH = build.RESEARCH


def rows_from(path: Path, pack: str) -> list[dict]:
    if pack == "jsdetect":
        return build.jsdetect_rows(path)
    if path.suffix == ".md" and "| id |" in path.read_text(encoding="utf-8"):
        return build.rule_rows(path)
    return []


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pack", choices=["netvapt", "jsdetect"], required=True)
    parser.add_argument("--from", dest="source", type=Path, required=True)
    parser.add_argument("--reviewer", required=True)
    parser.add_argument("--date", default=date.today().isoformat())
    args = parser.parse_args()

    if not args.source.exists():
        print(f"missing {args.source}", file=sys.stderr)
        return 1
    rows = rows_from(args.source, args.pack)
    if not rows:
        print("no promotable row found (expected a rule table row or a fenced json block)", file=sys.stderr)
        return 1
    try:
        build.validate_rows(rows, args.pack)
    except build.BuildError as error:
        print(f"validation failed: {error}", file=sys.stderr)
        return 1
    for row in rows:
        if row.get("status") == "implemented" and not row.get("reviewed_at"):
            print(f"{row['id']}: implemented requires reviewed_at", file=sys.stderr)
            return 1
        if row.get("status") == "implemented" and row.get("safety") == "state_changing":
            print(f"{row['id']}: state-changing rows cannot be implemented", file=sys.stderr)
            return 1

    target_dir = RESEARCH / "knowledge" / args.pack / "promoted"
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / f"{args.date}-{args.source.stem}.md"
    if target.exists():
        print(f"{target} exists; choose another date or remove it", file=sys.stderr)
        return 1
    body = args.source.read_text(encoding="utf-8")
    header = f"<!-- promoted by {args.reviewer} on {args.date}; source: {args.source.name} -->\n\n"
    target.write_text(header + body, encoding="utf-8", newline="\n")
    print(f"promoted {len(rows)} row(s) -> {target}")
    print("run: python research/tools/knowledge/validate.py --pack " + args.pack)
    print("then: python research/tools/knowledge/build.py --all")
    return 0


if __name__ == "__main__":
    sys.exit(main())
