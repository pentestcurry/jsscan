#!/usr/bin/env python3
"""Field-precision measurement — the number the self-bench cannot give.

The bench corpus proves the detectors against hand-built rows; it says nothing
about how a detector behaves against a real estate. This tool closes that loop
in two steps:

  1. sample:  pull a stratified sample of REAL stored findings per detector
              type (loopback API only) into a JSONL file with empty labels.
  2. summary: read the file back once a human (or a supervised Pi session with
              the triage skill) has filled label=true/false, and print the
              per-type field precision with honest sample sizes.

Values travel verbatim (the project's never-mask rule): the sample file holds
real credentials and belongs on this machine only.

Usage:
  python3 field-precision.py --api http://127.0.0.1:8080 sample \
      [--per-type 5] [--scan id] [--include-entropy] [--out field-sample.jsonl]
  python3 field-precision.py summary [--labels field-sample.jsonl] [--min 10]

The label field: true = a real credential/finding, false = noise, skip = could
not tell (excluded from the denominator). A labelled noise row can go straight
into the corpus: triage record --type t --value v --label false.
"""

import argparse
import json
import sys
import urllib.request
from collections import defaultdict


def api_json(base, path, timeout=120):
    with urllib.request.urlopen(base.rstrip("/") + path, timeout=timeout) as r:
        return json.load(r)


def cmd_sample(args):
    scans = api_json(args.api, "/api/scans")
    items = scans if isinstance(scans, list) else scans.get("scans", [])
    ids = [args.scan] if args.scan else [s["id"] for s in items]
    per_type = defaultdict(list)  # type -> list of row dicts (scan-capped)
    for sid in ids:
        try:
            payload = api_json(args.api, f"/api/scans/{sid}/secrets")
        except Exception as e:  # noqa: BLE001 - one unreadable scan must not stop the sweep
            print(f"  skip {sid}: {e}", file=sys.stderr)
            continue
        rows = payload.get("secrets") or []
        for row in rows:
            t = row.get("type") or ""
            if t == "high_entropy_string" and not args.include_entropy:
                continue  # the known noise floor; precision there is not the question
            if len(per_type[t]) < args.per_type * 4:  # headroom so several scans contribute
                per_type[t].append({
                    "scan": sid,
                    "type": t,
                    "value": row.get("value", ""),
                    "context": row.get("context", ""),
                    "source_url": row.get("source_url", ""),
                    "verified": row.get("verified"),
                    "label": None,
                    "note": "",
                })
    # Trim to per_type AFTER collecting, keeping spread across scans (round-robin
    # by position so one scan cannot fill every slot).
    out_rows = []
    for t, rows in sorted(per_type.items()):
        by_pos = defaultdict(list)
        for i, r in enumerate(rows):
            by_pos[i].append(r)
        picked = []
        for i in range(args.per_type * 4):
            picked.extend(by_pos[i])
            if len(picked) >= args.per_type:
                break
        out_rows.extend(picked[: args.per_type])
    with open(args.out, "w", encoding="utf-8") as f:
        for r in out_rows:
            f.write(json.dumps(r) + "\n")
    types = defaultdict(int)
    for r in out_rows:
        types[r["type"]] += 1
    print(f"wrote {len(out_rows)} row(s) across {len(types)} type(s) to {args.out}")
    for t, n in sorted(types.items(), key=lambda kv: -kv[1]):
        print(f"  {t:34s} {n}")
    print(f"\nnext: label each row's \"label\" as true/false/skip, then:\n"
          f"  python3 {sys.argv[0]} summary --labels {args.out}")


def cmd_summary(args):
    rows = []
    with open(args.labels, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    stats = defaultdict(lambda: {"true": 0, "false": 0, "skip": 0, "unlabelled": 0})
    for r in rows:
        lab = (r.get("label") or "").lower() if isinstance(r.get("label"), str) else r.get("label")
        s = stats[r["type"]]
        if lab is None or lab == "":
            s["unlabelled"] += 1
        elif lab in ("true", True):
            s["true"] += 1
        elif lab in ("false", False):
            s["false"] += 1
        else:
            s["skip"] += 1
    total_t = sum(s["true"] for s in stats.values())
    total_f = sum(s["false"] for s in stats.values())
    print(f"{'type':34s} {'labelled':>8s} {'true':>6s} {'false':>6s} {'precision':>10s}")
    for t, s in sorted(stats.items(), key=lambda kv: -(kv[1]["true"] + kv[1]["false"])):
        labelled = s["true"] + s["false"]
        prec = f"{s['true']/labelled:.2f}" if labelled else "—"
        flag = "  (small sample)" if 0 < labelled < args.min else ""
        unlab = f"  +{s['unlabelled']} unlabelled" if s["unlabelled"] else ""
        print(f"{t:34s} {labelled:8d} {s['true']:6d} {s['false']:6d} {prec:>10s}{flag}{unlab}")
    labelled = total_t + total_f
    print(f"\noverall: {labelled} labelled, {total_t} true, "
          f"{total_f} false" + (f", precision {total_t/labelled:.2f}" if labelled else ""))
    print("noise rows (label=false) can be pinned: "
          "triage record --type t --value v --label false")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--api", default="http://127.0.0.1:8080", help="loopback dashboard base URL")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sample", help="pull a stratified per-type sample for labelling")
    s.add_argument("--per-type", type=int, default=5)
    s.add_argument("--scan", default="", help="restrict to one scan id")
    s.add_argument("--include-entropy", action="store_true", help="sample high_entropy_string too")
    s.add_argument("--out", default="field-sample.jsonl")
    m = sub.add_parser("summary", help="compute per-type precision from labelled rows")
    m.add_argument("--labels", default="field-sample.jsonl")
    m.add_argument("--min", type=int, default=10, help="below this labelled count, flag the estimate")
    args = p.parse_args()
    if args.cmd == "sample":
        cmd_sample(args)
    else:
        cmd_summary(args)


if __name__ == "__main__":
    main()
