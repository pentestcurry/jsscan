#!/usr/bin/env python3
"""The corpus instrument — the metrics the implementation plan is judged on.

Read-only against the live store. Prints, per scan:

  urls                the rows crawled
  secret rows         the rows stored
  distinct values     the distinct values behind them
  typed values        the findings that carry a named type
  typed per 1k URLs   the yield metric the plan watches
  bound%              the parameter rows that carry a method and an endpoint
  header rows/facts   the header findings, and the distinct host x evidence

Usage (from the repo root, in WSL):

  python3 research/tools/corpus_metrics.py
  python3 research/tools/corpus_metrics.py --scan <id>
  python3 research/tools/corpus_metrics.py --db data/scans.db --top 10
"""
import argparse
import json
import os
import sqlite3
import sys

DEFAULT_DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "data", "scans.db")


def q(db, sql, args=()):
    try:
        return db.execute(sql, args).fetchall()
    except sqlite3.Error as exc:
        print(f"  query failed: {exc}", file=sys.stderr)
        return []


def scan_metrics(db, sid, domain=""):
    out = {"scan": sid[:12], "domain": domain}
    one = lambda sql, args=(sid,): (q(db, sql, args)[0][0] if q(db, sql, args) else 0)
    out["urls"] = one("select count(*) from scan_urls where scan_id=?")
    out["secret_rows"] = one("select count(*) from scan_secrets where scan_id=?")
    out["distinct_values"] = one("select count(distinct value) from scan_secrets where scan_id=?")
    out["typed_values"] = one("select count(distinct value) from scan_secrets "
                               "where scan_id=? and type<>'high_entropy_string'")
    out["typed_rows"] = one("select count(*) from scan_secrets "
                            "where scan_id=? and type<>'high_entropy_string'")
    out["param_rows"] = one("select count(*) from scan_params where scan_id=?")
    out["params_bound"] = one("select count(*) from scan_params "
                               "where scan_id=? and http_method<>'' and endpoint<>''")
    out["header_rows"] = one("select count(*) from scan_findings where scan_id=? and kind='header'")
    out["header_facts"] = one("select count(*) from (select distinct host, evidence from "
                               "scan_findings where scan_id=? and kind='header')")
    out["finding_rows"] = one("select count(*) from scan_findings where scan_id=?")
    out["route_rows"] = one("select count(*) from scan_urls where scan_id=? and kind='route'")
    out["distinct_routes"] = one("select count(distinct url) from scan_urls where scan_id=? and kind='route'")
    urls = out["urls"] or 1
    out["typed_per_1k_urls"] = round(out["typed_values"] * 1000.0 / urls, 2)
    out["distinct_per_1k_urls"] = round(out["distinct_values"] * 1000.0 / urls, 2)
    out["bound_pct"] = round(out["params_bound"] * 100.0 / (out["param_rows"] or 1), 1)
    out["header_repeat_pct"] = round((1 - out["header_facts"] / out["header_rows"]) * 100.0, 1) \
        if out["header_rows"] else 0.0
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=DEFAULT_DB)
    ap.add_argument("--scan", default="")
    ap.add_argument("--top", type=int, default=5)
    args = ap.parse_args()

    if not os.path.exists(args.db):
        print(f"no store at {args.db}")
        return
    db = sqlite3.connect(f"file:{args.db}?mode=ro", uri=True)

    if args.scan:
        print(json.dumps(scan_metrics(db, args.scan), indent=2))
        return

    scans = q(db, """select id, domain from scans
                     where id in (select distinct scan_id from scan_secrets)
                     order by rowid desc limit 60""")
    if not scans:
        scans = q(db, "select id, domain from scans order by rowid desc limit 60")
    print(f"{'scan':14s} {'domain':20s} {'urls':>7s} {'rows':>7s} {'distinct':>9s} "
          f"{'typed':>6s} {'/1k':>6s} {'bound%':>7s} {'hdr rows':>8s} {'facts':>6s} {'repeat%':>8s}")
    ranked = []
    for sid, domain in scans:
        ranked.append(scan_metrics(db, sid, domain))
    for m in sorted(ranked, key=lambda m: -m["typed_per_1k_urls"])[: args.top]:
        print(f"{m['scan']:14s} {m['domain'][:19]:20s} {m['urls']:7d} {m['secret_rows']:7d} "
              f"{m['distinct_values']:9d} {m['typed_values']:6d} {m['typed_per_1k_urls']:6.2f} "
              f"{m['bound_pct']:7.1f} {m['header_rows']:8d} {m['header_facts']:6d} "
              f"{m['header_repeat_pct']:8.1f}")
    print("\ntyped_per_1k_urls is the yield metric the implementation plan watches.")
    print("repeat% is how much of the header class is the same fact said again.")


if __name__ == "__main__":
    main()
