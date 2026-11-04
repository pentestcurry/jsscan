#!/usr/bin/env python3
"""Store-differential read gate: the same reads against the Go and Rust servers.

Both servers are pointed at copies of the same seeded store, so every read must
answer the same values. This is stricter than the route gate, which compares
status codes and top-level keys only: a wrong count or a dropped field is a
difference here.

Process-only surfaces are deliberately absent: /api/build (embedded UI stamp),
/api/tools (host toolchain), /api/agent/* (process state) and /api/vdp/{domain}
(a network lookup). The report text normalises ISO timestamps, because its
"generated at" line is computed per request.
"""

import argparse
import json
import re
import sys
import urllib.error
import urllib.request

FORMATS = [
    "json", "names", "alive", "alive-all", "excluded", "urls", "urls-all", "js",
    "routes", "routes-verified", "takeovers", "cnames", "params", "skeletons",
    "params-wordlist", "openapi", "postman", "evidence", "secrets",
    "secrets-high", "secrets-values",
]

ISO = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z")


def normalise_text(text):
    return ISO.sub("<timestamp>", text)


def fetch(base, path):
    request = urllib.request.Request(base + path, headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            status = response.status
            raw = response.read()
            content_type = response.headers.get("content-type", "")
    except urllib.error.HTTPError as error:
        status = error.code
        raw = error.read()
        content_type = error.headers.get("content-type", "")

    if "json" in content_type:
        try:
            return status, json.loads(raw)
        except ValueError:
            pass
    return status, normalise_text(raw.decode("utf-8", "replace"))


def walk(left, right, where, problems):
    if len(problems) > 8:
        return
    if type(left) is not type(right) and not (
        isinstance(left, (int, float)) and isinstance(right, (int, float))
    ):
        problems.append(f"type {where}: {type(left).__name__} vs {type(right).__name__}")
        return
    if isinstance(left, dict):
        for key in sorted(set(left) | set(right)):
            if key not in left:
                problems.append(f"extra {where}.{key}")
            elif key not in right:
                problems.append(f"absent {where}.{key}")
            else:
                walk(left[key], right[key], f"{where}.{key}", problems)
    elif isinstance(left, list):
        if len(left) != len(right):
            problems.append(f"length {where}: {len(left)} vs {len(right)}")
        for index, (a, b) in enumerate(zip(left, right)):
            walk(a, b, f"{where}[{index}]", problems)
    elif left != right:
        problems.append(f"value {where}: {repr(left)[:70]} vs {repr(right)[:70]}")


def paths(scan, scan2):
    base = f"/api/scans/{scan}"
    list_paths = [
        "/api/health",
        # /api/modules is static module metadata, not store data: the two
        # descriptors deliberately differ (Go has no engagement pages).
        "/api/scans",
        "/api/scans?domain=fixture.test",
        base,
        f"{base}/hosts",
        f"{base}/names",
        f"{base}/names?q=api",
        f"{base}/urls?limit=500",
        f"{base}/urls?filter=js",
        f"{base}/secrets",
        f"{base}/params",
        f"{base}/params?all=1",
        f"{base}/findings",
        f"{base}/fingerprint",
        f"{base}/tls",
        f"{base}/nuclei",
        f"{base}/authdiff",
        f"{base}/evidence",
        f"{base}/evidence?detail=1",
        f"{base}/source-names",
        f"{base}/module-exports",
        f"{base}/report",
        f"{base}/vdp",
        f"{base}/diff?against={scan2}",
    ]
    return list_paths + [f"{base}/export?format={fmt}" for fmt in FORMATS]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--a", required=True, help="Go base URL")
    parser.add_argument("--b", required=True, help="Rust base URL")
    parser.add_argument("--scan", required=True)
    parser.add_argument("--scan2", required=True)
    args = parser.parse_args()

    failures = 0
    for path in paths(args.scan, args.scan2):
        try:
            a_status, a_body = fetch(args.a, path)
            b_status, b_body = fetch(args.b, path)
        except Exception as error:  # noqa: BLE001 - report the transport failure
            print(f"  ERROR   {path}: {error}")
            failures += 1
            continue

        problems = []
        if a_status != b_status:
            problems.append(f"status {a_status} vs {b_status}")
        walk(a_body, b_body, "", problems)
        if problems:
            failures += 1
            print(f"  DIFF    {path}")
            for problem in problems[:8]:
                print("          " + problem)
        else:
            print(f"  ok      {path}")

    if failures:
        print(f"{failures} read(s) differ")
        return 1
    print("all reads identical")
    return 0


if __name__ == "__main__":
    sys.exit(main())
