#!/usr/bin/env python3
"""Watch external sources and write candidate rows to incoming/. Never promotes.

A source that cannot be fetched fails loudly; a source whose content changed writes a
dated stub and refreshes the state file. The review/promote step is still human.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import urllib.request
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]  # research/
KNOWLEDGE = ROOT / "knowledge"

SOURCES = {
    "nmap": "https://raw.githubusercontent.com/nmap/nmap/master/scripts/script.db",
    "kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
}


def fetch(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "jsscan-knowledge-watch/1"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return response.read()


def state_path(pack: str, source: str) -> Path:
    return KNOWLEDGE / pack / "incoming" / source / ".state.json"


def load_state(pack: str, source: str) -> dict:
    path = state_path(pack, source)
    if path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return {}
    return {}


def save_state(pack: str, source: str, state: dict) -> None:
    path = state_path(pack, source)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


def stub(pack: str, source: str, slug: str, body: str) -> Path:
    folder = KNOWLEDGE / pack / "incoming" / source
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{date.today().isoformat()}-{slug}.md"
    path.write_text(body, encoding="utf-8", newline="\n")
    return path


def watch_nmap(limit: int) -> int:
    raw = fetch(SOURCES["nmap"]).decode("utf-8", errors="replace")
    scripts = set()
    for line in raw.splitlines():
        match = re.search(r'filename = "([^"]+)"', line)
        if match and '"safe"' in line:
            scripts.add(match.group(1).removesuffix(".nse"))
    digest = hashlib.sha256(raw.encode()).hexdigest()
    state = load_state("netvapt", "nmap")
    previous = set(state.get("safe_scripts", []))
    new = sorted(scripts - previous)
    removed = sorted(previous - scripts)
    save_state("netvapt", "nmap", {"sha256": digest, "safe_scripts": sorted(scripts)})
    written = 0
    for name in new[:limit]:
        body = f"""# nmap NSE candidate: {name}

- source: nmap `script.db` (safe category)
- retrieved_at: {date.today().isoformat()}
- status: proposed (unreviewed)

Author a 17-column row in `rules/implemented.md` only after reading the script's
documentation and deciding safety, severity and interpreter.

| id | legacy_id | ports | services | claim | check | signal | severity | source | source_url | safety | status | reviewed | gain | tools | interpreter | rationale |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| netvapt.TODO.{name} | | | | | | | info | nmap NSE {name} | https://nmap.org/nsedoc/scripts/{name}.html | safe | manual | | medium | nmap-script:{name} | | |
"""
        stub("netvapt", "nmap", f"nse-{name}", body)
        written += 1
    print(f"nmap: {len(scripts)} safe scripts, {len(new)} new, {len(removed)} removed, {written} stubs")
    return 0


def watch_kev(limit: int) -> int:
    payload = json.loads(fetch(SOURCES["kev"]).decode("utf-8"))
    entries = payload.get("vulnerabilities", [])
    state = load_state("netvapt", "kev")
    known = set(state.get("cves", []))
    current = {entry.get("cveID", "") for entry in entries if entry.get("cveID")}
    new = sorted(current - known)
    save_state("netvapt", "kev", {"cves": sorted(current)})
    leads = (KNOWLEDGE / "netvapt" / "leads" / "cve-leads.md").read_text(encoding="utf-8").lower()
    product_words = ["openssh", "apache", "vsftpd", "exim", "nginx"]
    relevant = [
        entry
        for entry in entries
        if entry.get("cveID") in new
        and any(word in (entry.get("product") or "").lower() for word in product_words)
    ]
    written = 0
    for entry in relevant[:limit]:
        cve = entry.get("cveID", "CVE-unknown")
        body = f"""# CISA KEV candidate: {cve}

- source: CISA KEV catalogue
- retrieved_at: {date.today().isoformat()}
- product: {entry.get('vendorProject', '')} {entry.get('product', '')}
- known ransom use: {entry.get('knownRansomwareCampaignUse', '')}

Review the NVD record, decide the affected version range, and add a lead row in
`leads/cve-leads.md`. CVE ranges do not go into Rust.
"""
        stub("netvapt", "kev", cve.lower(), body)
        written += 1
    print(f"kev: {len(entries)} entries, {len(new)} new, {written} relevant stubs")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pack", default="netvapt")
    parser.add_argument("--source", choices=["nmap", "kev", "all"], default="all")
    parser.add_argument("--limit", type=int, default=20)
    args = parser.parse_args()
    if args.pack != "netvapt":
        print("only the netvapt watcher is implemented; jsdetect watches research/catalogues", file=sys.stderr)
        return 1
    try:
        if args.source in {"nmap", "all"}:
            watch_nmap(args.limit)
        if args.source in {"kev", "all"}:
            watch_kev(args.limit)
    except Exception as error:  # network/source failure is loud, never silent
        print(f"watch failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
