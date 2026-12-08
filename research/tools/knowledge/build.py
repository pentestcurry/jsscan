#!/usr/bin/env python3
"""Compile research/knowledge Markdown into data/knowledge.

One source of truth: Markdown. One runtime artifact per pack: catalog.json.
TSVs and the legacy shim are generated views — never hand-edited.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # JS_SCANNER/
RESEARCH = ROOT / "research" / "knowledge"
OUT = ROOT / "data" / "knowledge"
LEGACY = ROOT / "data" / "vapt" / "approaches.json"

SCHEMA_VERSION = 1
TOOL_KINDS = [
    "nmap-script", "nmap-service", "tcp-banner", "tcp-probe",
    "http-get", "openssl", "smbclient", "smb-evidence", "impacket-rpcdump",
    "showmount", "udp-ntp", "udp-snmp",
]
INTERPRETERS = [
    "smb-signing", "smbv1", "smb-discovery", "smb-readonly", "smb-ms17", "msrpc-exposed",
    "msrpc-rpcdump", "vmware-tls",
    "rdp-exposed", "winrm-exposed",
    "telnet-exposed", "ftp-exposed", "redis-open", "mongo-open", "elastic-open",
    "memcached-open", "database-exposed", "tls-endpoint", "http-surface",
    "printer-exposed", "nfs-exposed", "vnc-exposed", "ssh-exposed",
    "vmware-auth-exposed", "service-exposed", "ntp-info", "snmp-info", "version-lead",
]
SAFETIES = {"passive", "safe", "state_changing"}
STATUSES = {"implemented", "queued", "manual", "out_of_scope", "retired"}
SEVERITIES = {"info", "low", "medium", "high", "critical"}
CONFIDENCES = {"low", "medium", "high"}
GAINS = {"high", "medium", "low"}
OUTCOMES = {"rejected", "superseded", "unsafe", "duplicate"}


class BuildError(Exception):
    pass


def fail(message: str) -> None:
    raise BuildError(message)


def split_row(line: str) -> list[str]:
    body = line.strip()
    if body.startswith("|"):
        body = body[1:]
    if body.endswith("|"):
        body = body[:-1]
    return [p.replace(r"\|", "|").strip() for p in re.split(r"(?<!\\)\|", body)]


def is_separator(cells: list[str]) -> bool:
    return bool(cells) and all(re.fullmatch(r":?-{3,}:?", c) for c in cells if c)


def slugify(text: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return slug or "row"


def as_bool(text: str) -> bool:
    return text.strip().lower() in {"true", "yes", "1"}


def as_list(text: str) -> list[str]:
    text = text.strip()
    if text in {"", "-", "none", "null"}:
        return []
    return [part.strip() for part in re.split(r"[,;]", text) if part.strip()]


def parse_tools(text: str) -> list[dict]:
    text = text.strip()
    if text in {"", "-", "none"}:
        return []
    tools = []
    for part in text.split(";"):
        part = part.strip()
        if not part:
            continue
        kind, _, detail = part.partition(":")
        tool: dict = {"kind": kind.strip()}
        if detail:
            if kind == "nmap-script":
                tool["script"] = detail
            elif kind == "http-get":
                tool["path"] = detail
            elif kind in {"tcp-probe", "udp-snmp"}:
                tool["payload"] = detail
        tools.append(tool)
    return tools


def parse_ports(text: str) -> list[int]:
    ports = []
    for part in re.split(r"[,; ]+", text.strip()):
        if part.isdigit():
            value = int(part)
            if 1 <= value <= 65535:
                ports.append(value)
    return ports


def parse_proto(text: str) -> str:
    text = text.strip().lower()
    return text if text in {"tcp", "udp", "tcp+udp", "udp+tcp"} else ""


# ---------------------------------------------------------------- row sources

def port_rows(path: Path) -> list[dict]:
    text = path.read_text(encoding="utf-8")
    first = next((ln for ln in text.splitlines() if ln.startswith("# ")), "")
    match = re.match(r"^#\s+(\d+)/([A-Za-z+]+)\s*[—–-]\s*(.+?)\s*$", first)
    if not match:
        fail(f"{path.name}: cannot parse H1 {first!r}")
    port, proto, service = int(match.group(1)), match.group(2), match.group(3)
    short = re.split(r"[ (]", service)[0].lower()
    rows = []
    seen: dict[str, int] = {}
    in_table = False
    for line in text.splitlines():
        if line.startswith("|") and line.strip().startswith("| #") and "Scenario" in line:
            in_table = True
            continue
        if in_table and is_separator(split_row(line)):
            continue
        if in_table and not line.startswith("|"):
            in_table = False
        if not in_table or not line.startswith("|"):
            continue
        cs = split_row(line)
        if len(cs) < 12 or not cs[0].isdigit():
            continue
        slug = slugify(cs[1])
        count = seen.get(slug, 0) + 1
        seen[slug] = count
        rid = f"netvapt.{port}.{slug}" + (f"-{count}" if count > 1 else "")
        rows.append({
            "id": rid,
            "legacy_id": "",
            "kind": "scenario",
            "pack": "netvapt",
            "port": port,
            "ports": [port],
            "proto": proto,
            "service": short,
            "services": [],
            "products": [], "versions": [], "cpes": [], "states": [],
            "claim": cs[1],
            "check": cs[2],
            "signal": cs[3],
            "rationale": cs[3],
            "severity": cs[4].lower(),
            "confidence": "medium",
            "source": cs[5],
            "source_url": cs[5] if cs[5].startswith("http") else "",
            "source_retrieved_at": "",
            "safety": cs[6].lower(),
            "status": cs[7].lower(),
            "reviewed_at": cs[8],
            "gain": cs[9].lower(),
            "tools": parse_tools(cs[10]),
            "interpreter": cs[12].strip() if len(cs) > 12 and cs[12].strip() not in {"", "-"} else "",
            "rollback": "" if cs[11] in {"", "-"} else cs[11],
            "origin": f"ports/{path.name}",
        })
    return rows


def rule_rows(path: Path) -> list[dict]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.startswith("|"):
            continue
        cs = split_row(line)
        if len(cs) < 17 or is_separator(cs) or cs[0] == "id":
            continue
        ports = parse_ports(cs[2])
        rows.append({
            "id": cs[0],
            "legacy_id": cs[1],
            "kind": "rule",
            "pack": "netvapt",
            "port": ports[0] if ports else 0,
            "ports": ports,
            "proto": "",
            "service": "",
            "services": as_list(cs[3]),
            "products": [], "versions": [], "cpes": [], "states": [],
            "claim": cs[4],
            "check": cs[5],
            "signal": cs[6],
            "rationale": cs[16],
            "severity": cs[7].lower(),
            "confidence": "medium",
            "source": cs[8],
            "source_url": cs[9],
            "source_retrieved_at": cs[12],
            "safety": cs[10].lower(),
            "status": cs[11].lower(),
            "reviewed_at": cs[12],
            "gain": cs[13].lower(),
            "requires": cs[17] if len(cs) > 17 else "",
            "produces": cs[18] if len(cs) > 18 else "",
            "unlocks": cs[19] if len(cs) > 19 else "",
            "reliability": (cs[20] if len(cs) > 20 else "").lower(),
            "cost": (cs[21] if len(cs) > 21 else "").lower(),
            "tools": parse_tools(cs[14]),
            "interpreter": cs[15],
            "rollback": "",
            "origin": f"rules/{path.name}",
        })
    return rows


def lead_rows(path: Path) -> list[dict]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.startswith("|"):
            continue
        cs = split_row(line)
        if len(cs) < 15 or is_separator(cs) or cs[0] == "id":
            continue
        rows.append({
            "id": cs[0],
            "legacy_id": "",
            "kind": "lead",
            "pack": "netvapt",
            "port": 0, "ports": [], "proto": "", "service": "", "services": [],
            "products": [], "versions": [], "cpes": [], "states": [],
            "claim": f"{cs[1]} may match {cs[2]}",
            "check": "Confirm the installed build and patch level, then check whether the vulnerable code path is reachable.",
            "signal": cs[4],
            "rationale": f"{cs[9]} Mitigation: {cs[10]}",
            "severity": cs[3].lower(),
            "confidence": "medium",
            "source": f"{cs[1]} — {cs[2]}",
            "source_url": cs[11],
            "source_retrieved_at": cs[12],
            "safety": "passive",
            "status": cs[14].lower(),
            "reviewed_at": cs[13],
            "gain": "high",
            "tools": [],
            "interpreter": "version-lead",
            "rollback": "",
            "cve": cs[2],
            "affected": cs[4],
            "exploit": cs[9],
            "remediation": cs[10],
            "match": {
                "product_contains": [cs[1].lower()],
                "version": {"min": cs[5], "max": cs[6], "fixed": cs[7]},
            },
            "cpe": cs[8],
            "origin": f"leads/{path.name}",
        })
    return rows


def negative_rows(path: Path, pack: str) -> list[dict]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.startswith("|"):
            continue
        cs = split_row(line)
        if len(cs) < 6 or is_separator(cs) or cs[0] in {"id", "---"} or cs[1] == "hypothesis":
            continue
        rows.append({
            "id": cs[0],
            "legacy_id": "", "kind": "negative", "pack": pack,
            "port": 0, "ports": [], "proto": "", "service": "", "services": [],
            "products": [], "versions": [], "cpes": [], "states": [],
            "claim": cs[1], "check": cs[1], "signal": cs[4], "rationale": cs[3],
            "severity": "info", "confidence": "high",
            "source": cs[4], "source_url": "", "source_retrieved_at": "",
            "safety": "passive", "status": "retired", "reviewed_at": cs[5],
            "gain": "low", "tools": [], "interpreter": "", "rollback": "",
            "outcome": cs[2].lower(), "reason": cs[3],
            "origin": path.name,
        })
    return rows


def profile_rows(path: Path) -> tuple[list[dict], list[int]]:
    text = path.read_text(encoding="utf-8")
    default_ports: list[int] = []
    match = re.search(r"`default_ports`:\s*([0-9,\s]+)", text)
    if match:
        default_ports = parse_ports(match.group(1))
    profiles = []
    for line in text.splitlines():
        if not line.startswith("|"):
            continue
        cs = split_row(line)
        if len(cs) < 8 or is_separator(cs) or cs[0] == "id":
            continue
        profiles.append({
            "id": cs[0],
            "name": cs[1],
            "ports": [] if cs[2].strip() == "default" else parse_ports(cs[2]),
            "external_only": as_bool(cs[3]),
            "full_ports": as_bool(cs[4]),
            "top_ports": as_bool(cs[5]),
            "advanced": as_bool(cs[6]),
            "description": cs[7],
        })
    return profiles, default_ports


def method_rows(path: Path) -> list[dict]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.startswith("|"):
            continue
        cs = split_row(line)
        if len(cs) != 6 or is_separator(cs) or not re.fullmatch(r"[A-K]\d{2}", cs[0]):
            continue
        rows.append({
            "id": cs[0], "methodology": cs[1], "question": cs[2],
            "scenario_tags": cs[3], "box": cs[4], "sources": cs[5],
        })
    return rows


def jsdetect_rows(path: Path) -> list[dict]:
    text = path.read_text(encoding="utf-8")
    rows = []
    for block in re.findall(r"```json\s*(.*?)\s*```", text, re.S):
        try:
            data = json.loads(block)
        except json.JSONDecodeError as error:
            fail(f"{path.name}: invalid JSON block: {error}")
        data.setdefault("pack", "jsdetect")
        data.setdefault("kind", "detector")
        data.setdefault("safety", "passive")
        data.setdefault("status", "queued")
        data.setdefault("reviewed_at", "")
        data.setdefault("bench_rows", 0)
        data.setdefault("public_by_design", False)
        data.setdefault("validator", "")
        data.setdefault("verifier", {"kind": "none", "reason": "not pinned"})
        data.setdefault("flags", "")
        data.setdefault("source_url", "")
        data.setdefault("retrieved_at", "")
        data.setdefault("origin", path.name)
        rows.append(data)
    return rows


# ---------------------------------------------------------------- validation

def validate_rows(rows: list[dict], pack: str) -> None:
    seen = set()
    for row in rows:
        rid = row.get("id", "")
        if not rid:
            fail(f"{pack}: row without id")
        if rid in seen:
            fail(f"{pack}: duplicate id {rid}")
        seen.add(rid)
        if row.get("pack") != pack:
            fail(f"{rid}: pack mismatch")
        severity = row.get("severity", "")
        if severity not in SEVERITIES:
            fail(f"{rid}: bad severity {severity!r}")
        safety = row.get("safety", "")
        if safety not in SAFETIES:
            fail(f"{rid}: bad safety {safety!r}")
        status = row.get("status", "")
        if status not in STATUSES:
            fail(f"{rid}: bad status {status!r}")
        if row.get("gain", "medium") not in GAINS:
            fail(f"{rid}: bad gain {row.get('gain')!r}")
        if not row.get("source"):
            fail(f"{rid}: missing source")
        if pack == "netvapt":
            port = row.get("port", 0)
            if port and not (1 <= int(port) <= 65535):
                fail(f"{rid}: port out of range")
        if status == "implemented":
            if not row.get("reviewed_at"):
                fail(f"{rid}: implemented without reviewed_at")
            if safety == "state_changing":
                fail(f"{rid}: state_changing cannot be implemented")
            if pack == "netvapt" and row.get("safety") == "safe":
                tools = row.get("tools", [])
                if not tools:
                    fail(f"{rid}: active implemented row without tools")
                for tool in tools:
                    if tool.get("kind") not in TOOL_KINDS:
                        fail(f"{rid}: unknown tool kind {tool.get('kind')!r}")
                interp = row.get("interpreter", "")
                if interp and interp not in INTERPRETERS:
                    fail(f"{rid}: unknown interpreter {interp!r}")
        if safety == "state_changing" and not row.get("rollback"):
            fail(f"{rid}: state_changing without rollback")
        if status == "retired":
            if row.get("outcome") and row["outcome"] not in OUTCOMES:
                fail(f"{rid}: bad outcome {row['outcome']!r}")
            if not row.get("reason"):
                fail(f"{rid}: retired without reason")
        if row.get("kind") == "lead":
            for field in ("cve", "source_url", "source_retrieved_at"):
                if not row.get(field):
                    fail(f"{rid}: lead missing {field}")


def validate_port_numbering() -> None:
    ports = RESEARCH / "netvapt" / "ports"
    for path in sorted(ports.glob("*.md")):
        if path.name.startswith("reversible"):
            continue
        ids = []
        text = path.read_text(encoding="utf-8")
        in_table = False
        seen = set()
        for line in text.splitlines():
            if line.startswith("|") and line.strip().startswith("| #") and "Scenario" in line:
                in_table = True
                continue
            if in_table and not line.startswith("|"):
                in_table = False
            if not in_table or not line.startswith("|"):
                continue
            cs = split_row(line)
            if len(cs) >= 12 and cs[0].isdigit():
                ids.append(int(cs[0]))
                key = re.sub(r"\W+", " ", cs[1].lower()).strip()
                if key in seen:
                    fail(f"{path.name}: duplicate scenario {cs[1]!r}")
                seen.add(key)
        if len(ids) < 50:
            fail(f"{path.name}: only {len(ids)} scenarios")
        if ids != list(range(1, len(ids) + 1)):
            fail(f"{path.name}: numbering not contiguous")


# ---------------------------------------------------------------- artifacts

def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def source_date() -> datetime:
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch and epoch.isdigit():
        return datetime.fromtimestamp(int(epoch), tz=timezone.utc)
    # Rebuilding an existing artifact keeps its date. The version's hash suffix
    # already names the content, while mtimes move on every edit and on every
    # checkout (CI included) — which made `--check` fail the day after a commit.
    # Set SOURCE_DATE_EPOCH to deliberately stamp a new date.
    manifest = OUT / "manifest.json"
    if manifest.is_file():
        try:
            existing = json.loads(manifest.read_text(encoding="utf-8")).get("built_at", "")
            if existing:
                return datetime.strptime(existing, "%Y-%m-%dT%H:%M:%SZ").replace(
                    tzinfo=timezone.utc
                )
        except (ValueError, json.JSONDecodeError):
            pass
    stamps = [
        p.stat().st_mtime
        for base in (RESEARCH,)
        for p in base.rglob("*")
        if p.is_file()
    ]
    if stamps:
        return datetime.fromtimestamp(max(stamps), tz=timezone.utc)
    return datetime.now(timezone.utc)


def source_digest() -> str:
    h = hashlib.sha256()
    files = sorted(p for p in RESEARCH.rglob("*") if p.is_file())
    for path in files:
        h.update(str(path.relative_to(RESEARCH)).encode())
        h.update(b"\0")
        h.update(path.read_bytes())
        h.update(b"\0")
    return h.hexdigest()


def with_hashes(rows: list[dict]) -> list[dict]:
    out = []
    for row in rows:
        row = dict(row)
        row["row_hash"] = hashlib.sha256(canonical(row).encode()).hexdigest()
        out.append(row)
    return out


def finalize(pack: str, rows: list[dict], extra: dict, built_at: str) -> dict:
    rows = sorted(rows, key=lambda r: (int(r.get("port") or 0), r["id"]))
    rows = with_hashes(rows)
    catalog = {
        "schema_version": SCHEMA_VERSION,
        "pack": pack,
        "built_at": built_at,
        "rows": rows,
    }
    catalog.update(extra)
    digest = hashlib.sha256(
        canonical({
            "schema_version": SCHEMA_VERSION,
            "pack": pack,
            "rows": rows,
            **extra,
        }).encode()
    ).hexdigest()[:12]
    date = built_at[:10].replace("-", "")
    catalog["knowledge_version"] = f"{pack}-{date}-{digest}"
    return catalog


def counts(rows: list[dict]) -> dict:
    result = {status: 0 for status in sorted(STATUSES)}
    for row in rows:
        result[row["status"]] = result.get(row["status"], 0) + 1
    result["safe"] = sum(1 for r in rows if r.get("safety") in {"passive", "safe"})
    result["state_changing"] = sum(1 for r in rows if r.get("safety") == "state_changing")
    result["runnable"] = sum(1 for r in rows if runnable(r))
    return result


def runnable(row: dict) -> bool:
    if row.get("status") != "implemented" or row.get("safety") not in {"passive", "safe"}:
        return False
    if not row.get("reviewed_at"):
        return False
    if row.get("pack") != "netvapt":
        return True
    if row.get("safety") == "safe" and not row.get("tools"):
        return False
    for tool in row.get("tools", []):
        if tool.get("kind") not in TOOL_KINDS:
            return False
    interp = row.get("interpreter", "")
    return not interp or interp in INTERPRETERS


def write_json(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def tsv(path: Path, header: list[str], rows: list[list[str]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write("\t".join(header) + "\n")
        for row in rows:
            fh.write("\t".join(str(c).replace("\t", " ").replace("\n", " ") for c in row) + "\n")


def build_netvapt(built_at: str) -> tuple[dict, dict[str, str]]:
    rows: list[dict] = []
    for path in sorted((RESEARCH / "netvapt" / "ports").glob("*.md")):
        if not path.name.startswith("reversible"):
            rows.extend(port_rows(path))
    rows.extend(rule_rows(RESEARCH / "netvapt" / "rules" / "implemented.md"))
    promoted = RESEARCH / "netvapt" / "promoted"
    if promoted.exists():
        for path in sorted(promoted.glob("*.md")):
            rows.extend(rule_rows(path))
    rows.extend(lead_rows(RESEARCH / "netvapt" / "leads" / "cve-leads.md"))
    rows.extend(negative_rows(RESEARCH / "netvapt" / "negative-results.md", "netvapt"))
    profiles, default_ports = profile_rows(RESEARCH / "netvapt" / "profiles" / "scan-profiles.md")
    methods = method_rows(RESEARCH / "netvapt" / "methods.md")
    validate_rows(rows, "netvapt")
    validate_port_numbering()
    if len(methods) < 100:
        fail(f"methods: {len(methods)} (<100)")
    extra = {
        "tool_kinds": TOOL_KINDS,
        "interpreters": INTERPRETERS,
        "default_ports": default_ports,
        "profiles": profiles,
        "methods": methods,
    }
    catalog = finalize("netvapt", rows, extra, built_at)
    views = {
        "netvapt/scenarios.tsv": tsv(
            OUT / "netvapt" / "scenarios.tsv",
            ["port", "proto", "service", "id", "scenario", "check", "signal", "severity",
             "safety", "status", "reviewed", "gain", "tools", "rollback", "source"],
            [[r["port"], r["proto"], r["service"], r["id"], r["claim"], r["check"], r["signal"],
              r["severity"], r["safety"], r["status"], r["reviewed_at"], r["gain"],
              ";".join(t["kind"] for t in r["tools"]), r["rollback"], r["source"]] for r in catalog["rows"]],
        ),
        "netvapt/methods.tsv": tsv(
            OUT / "netvapt" / "methods.tsv",
            ["id", "methodology", "question", "scenario_tags", "box", "sources"],
            [[m["id"], m["methodology"], m["question"], m["scenario_tags"], m["box"], m["sources"]] for m in methods],
        ),
        "netvapt/profiles.tsv": tsv(
            OUT / "netvapt" / "profiles.tsv",
            ["id", "name", "ports", "external_only", "full_ports", "top_ports", "advanced", "description"],
            [[p["id"], p["name"], ",".join(map(str, p["ports"])), str(p["external_only"]).lower(),
              str(p["full_ports"]).lower(), str(p["top_ports"]).lower(), str(p["advanced"]).lower(),
              p["description"]] for p in profiles],
        ),
    }
    return catalog, views


def build_jsdetect(built_at: str) -> tuple[dict, dict[str, str]]:
    rows: list[dict] = []
    for path in sorted((RESEARCH / "jsdetect" / "detectors").glob("*.md")):
        rows.extend(jsdetect_rows(path))
    promoted = RESEARCH / "jsdetect" / "promoted"
    if promoted.exists():
        for path in sorted(promoted.glob("*.md")):
            rows.extend(jsdetect_rows(path))
    rows.extend(negative_rows(RESEARCH / "jsdetect" / "negative-results.md", "jsdetect"))
    for row in rows:
        if row.get("kind") == "detector" and not row.get("pattern"):
            fail(f"{row['id']}: detector without pattern")
        if row.get("status") == "implemented" and not row.get("reviewed_at"):
            fail(f"{row['id']}: implemented without reviewed_at")
    validate_rows(rows, "jsdetect")
    extra = {"bench": {"rows": 191, "precision_floor": 0.85, "recall_floor": 0.90}}
    catalog = finalize("jsdetect", rows, extra, built_at)
    tsv(
        OUT / "jsdetect" / "detectors.tsv",
        ["id", "type", "severity", "status", "safety", "pattern", "validator", "verifier", "bench_rows", "public_by_design", "source"],
        [[r["id"], r.get("type", ""), r["severity"], r["status"], r["safety"], r.get("pattern", ""),
          r.get("validator", ""), json.dumps(r.get("verifier", {}), sort_keys=True),
          str(r.get("bench_rows", 0)), str(r.get("public_by_design", False)).lower(), r["source"]]
         for r in catalog["rows"]],
    )
    return catalog, {}


def legacy_shim(catalog: dict) -> dict:
    approaches = []
    for row in catalog["rows"]:
        if row.get("kind") != "rule" or row.get("status") != "implemented":
            continue
        tools = []
        for tool in row.get("tools", []):
            tools.append({k: v for k, v in tool.items() if v})
        approaches.append({
            "id": row.get("legacy_id") or row["id"],
            "services": row.get("services", []),
            "ports": row.get("ports", []),
            "states": row.get("states", []),
            "products": row.get("products", []),
            "versions": row.get("versions", []),
            "cpes": row.get("cpes", []),
            "claim": row["claim"],
            "rationale": row["rationale"],
            "confidence": row["confidence"],
            "severity": row["severity"],
            "check": row["check"],
            "tools": tools,
        })
    return {
        "_generated": f"generated from {catalog['knowledge_version']}; do not edit",
        "version": 1,
        "approaches": approaches,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pack", choices=["netvapt", "jsdetect"])
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--out", type=Path, default=OUT)
    args = parser.parse_args()
    if not args.all and not args.pack:
        parser.error("pass --pack or --all")

    stamp = source_date().replace(hour=0, minute=0, second=0, microsecond=0)
    built_at = stamp.strftime("%Y-%m-%dT%H:%M:%SZ")
    packs = ["netvapt", "jsdetect"] if args.all else [args.pack]
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "built_at": built_at,
        "packs": {},
    }
    outputs: dict[Path, str] = {}

    if "netvapt" in packs:
        catalog, _ = build_netvapt(built_at)
        outputs[args.out / "netvapt" / "catalog.json"] = json.dumps(catalog, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        shim = legacy_shim(catalog)
        shim_text = json.dumps(shim, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        outputs[args.out / "legacy" / "approaches.json"] = shim_text
        outputs[LEGACY] = shim_text
        manifest["packs"]["netvapt"] = {
            "knowledge_version": catalog["knowledge_version"],
            "schema_version": SCHEMA_VERSION,
            "file": "netvapt/catalog.json",
            "sha256": hashlib.sha256(outputs[args.out / "netvapt" / "catalog.json"].encode()).hexdigest(),
            "rows": len(catalog["rows"]),
            "counts": counts(catalog["rows"]),
        }

    if "jsdetect" in packs:
        catalog, _ = build_jsdetect(built_at)
        outputs[args.out / "jsdetect" / "catalog.json"] = json.dumps(catalog, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        gap_file = RESEARCH / "jsdetect" / "unmigrated.json"
        if gap_file.exists():
            outputs[args.out / "jsdetect" / "unmigrated.json"] = gap_file.read_text(encoding="utf-8")
        manifest["packs"]["jsdetect"] = {
            "knowledge_version": catalog["knowledge_version"],
            "schema_version": SCHEMA_VERSION,
            "file": "jsdetect/catalog.json",
            "sha256": hashlib.sha256(outputs[args.out / "jsdetect" / "catalog.json"].encode()).hexdigest(),
            "rows": len(catalog["rows"]),
            "counts": counts(catalog["rows"]),
        }

    manifest["source_digest"] = source_digest()
    outputs[args.out / "manifest.json"] = json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n"

    stale = []
    for path, text in outputs.items():
        if args.check:
            if not path.exists() or path.read_text(encoding="utf-8") != text:
                stale.append(str(path.relative_to(ROOT)))
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8", newline="\n")

    if args.check and stale:
        print("stale artifacts:", file=sys.stderr)
        for path in stale:
            print(f"  - {path}", file=sys.stderr)
        return 1

    for pack in manifest["packs"]:
        info = manifest["packs"][pack]
        print(f"{pack}: {info['rows']} rows, {info['knowledge_version']}, counts={info['counts']}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BuildError as error:
        print(f"build failed: {error}", file=sys.stderr)
        sys.exit(1)
