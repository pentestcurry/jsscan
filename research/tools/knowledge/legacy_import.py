#!/usr/bin/env python3
"""Import the legacy runtime catalog into the authoring surface.

Reads data/vapt/approaches.json and writes
research/knowledge/netvapt/rules/implemented.md. One-time; refuses to overwrite unless
--force, because after this the Markdown is the source.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]  # research/
REPO = ROOT.parent
LEGACY = REPO / "data" / "vapt" / "approaches.json"
OUT = ROOT / "knowledge" / "netvapt" / "rules" / "implemented.md"

PORTS = {
    "smb-signing": [445, 139],
    "smbv1": [445, 139],
    "smb-discovery": [445, 139],
    "rdp-exposed": [3389],
    "winrm-exposed": [5985, 5986],
    "telnet-exposed": [23],
    "ftp-exposed": [21],
    "redis-open": [6379],
    "mongo-open": [27017],
    "elastic-open": [9200],
    "memcached-open": [11211],
    "database-exposed": [1433, 1521, 3306, 5432],
    "tls-endpoint": [443, 465, 636, 993, 995, 8443],
    "http-surface": [80, 443, 8080, 8443],
    "printer-exposed": [631, 9100],
    "nfs-exposed": [2049],
    "vnc-exposed": [5900],
    "ssh-exposed": [22],
    "vmware-auth-exposed": [902, 903, 8222],
}

SOURCE = {
    "smb-signing": ("MS-SMB2 (Microsoft Learn)", "https://learn.microsoft.com/openspecs/windows_protocols/ms-smb2/"),
    "smbv1": ("MS-SMB2; CVE-2017-0144 (NVD)", "https://nvd.nist.gov/vuln/detail/CVE-2017-0144"),
    "smb-discovery": ("nmap NSE smb-os-discovery", "https://nmap.org/nsedoc/scripts/smb-os-discovery.html"),
    "rdp-exposed": ("MS-RDPBCGR (Microsoft Learn)", "https://learn.microsoft.com/openspecs/windows_protocols/ms-rdpbcgr/"),
    "winrm-exposed": ("MS-WSMV (Microsoft Learn)", "https://learn.microsoft.com/openspecs/windows_protocols/ms-wsmv/"),
    "telnet-exposed": ("RFC 854", "https://www.rfc-editor.org/rfc/rfc854"),
    "ftp-exposed": ("RFC 959; nmap NSE ftp-anon", "https://nmap.org/nsedoc/scripts/ftp-anon.html"),
    "redis-open": ("Redis SECURITY documentation", "https://redis.io/docs/latest/operate/oss_and_stack/management/security/"),
    "mongo-open": ("MongoDB manual — security", "https://www.mongodb.com/docs/manual/security/"),
    "elastic-open": ("Elastic documentation — security", "https://www.elastic.co/guide/en/elasticsearch/reference/current/security-minimal-setup.html"),
    "memcached-open": ("memcached protocol.txt", "https://github.com/memcached/memcached/blob/master/doc/protocol.txt"),
    "database-exposed": ("NIST SP 800-123; vendor docs", "https://csrc.nist.gov/pubs/sp/800/123/final"),
    "tls-endpoint": ("NIST SP 800-52r2", "https://csrc.nist.gov/pubs/sp/800/52/r2/final"),
    "http-surface": ("RFC 9110; OWASP WSTG", "https://owasp.org/www-project-web-security-testing-guide/"),
    "printer-exposed": ("NIST SP 800-123; vendor docs", "https://csrc.nist.gov/pubs/sp/800/123/final"),
    "nfs-exposed": ("RFC 7530; NIST SP 800-123", "https://www.rfc-editor.org/rfc/rfc7530"),
    "vnc-exposed": ("RFC 6143", "https://www.rfc-editor.org/rfc/rfc6143"),
    "ssh-exposed": ("RFC 4251-4254", "https://www.rfc-editor.org/rfc/rfc4251"),
    "vmware-auth-exposed": ("VMware port and protocol documentation", "https://knowledge.broadcom.com/external/article?legacyId=1012382"),
}

SIGNAL = {
    "smb-signing": "signing enabled but not required",
    "smbv1": "SMBv1 dialect accepted",
    "smb-discovery": "OS, hostname or domain disclosed",
    "rdp-exposed": "RDP negotiation discloses host name",
    "winrm-exposed": "WinRM listener answers",
    "telnet-exposed": "Telnet negotiation / login prompt",
    "ftp-exposed": "anonymous login allowed",
    "redis-open": "+PONG or redis_version without auth",
    "mongo-open": "isMaster/hello without auth",
    "elastic-open": "cluster info without auth",
    "memcached-open": "stats/version without auth",
    "database-exposed": "database handshake without required auth",
    "tls-endpoint": "TLS handshake and certificate details",
    "http-surface": "HTTP response and headers",
    "printer-exposed": "IPP/9100 answer",
    "nfs-exposed": "export list returned",
    "vnc-exposed": "RFB version / security types",
    "ssh-exposed": "SSH banner and algorithms",
    "vmware-auth-exposed": "VMware authentication daemon banner",
}


def tool_text(tools: list[dict]) -> str:
    parts = []
    for tool in tools:
        kind = tool.get("kind", "")
        if not kind:
            continue
        detail = tool.get("script") or tool.get("path") or ""
        parts.append(f"{kind}:{detail}" if detail else kind)
    return ";".join(parts) if parts else "-"


def main() -> int:
    if OUT.exists() and "--force" not in sys.argv:
        print(f"{OUT} exists; pass --force to rewrite", file=sys.stderr)
        return 1
    data = json.loads(LEGACY.read_text(encoding="utf-8"))
    rows = []
    for approach in data.get("approaches", []):
        aid = approach.get("id", "")
        if not aid:
            continue
        source, url = SOURCE.get(aid, ("legacy runtime catalog", ""))
        ports = PORTS.get(aid, [])
        rows.append(
            [
                f"netvapt.{ports[0] if ports else 0}.{aid}" if ports else f"netvapt.rule.{aid}",
                aid,
                ",".join(str(p) for p in ports),
                ",".join(approach.get("services", [])),
                approach.get("claim", ""),
                approach.get("check", ""),
                SIGNAL.get(aid, "see check output"),
                approach.get("severity", "info").lower(),
                source,
                url,
                "safe",
                "implemented",
                "2026-11-02",
                "high" if approach.get("severity", "").lower() in {"high", "critical"} else "medium",
                tool_text(approach.get("tools", [])),
                aid,
                approach.get("rationale", ""),
            ]
        )
    header = (
        "| id | legacy_id | ports | services | claim | check | signal | severity | source | "
        "source_url | safety | status | reviewed | gain | tools | interpreter | rationale |"
    )
    sep = "|" + "---|" * 17
    body = [
        "# Implemented rules",
        "",
        "Imported from the legacy runtime catalog, then reviewed. The compiled runtime queries",
        "these rows; no executable rule lives in Rust.",
        "",
        header,
        sep,
    ]
    body.extend("| " + " | ".join(str(c).replace("|", "\\|") for c in row) + " |" for row in rows)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text("\n".join(body) + "\n", encoding="utf-8")
    print(f"wrote {OUT} ({len(rows)} rows)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
