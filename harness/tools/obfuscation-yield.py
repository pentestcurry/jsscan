#!/usr/bin/env python3
"""H5 experiment — do obfuscated (base64-shaped) values hide credentials?

Takes every DISTINCT secret value from a COPY of the live store, tries standard
and url-safe base64 decode (one and two levels), and counts decodes that land on
credential-shaped text: a known provider prefix, or an assignment like
api_key=<high-entropy>. This settles the hypothesis with a number before any
detector work. Read-only, local, values verbatim (never leave this machine).

Settled on the 2026-10-24 estate (58 scans, 27,083 distinct values): 22,156
base64-shaped, 285 printable level-1 decodes, ZERO credential-shaped decodes,
zero nested-base64 hits — the only credential-looking decodes were SAML XML and
WordPress config (heuristic false positives). The obfuscation hypothesis is
REJECTED on this estate; re-run against a store copy before assuming it holds
on the next one. The scan-time atob() unwrap already covers the real case.
"""
import base64
import json
import re
import sqlite3
import sys

DB = sys.argv[1] if len(sys.argv) > 1 else "/tmp/h5-copy.db"

# Tight shape list — every entry is an unambiguous provider prefix.
PREFIXES = [
    "sk-ant-", "sk-proj-", "sk-admin-", "sk-svcacct-", "sk-or-v1-", "sk-",
    "xoxb-", "xoxp-", "xoxa-", "xoxs-", "xoxr-",
    "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
    "AKIA", "ASIA", "AIza", "gsk_", "glsa_", "phc_", "phx_",
    "SG.", "lin_api_", "npm_", "dckrpat_", "tfp_", "BST", "ey",
    "api_org_", "sq0atp-", "sq0csp-", "key_", "secret_",
]
# Assignment shapes: credential keyword next to a non-trivial value.
ASSIGN = re.compile(
    r"(?i)(api[_-]?key|apikey|secret|token|passwd|password|credential|private[_-]?key)"
    r"\s*[:=]\s*['\"]?([A-Za-z0-9+/_-]{16,})"
)

B64_SHAPE = re.compile(r"^[A-Za-z0-9+/]{24,}={0,2}$")
B64URL_SHAPE = re.compile(r"^[A-Za-z0-9_-]{24,}={0,2}$")


def try_decode(v: str):
    """One base64 decode attempt, standard then url-safe; printable text only."""
    for shape, decoder in ((B64_SHAPE, base64.b64decode), (B64URL_SHAPE, lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)))):
        if not shape.match(v):
            continue
        try:
            raw = decoder(v + "=" * (-len(v) % 4))
            text = raw.decode("utf-8")
        except Exception:  # noqa: BLE001
            continue
        if text and all(32 <= ord(c) < 127 or c in "\n\r\t" for c in text):
            return text
    return None


def credential_shape(text: str):
    """What credential shape the decoded text carries, if any."""
    for p in PREFIXES:
        if p in text:
            m = ASSIGN.search(text)
            return f"prefix:{p}" + (f" +assign:{m.group(1)}" if m else "")
    m = ASSIGN.search(text)
    if m:
        return f"assign:{m.group(1)}={m.group(2)[:12]}…"
    return None


con = sqlite3.connect(DB)
rows = con.execute(
    "SELECT type, value, COUNT(*) AS n FROM scan_secrets GROUP BY type, value"
).fetchall()
print(f"distinct (type,value) rows: {len(rows)}")

b64_shaped = 0
decoded_once = []
hits_l1 = []
hits_l2 = []
for typ, val, n in rows:
    if not val:
        continue
    if not (B64_SHAPE.match(val) or B64URL_SHAPE.match(val)):
        continue
    b64_shaped += 1
    t1 = try_decode(val)
    if t1 is None:
        continue
    decoded_once.append((typ, val, t1, n))
    shape = credential_shape(t1)
    if shape:
        hits_l1.append((typ, val, t1, shape, n))
        continue
    # second level: the decode itself base64-shaped?
    t2 = try_decode(t1)
    if t2 is None:
        continue
    shape2 = credential_shape(t2)
    if shape2:
        hits_l2.append((typ, val, t2, shape2, n))

print(f"base64-shaped distinct values: {b64_shaped}")
print(f"decoded to printable text (level 1): {len(decoded_once)}")
print(f"LEVEL-1 credential-shaped decodes: {len(hits_l1)}")
for typ, val, t1, shape, n in hits_l1[:12]:
    print(f"  [{typ}] x{n} {val[:28]}… -> {shape} :: {t1[:60]!r}")
print(f"LEVEL-2 (nested) credential-shaped decodes: {len(hits_l2)}")
for typ, val, t2, shape, n in hits_l2[:12]:
    print(f"  [{typ}] x{n} {val[:28]}… -> {shape} :: {t2[:60]!r}")

# Also show what level-1 decodes generally look like (the noise view) — five samples.
print("sample of non-credential level-1 decodes (the noise view):")
shown = 0
for typ, val, t1, n in decoded_once:
    if (typ, val) in {(h[0], h[1]) for h in hits_l1}:
        continue
    print(f"  [{typ}] {t1[:70]!r}")
    shown += 1
    if shown >= 5:
        break
