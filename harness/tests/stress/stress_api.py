#!/usr/bin/env python3
"""Stress the dashboard's REST surface.

Every route, its happy path and its error path, against a stress instance
(127.0.0.1:8081) that carries its own store, its own policy file and its own
Pi config dir, seeded with a synthetic scan that has data. The operator's
estate is never touched and nothing reaches the network.
"""
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = os.environ.get("STRESS_BASE", "http://127.0.0.1:8081")
SCAN_ID = os.environ.get("STRESS_SCAN", "stress0000000000000000000000000000")
DOMAIN = os.environ.get("STRESS_DOMAIN", "fixture.test")
TOKEN = "fixture-bearer-token-abc"

results = []


def check(name, ok, detail=""):
    results.append((name, bool(ok), detail))
    print(f"  {'PASS' if ok else 'FAIL'}  {name}" + (f"  - {detail}" if detail and not ok else ""))
    return ok


def req(method, path, body=None, headers=None, timeout=180):
    url = BASE + path
    data = None
    hdrs = dict(headers or {})
    if body is not None:
        data = json.dumps(body).encode()
        hdrs.setdefault("Content-Type", "application/json")
    r = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            return resp.status, resp.read(), dict(resp.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers)
    except Exception as e:  # noqa: BLE001
        return 0, str(e).encode(), {}


def jreq(*args, **kwargs):
    status, raw, headers = req(*args, **kwargs)
    try:
        return status, json.loads(raw.decode()), headers
    except Exception:  # noqa: BLE001
        return status, raw.decode(errors="replace"), headers


def section(name):
    print(f"\n=== {name} ===")


def rows_of(payload, key):
    if isinstance(payload, dict):
        return payload.get(key) or []
    return payload or []


# -- admin -------------------------------------------------------------------
section("admin")
st, body, _ = jreq("GET", "/api/health")
check("GET /api/health", st == 200 and body.get("status") == "ok", f"{st} {body}")

st, body, _ = jreq("GET", "/api/build")
check("GET /api/build", st == 200 and body.get("build"), f"{st} {body}")

st, body, _ = jreq("GET", "/api/tools")
check("GET /api/tools", st == 200 and isinstance(body, (list, dict)), f"{st}")

st, raw, _ = req("GET", "/")
check("GET / (the shell)", st == 200 and b"<html" in raw.lower(), f"{st}")

st, raw, _ = req("GET", "/assets/app.js")
check("GET /assets/app.js", st == 200 and len(raw) > 1000, f"{st} {len(raw)}")

st, raw, hdrs = req("GET", "/assets/app.js")
check("the shell is not cached", "no-store" in (hdrs.get("Cache-Control") or ""), hdrs.get("Cache-Control", ""))

# -- the seeded scan ---------------------------------------------------------
section("the seeded scan")
st, scan, _ = jreq("GET", f"/api/scans/{SCAN_ID}")
check("GET /api/scans/{id}", st == 200 and scan.get("id") == SCAN_ID, f"{st}")
check("the scan is finished", scan.get("status") == "done", str(scan.get("status")))
check("the scan carries the domain", scan.get("domain") == DOMAIN, str(scan.get("domain")))

st, body, _ = jreq("GET", "/api/scans")
check("GET /api/scans lists the scan", st == 200 and any(s.get("id") == SCAN_ID for s in body), f"{st}")

raw = json.dumps(scan)
check("the payload does not carry the operator's token", TOKEN not in raw)
check("the payload does not carry the auth config", "auth_config" not in raw)

bogus_id = "00000000000000000000000000000000"

st, exported, _ = jreq("GET", f"/api/scans/{SCAN_ID}/export?format=json")
check("the export does not carry the operator's token", TOKEN not in json.dumps(exported))

st, urls, _ = jreq("GET", f"/api/scans/{SCAN_ID}/urls?limit=500")
url_rows = rows_of(urls, "items")
check("the URL endpoint answers", st == 200, f"{st}")
check("the scan has URLs", len(url_rows) > 0, f"{len(url_rows)}")

# §3.66: the scan payload is a shell — the row tables travel through their own
# endpoints, never through the payload. The rollup stays in the payload and
# matches /secrets' row count.
secret_rows = (scan.get("secrets") or [])
check("the scan payload is a shell (no secret rows)", len(secret_rows) == 0, f"{len(secret_rows)}")
check("the rollup stays in the shell payload",
      (scan.get("secret_rollup") or {}).get("distinct_values", -1) >= 0, str(scan.get("secret_rollup")))

st, secret_page, _ = jreq("GET", f"/api/scans/{SCAN_ID}/secrets")
secret_rows = secret_page.get("secrets") or []
check("the secrets endpoint answers", st == 200, f"{st}")
check("the secrets endpoint carries the rows", len(secret_rows) > 0, f"{len(secret_rows)}")
check("the secret rollup counts the values", (scan.get("secret_rollup") or {}).get("distinct_values") == len(secret_rows),
      str(scan.get("secret_rollup")))

st, params, _ = jreq("GET", f"/api/scans/{SCAN_ID}/params")
param_rows = rows_of(params, "params")
check("the params endpoint answers", st == 200, f"{st}")
check("the scan has parameters", len(param_rows) > 0, f"{len(param_rows)}")

st, findings, _ = jreq("GET", f"/api/scans/{SCAN_ID}/findings")
check("the findings endpoint answers", st == 200, f"{st}")
check("the findings carry a rollup", isinstance(findings, dict) and "rollup" in findings, str(findings)[:200])

st, fp, _ = jreq("GET", f"/api/scans/{SCAN_ID}/fingerprint")
check("GET /fingerprint", st == 200 and "urls" in fp and "secrets" in fp, f"{st} {fp}")
check("the fingerprint's url count matches the endpoint", fp.get("urls") == len(url_rows), f"{fp.get('urls')} vs {len(url_rows)}")

for path in ["/tls", "/nuclei", "/authdiff", "/events", "/source-names", "/module-exports"]:
    st, body, _ = jreq("GET", f"/api/scans/{SCAN_ID}{path}")
    check(f"GET {path}", st == 200, f"{st} {str(body)[:120]}")

st, raw, _ = req("GET", f"/api/scans/{SCAN_ID}/report")
check("GET /report", st == 200 and len(raw) > 100, f"{st} {len(raw)}")

# The event stream never ends: read the status line only.
import socket


def status_only(base, path):
    host, _, port = base.split("//")[1].partition(":")
    try:
        with socket.create_connection((host, int(port)), timeout=5) as sock:
            sock.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
            head = sock.recv(200).decode(errors="replace")
        return int(head.split()[1]) if " " in head else 0
    except Exception as exc:  # noqa: BLE001
        return 0


code = status_only(BASE, f"/api/scans/{SCAN_ID}/stream")
check("GET /stream (SSE)", code == 200, str(code))

code = status_only(BASE, f"/api/scans/{bogus_id}/stream")
check("GET /stream for an unknown scan is a 404", code == 404, str(code))

# -- every export format -----------------------------------------------------
section("exports")
FORMATS = [
    "json", "names", "alive", "alive-all", "excluded", "urls", "urls-all", "js",
    "routes", "routes-verified", "takeovers", "cnames", "params", "skeletons",
    "params-wordlist", "openapi", "postman", "evidence", "secrets",
    "secrets-high", "secrets-values",
]
for fmt in FORMATS:
    st, raw, _ = req("GET", f"/api/scans/{SCAN_ID}/export?format={fmt}")
    check(f"export?format={fmt}", st == 200, f"{st}")

st, raw, _ = req("GET", f"/api/scans/{SCAN_ID}/export?format=nonsense")
check("export with an unknown format is refused", st in (400, 404), f"{st}")


# -- the write surface -------------------------------------------------------
section("write surface")
st, body, _ = jreq("POST", f"/api/scans/{SCAN_ID}/exclude", body={"text": "blocked.fixture.test\n*.uat.fixture.test"})
check("POST /exclude", st == 200, f"{st} {body}")
st, body, _ = jreq("GET", f"/api/scans/{SCAN_ID}")
check("the exclusion is stored", "blocked.fixture.test" in json.dumps(body))

st, body, _ = jreq("DELETE", f"/api/scans/{SCAN_ID}/exclude")
check("DELETE /exclude", st == 200, f"{st} {body}")

st, body, _ = jreq("POST", f"/api/scans/{SCAN_ID}/exclude-urls", body={"text": "*/admin/*"})
check("POST /exclude-urls", st == 200, f"{st} {body}")
st, body, _ = jreq("DELETE", f"/api/scans/{SCAN_ID}/exclude-urls")
check("DELETE /exclude-urls", st == 200, f"{st} {body}")

st, body, _ = jreq("PATCH", f"/api/scans/{SCAN_ID}/schedule", body={"interval_min": 60, "paused": True})
check("PATCH /schedule", st == 200, f"{st} {body}")
st, body, _ = jreq("PATCH", f"/api/scans/{SCAN_ID}/schedule", body={"paused": False, "interval_min": 0})
check("PATCH /schedule unpauses", st == 200, f"{st} {body}")

st, body, _ = jreq("POST", f"/api/scans/{SCAN_ID}/verify-secrets", body={})
check("POST /verify-secrets", st in (200, 202, 400, 409), f"{st} {str(body)[:150]}")

st, body, _ = jreq("POST", f"/api/scans/{SCAN_ID}/replay", body={"proxy_url": "http://127.0.0.1:9999", "urls": ["https://fixture.test/"]})
check("POST /replay", st in (200, 202, 400, 409), f"{st} {str(body)[:150]}")

st, body, _ = jreq("POST", f"/api/scans/{SCAN_ID}/scope", body={"text": "*.fixture.test"})
check("POST /scope", st in (200, 202, 400), f"{st} {str(body)[:150]}")

# -- evidence ----------------------------------------------------------------
section("evidence")
st, body, _ = jreq("GET", f"/api/scans/{SCAN_ID}/evidence")
check("GET /evidence", st == 200, f"{st}")
check("the evidence rows are there", len(rows_of(body, "rows")) > 0, str(body)[:200])
st, body, _ = jreq("POST", f"/api/scans/{SCAN_ID}/evidence/collect", body={"sources": ["openapi"]})
check("POST /evidence/collect", st in (200, 202, 400, 409), f"{st} {str(body)[:200]}")
st, body, _ = jreq("POST", f"/api/scans/{SCAN_ID}/evidence/verify", body={})
check("POST /evidence/verify", st in (200, 202, 400, 409), f"{st} {str(body)[:200]}")

# -- authorisation and policy ------------------------------------------------
section("authorisation and policy")
st, body, _ = jreq("GET", "/api/vdp")
check("GET /api/vdp", st == 200, f"{st}")
st, body, _ = jreq("GET", f"/api/vdp/{urllib.parse.quote(DOMAIN)}")
check("GET /api/vdp/{domain}", st == 200, f"{st}")

st, body, _ = jreq("GET", f"/api/policy/proposal?domain={urllib.parse.quote(DOMAIN)}")
check("GET /api/policy/proposal", st == 200, f"{st} {str(body)[:150]}")

# An empty draft is refused: the policy file must carry a policy-json block.
st, body, _ = jreq("POST", "/api/policy/approve", body={"domain": DOMAIN, "text": ""})
check("an empty draft is refused", st == 400, f"{st} {str(body)[:150]}")

# The real flow: take the draft the proposal returned and approve it.
draft = (body if isinstance(body, dict) else {}).get("proposal", "")
proposal = {}
st, proposal, _ = jreq("GET", f"/api/policy/proposal?domain={urllib.parse.quote(DOMAIN)}")
draft = proposal.get("proposal", "") if isinstance(proposal, dict) else ""
check("the proposal carries a draft", "policy-json" in draft, draft[:120])
st, body, _ = jreq("POST", "/api/policy/approve", body={"domain": DOMAIN, "text": draft})
check("POST /api/policy/approve", st in (200, 201, 400), f"{st} {str(body)[:200]}")
check("the approved policy file was written", os.path.exists("/tmp/stress/policy/jsscan.policy.md"))

# -- the agent ---------------------------------------------------------------
section("agent")
st, body, _ = jreq("GET", "/api/agent/model")
check("GET /api/agent/model", st == 200, f"{st} {str(body)[:150]}")

st, body, _ = jreq("POST", "/api/agent/model", body={"provider": "ollama", "model": "qwen3.5:4b-q4_K_M"})
check("POST /api/agent/model (ollama)", st == 200, f"{st} {str(body)[:200]}")

st, body, _ = jreq("POST", "/api/agent/model", body={"provider": "openrouter", "model": "some/model", "api_key": "sk-or-test-key"})
check("POST /api/agent/model (openrouter, with a key)", st == 200, f"{st} {str(body)[:200]}")

# A free-form model id is the operator's choice — a remote provider's
# catalogue changes, and a local model may be pulled later — so the switch
# accepts one the server has never heard of.
st, body, _ = jreq("POST", "/api/agent/model", body={"provider": "ollama", "model": "no/such/model-xyz"})
check("POST /api/agent/model accepts a free-form model id", st == 200, f"{st} {str(body)[:200]}")

st, body, _ = jreq("POST", "/api/agent/model", body={"provider": "no-such-provider", "model": "x"})
check("POST /api/agent/model refuses an unknown provider", st == 400, f"{st} {str(body)[:200]}")

st, body, _ = jreq("POST", "/api/agent/model", body={"provider": "ollama", "model": ""})
check("POST /api/agent/model refuses an empty model", st == 400, f"{st} {str(body)[:200]}")

st, body, _ = jreq("GET", "/api/agent/state")
check("GET /api/agent/state", st == 200, f"{st}")

st, body, _ = jreq("POST", "/api/agent/heartbeat", body={"session_id": "stress-session", "cwd": "/tmp"})
check("POST /api/agent/heartbeat", st == 200, f"{st} {str(body)[:150]}")

st, body, _ = jreq("POST", "/api/agent/events", body={"session_id": "stress-session", "kind": "tool_ok", "tool": "jsscan_secrets"})
check("POST /api/agent/events", st == 200, f"{st} {str(body)[:150]}")

st, body, _ = jreq("GET", "/api/agent/events?session_id=stress-session")
check("GET /api/agent/events", st == 200, f"{st}")

st, body, _ = jreq("DELETE", "/api/agent/events?session_id=stress-session")
check("DELETE /api/agent/events (scoped)", st == 200, f"{st} {str(body)[:150]}")


# -- the error surface -------------------------------------------------------
section("error surface")
bogus = "00000000000000000000000000000000"
for path in ["", "/urls", "/params", "/findings", "/fingerprint", "/report", "/tls",
             "/nuclei", "/authdiff", "/events", "/evidence", "/source-names", "/module-exports"]:
    st, body, _ = jreq("GET", f"/api/scans/{bogus}{path}")
    check(f"a bogus scan id on {path or '/'} is a 404", st == 404, f"{st} {str(body)[:100]}")

st, body, _ = jreq("GET", f"/api/scans/{bogus}/diff?other={SCAN_ID}")
check("a bogus scan id on /diff is a 404", st == 404, f"{st} {str(body)[:100]}")

st, body, _ = jreq("GET", f"/api/scans/{bogus}/export?format=json")
check("export for a bogus scan is a 404", st == 404, f"{st}")

st, body, _ = jreq("POST", f"/api/scans/{bogus}/stop", body={})
check("stop for a bogus scan is a 404", st == 404, f"{st}")

st, body, _ = jreq("GET", "/api/scans/../../etc/passwd")
check("a path traversal is refused", st in (400, 404), f"{st}")

st, body, _ = jreq("PUT", "/api/health")
check("a wrong method is a 405", st == 405, f"{st}")

st, body, _ = jreq("POST", "/api/scans", body=None, headers={"Content-Type": "application/json"})
check("POST /api/scans with no body is a 400", st == 400, f"{st} {body}")

st, body, _ = jreq("POST", "/api/scans", body={})
check("POST /api/scans without a domain is a 400", st == 400, f"{st} {body}")

# An invalid domain is rejected synchronously now: the create handler validates
# the charset before a row exists, so there is no async failed run to chase.
st, body, _ = jreq("POST", "/api/scans", body={"domain": "not a domain", "live": True})
check(
    "POST /api/scans rejects an invalid domain",
    st == 400 and "domain" in json.dumps(body),
    f"{st} {body}",
)

# A no-op scan gives the lifecycle checks a real id without any network: a
# subdomain target skips enumeration, and live/auto-crawl are off.
st, body, _ = jreq(
    "POST",
    "/api/scans",
    body={"domain": f"noop.{DOMAIN}", "live": False, "auto_crawl": False},
)
check("POST /api/scans accepts a no-op scan", st == 202 and body.get("id"), f"{st} {body}")
noop_id = body.get("id", "")
if noop_id:
    deadline = time.time() + 60
    while time.time() < deadline:
        st, sc, _ = jreq("GET", f"/api/scans/{noop_id}")
        if st == 200 and sc.get("status") in ("done", "error", "stopped", "cancelled"):
            break
        time.sleep(1)
    check(
        "the no-op run reaches a terminal state",
        st == 200 and sc.get("status") in ("error", "done"),
        str(sc.get("status")),
    )

# -- diff, rescan, stop, delete -----------------------------------------------
section("the remaining lifecycle")
st, body, _ = jreq("GET", f"/api/scans/{SCAN_ID}/diff?other={noop_id}")
check("GET /diff between two scans", st == 200, f"{st} {str(body)[:200]}")

st, body, _ = jreq("GET", f"/api/scans/{SCAN_ID}/diff")
check("GET /diff without the other scan is a 400", st == 400, f"{st} {str(body)[:120]}")

st, body, _ = jreq("POST", f"/api/scans/{noop_id}/rescan", body={})
check("POST /rescan", st in (200, 202, 409, 400), f"{st} {str(body)[:150]}")

st, body, _ = jreq("POST", f"/api/scans/{noop_id}/stop", body={})
check("POST /stop", st in (200, 202, 404, 409), f"{st} {str(body)[:150]}")

st, body, _ = jreq("POST", f"/api/scans/{SCAN_ID}/resume", body={})
check("resume on a finished scan is refused", st in (400, 409), f"{st} {str(body)[:150]}")

# The rescan above may still hold the scan: a delete of a running scan is
# deliberately skipped, so wait for the run to settle first.
for _ in range(60):
    st, sc, _ = jreq("GET", f"/api/scans/{noop_id}")
    if st == 200 and sc.get("status") in ("done", "error", "stopped", "cancelled"):
        break
    time.sleep(0.5)

st, body, _ = jreq("POST", "/api/scans/delete", body={"ids": [noop_id]})
check("POST /api/scans/delete (bulk)", st in (200, 202, 400), f"{st} {str(body)[:150]}")

st, body, _ = jreq("GET", f"/api/scans/{noop_id}")
check("the bulk-deleted scan is gone", st == 404, f"{st}")

# -- summary -----------------------------------------------------------------
failed = [r for r in results if not r[1]]
print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
for name, _, detail in failed:
    print(f"  FAILED: {name}  {detail}")
sys.exit(1 if failed else 0)

