#!/usr/bin/env python3
"""One-shot raw probe: exact body shape the bench sends, full response shown."""
import json
import sys
import time
import urllib.error
import urllib.request

MODEL = sys.argv[1] if len(sys.argv) > 1 else "qwen3:4b"
PROMPT = (
    "You are a security triage judge. A scanner flagged this string in a JavaScript "
    "bundle as a possible secret. Classify it into exactly one label:\n"
    "- credential: a real secret that must be reported (API secret keys, private keys, passwords, tokens with signing power)\n"
    "- publishable: a key designed to ship in client code (Firebase web apiKey, Stripe publishable key, maps browser key, anon keys) - not a leak\n"
    "- noise: not a credential at all (hashes, checksums, test fixtures, masked values, demo JWTs)\n\n"
    "Context: const STRIPE_SECRET = 'sk_live_51H7example9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c'\n\n"
    'Answer with JSON only: {"label": "<credential|publishable|noise>", "confidence": <0.0-1.0>, "reason": "<one short sentence>"}'
)

body = {
    "model": MODEL,
    "messages": [{"role": "user", "content": PROMPT}],
    "stream": False,
    "format": "json",
    # think=false: qwen3 burns the whole predict budget thinking and never
    # emits the JSON (documented in the battery; probe just proved it again).
    "think": False,
    "options": {"temperature": 0, "num_predict": 900},
}
req = urllib.request.Request(
    "http://127.0.0.1:11434/api/chat",
    data=json.dumps(body).encode(),
    headers={"Content-Type": "application/json"},
    method="POST",
)
started = time.time()
try:
    with urllib.request.urlopen(req, timeout=180) as r:
        payload = json.loads(r.read())
except urllib.error.HTTPError as e:
    print(f"HTTP {e.code}: {e.read().decode(errors='replace')[:500]}")
    sys.exit(1)
elapsed = time.time() - started
msg = payload.get("message") or {}
print(f"model={MODEL} elapsed={elapsed:.1f}s eval={payload.get('eval_count')} prompt_eval={payload.get('prompt_eval_count')}")
print(f"content={msg.get('content')!r}")
print(f"thinking_len={len(msg.get('thinking') or '')} thinking_head={(msg.get('thinking') or '')[:300]!r}")
print(f"done_reason={payload.get('done_reason')}")
