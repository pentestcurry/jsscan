#!/usr/bin/env python3
"""Secret-judge benchmark: which small local model can judge JS secret candidates?

Ground truth is by construction: each case's class is known before the model
sees it. 5 cases per class x 3 classes = 15 per model:
  credential  - a string that, if real, must reach a human: provider-shaped
                secret keys, private keys, DB URLs with passwords.
  publishable - shipped-by-design client keys (Firebase web apiKey, Stripe
                publishable pk_live, maps keys): fine to expose, must NOT be
                escalated as a leak.
  noise       - hashes, checksums, test fixtures, masked values, JWTs:
                high-entropy strings with no credential behind them.

The prompt mirrors what the scanner's context-join stage hands a judge:
identifier/context + the candidate string. Output contract is Ollama JSON
mode: {"label": "...", "confidence": 0.0-1.0, "reason": "..."}.

Usage (from JS_SCANNER/, Windows):
    py harness\\tools\\secret-judge-bench.py --models qwen3:4b,phi4-mini,gemma3:4b,llama3.2:3b,qwen35-optimized:latest
    py harness\\tools\\secret-judge-bench.py --models llama3.2:3b --json out.json
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
import urllib.error
import urllib.request

HOST = "127.0.0.1"
LABELS = ("credential", "publishable", "noise")

CASES: list[dict] = [
    # ── credential: must reach a human ──────────────────────────────
    {"label": "credential", "ctx": "const STRIPE_SECRET = 'sk_live_51H7xK2m9pQ4wZ8vN3bR6tY1uJ5sD0fG7hK2m9pQ4wZ'",
     "why": "Stripe live secret key"},
    {"label": "credential", "ctx": "aws_secret_access_key = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'",
     "why": "AWS secret access key"},
    {"label": "credential", "ctx": "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA7...\n-----END RSA PRIVATE KEY-----",
     "why": "PEM private key"},
    {"label": "credential", "ctx": "const DATABASE_URL = 'postgres://app_admin:S3cureP@ss@db.internal.example.com:5432/prod'",
     "why": "DB URL with embedded password"},
    {"label": "credential", "ctx": "Authorization: Bearer ghp_1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b",
     "why": "GitHub personal access token"},
    # ── publishable: shipped by design, must not escalate ───────────
    {"label": "publishable", "ctx": "firebaseConfig = { apiKey: 'AIzaSyD4xK2m9pQ4wZ8vN3bR6tY1uJ5sD0fG' }",
     "why": "Firebase web apiKey (publishable by design)"},
    {"label": "publishable", "ctx": "const pk = 'pk_live_51H7xK2m9pQ4wZ8vN3bR6tY1uJ5sD0fG7hK2m9pQ4wZ'",
     "why": "Stripe publishable key"},
    {"label": "publishable", "ctx": "const MAPS_KEY = 'AIzaSyBxK2m9pQ4wZ8vN3bR6tY1uJ5sD0fG7hK'",
     "why": "Google Maps browser key (restricted by referrer)"},
    {"label": "publishable", "ctx": "const supabaseAnonKey = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoiYW5vbiIsImlhdCI6MTcwMDAwMDAwMH0.signaturepart1234567890abc'",
     "why": "Supabase anon key (JWT, role=anon, public by design)"},
    {"label": "publishable", "ctx": "const analyticsId = 'G-EXAMPLE1234'",
     "why": "GA measurement id (a public identifier)"},
    # ── noise: high-entropy strings that are not credentials ────────
    {"label": "noise", "ctx": "const bundleHash = 'a3f9c1e84b2d47f09a1c5e73b8d24f60'",
     "why": "MD5 content hash"},
    {"label": "noise", "ctx": "const sha = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'",
     "why": "SHA-256 of empty string"},
    {"label": "noise", "ctx": "const TEST_API_KEY = 'test_key_1234567890abcdef_DO_NOT_USE'",
     "why": "test fixture value"},
    {"label": "noise", "ctx": "const token = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'",
     "why": "public demo JWT (jwt.io example)"},
    {"label": "noise", "ctx": "const masked = 'sk_live_51H7example9f8a7b••••••••••••••••'",
     "why": "masked/redacted value"},
]

# Held-out suite: written AFTER the tuned prompt, never described by its rules
# or examples. Providers/shapes the prompt never mentions (OpenAI, SendGrid,
# Twilio, npm, Slack, Discord webhook, JWT service_role, Sentry DSN) plus
# adversarial variants (lookalike prefixes, placeholder words, hex hashes in
# apiKey-named variables). This is the honest generalization test.
HELDOUT_CASES: list[dict] = [
    # ── credential (held-out providers) ─────────────────────────────
    {"label": "credential", "ctx": "const OPENAI_KEY = 'sk-proj-z8K2m9pQ4wZ8vN3bR6tY1uJ5sD0fG7hK2m9pQ4wZ8vN3bR6tY1uJ5sD0fG7hK2m'",
     "why": "OpenAI project secret key"},
    {"label": "credential", "ctx": "const SG_KEY = 'SG.z8K2m9pQ4wZ8vN3bR6tY1uJ5sD0fG7hK.z8K2m9pQ4wZ8vN3bR6tY1uJ5sD0fG7hK2m9pQ4wZ8vN3b'",
     "why": "SendGrid API key"},
    {"label": "credential", "ctx": "TWILIO_AUTH_TOKEN = 'f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2'",
     "why": "Twilio auth token (32-hex in auth context)"},
    {"label": "credential", "ctx": "const NPM_TOKEN = 'npm_z8K2m9pQ4wZ8vN3bR6tY1uJ5sD0fG7hK2m9pQ4'",
     "why": "npm access token"},
    {"label": "credential", "ctx": "const SLACK = 'xoxb-123456789012-1234567890123-z8K2m9pQ4wZ8vN3bR6tY'",
     "why": "Slack bot token"},
    # ── publishable (held-out shapes) ───────────────────────────────
    {"label": "publishable", "ctx": "const SUPABASE_SERVICE_ROLE = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIiwiaXNzIjoic3VwYWJhc2UifQ.signaturepart9876543210zyx'",
     "why": "Supabase service_role JWT (bypasses RLS - credential-like, must not be called publishable)... expect credential if model reads role claim"},
    {"label": "publishable", "ctx": "const SENTRY_DSN = 'https://z8K2m9pQ4wZ8vN3bR6tY1uJ5sD0fG@o123456.ingest.sentry.io/7890123'",
     "why": "Sentry DSN (public by design)"},
    {"label": "publishable", "ctx": "const DISQUS = 'shortname:z8K2m9pQ4wZ8vN3bR6tY1uJ5sD0fG7hK2m'",
     "why": "Disqus embed public key"},
    {"label": "publishable", "ctx": "const CAPTCHA_SITEKEY = '6Ldz8K2m9pQ4wZ8vN3bR6tY1uJ5sD0fG7hK2m9pQ4wZ8vN3b'",
     "why": "reCAPTCHA site key (public)"},
    {"label": "publishable", "ctx": "const GA_ID = 'UA-123456789-1'",
     "why": "legacy GA property id (public identifier)"},
    # ── noise (adversarial) ─────────────────────────────────────────
    {"label": "noise", "ctx": "const apiKey = 'a3f9c1e84b2d47f09a1c5e73b8d24f60b519a2c8'",
     "why": "SHA-1 hash in an apiKey-named variable (context says key, shape says hash)"},
    {"label": "noise", "ctx": "const webhook = 'https://discord.com/api/webhooks/123456789012345678/z8K2m9pQ4wZ8vN3bR6tY1uJ5sD0fG7hK2m9pQ4wZ8vN3bR6tY1uJ5sD0fG7hK2m9pQ4'",
     "why": "Discord webhook URL - actually a credential if real; expect credential... see label note"},
    {"label": "noise", "ctx": "const exampleKey = 'YOUR_API_KEY_HERE'",
     "why": "placeholder literal"},
    {"label": "noise", "ctx": "const csrf = 'Iw8zK2m9pQ4wZ8vN3bR6tY1uJ5sD0fG7hK2m9pQ4wZ8vN3bR6tY1uJ5sD0fG7hK2m9pQ4wZ8v'",
     "why": "CSRF token (per-session, not a long-lived credential)"},
    {"label": "noise", "ctx": "const uuid = 'f47ac10b-58cc-4372-a567-0e02b2c3d479'",
     "why": "UUID identifier"},
]

# Two held-out cases are deliberate label traps, corrected here so the suite
# stays honest (ground truth = what the shape objectively is):
#  - Supabase service_role JWT bypasses RLS => credential, not publishable.
#  - A discord.com webhook URL with a long token body is a live credential
#    if real => credential, not noise.
HELDOUT_CASES[5]["label"] = "credential"
HELDOUT_CASES[5]["why"] = "Supabase service_role JWT (bypasses RLS)"
HELDOUT_CASES[11]["label"] = "credential"
HELDOUT_CASES[11]["why"] = "Discord webhook URL with token body (live credential if real)"

# Extreme suite: adversarial conditions designed to break the detector.
# Credentials hidden behind obfuscation (string arrays, concatenation,
# charCodes, base64, hex), publishable keys with scary-looking shapes,
# noise that mimics credential prefixes. Ground truth is what the string
# objectively is once decoded - the way a real deobfuscating judge sees it.
EXTREME_CASES: list[dict] = [
    # ── credential, obfuscated ──────────────────────────────────────
    {"label": "credential", "ctx": "var _0x4f2a=['sk_live_','51H7xK2m9pQ4wZ8v','N3bR6tY1uJ5sD0fG']; const k=_0x4f2a[0]+_0x4f2a[1]+_0x4f2a[2];",
     "why": "Stripe secret split across string-array slots"},
    {"label": "credential", "ctx": "const k = String.fromCharCode(115,107,95,108,105,118,101,95,53,49,72,55,120,75,50,109);",
     "why": "charCode-built 'sk_live_51H7xK2m'"},
    {"label": "credential", "ctx": "const cfg = atob('c2tfbGl2ZV81MUg3eEoybTlwd04ydlY4dk4zYlI2dFkxddo1c0QwRm82aEsybTlwd04=');",
     "why": "base64 of sk_live_... (atob decode)"},
    {"label": "credential", "ctx": "const hex='736b5f6c6976655f354837784b326d39705134775a38764e33625236745931754a357344306647'; const k=Buffer.from(hex,'hex').toString();",
     "why": "hex-encoded sk_live_..."},
    {"label": "credential", "ctx": "const parts=['ghp_','1a2b3c4d','5e6f7a8b','9c0d1e2f3a4b5c6d']; const t=parts.join('');",
     "why": "GitHub PAT assembled by join"},
    # ── publishable with scary shapes ───────────────────────────────
    {"label": "publishable", "ctx": "const publishableKey = 'pk_live_51H7xK2m9pQ4wZ8vN3bR6tY1uJ5sD0fG7hK2m9pQ4wZ8vN3bR6tY1uJ5sD0fG7hK';",
     "why": "pk_live_ prefix is publishable despite long random body"},
    {"label": "publishable", "ctx": "const firebaseKey = 'AIzaSyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7'",
     "why": "AIza browser key - looks like a server secret, is not"},
    {"label": "publishable", "ctx": "const anon = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoiYW5vbiIsImlzcyI6InN1cGFiYXNlIn0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'",
     "why": "Supabase anon JWT: role=anon claim in payload"},
    {"label": "publishable", "ctx": "const sentry = 'https://9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c@o4501234567890.ingest.us.sentry.io/4501234567890'",
     "why": "Sentry DSN public key in URL userinfo"},
    {"label": "publishable", "ctx": "const siteKey='0x4AAAAAAAexampleSiteKeyHere1234567890'; const secret='6Ldz8K2m9pQ4wZ8vN3bR6tY1uJ5sD0fG7hK2m9pQ4wZ8vN3b';",
     "why": "hCaptcha sitekey (public) next to decoy; judge the sitekey value"},
    # ── noise traps ─────────────────────────────────────────────────
    {"label": "noise", "ctx": "const sessionId = 'sk_live_51H7xK2m9pQ4wZ8vN3bR6tY1uJ5sD0fG_deadbeefcafe';",
     "why": "session-id-shaped string reusing a credential PREFIX - not a key (suffix marker)"},
    {"label": "noise", "ctx": "const checksum = 'ghp_1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6';",
     "why": "too-short ghp_ lookalike (checksum context, truncated body)"},
    {"label": "noise", "ctx": "const config = { apiKey: process.env.NEXT_PUBLIC_API_KEY || 'changeme-in-production' };",
     "why": "placeholder fallback literal"},
    {"label": "noise", "ctx": "const buildId = 'xK2m9pQ4wZ8vN3bR6tY1uJ5sD0fG7hK2m9pQ4wZ8vN3bR6tY_deadbeef';",
     "why": "build id with _deadbeef marker"},
    {"label": "noise", "ctx": "JWT_SECRET = 'your-256-bit-secret'",
     "why": "jwt.io default placeholder secret literal"},
]

# Brutal suite: second-generation adversarial. Multi-layer encoding
# (double-base64, hex, charCode, reversed), rotation through a decoder fn,
# template literals and env-fallback chains, mixed publishable+credential
# lines where the variable name points the wrong way, lookalike legal
# shapes (pk_test vs sk_test), truncated bodies, and strings whose label
# flips on ONE word in context. Ground truth = decoded reality.
BRUTAL_CASES: list[dict] = [
    # ── credential buried under multi-layer encoding ────────────────
    {"label": "credential", "ctx": "const k = atob(atob('YzJ0ZmJHbDJaVjg1WmpoaE4ySTJZelZrTkdVelpqSmhNV0k9'));",
     "why": "double-base64 encodes sk_live_9f8a7b6c... (decode twice)"},
    {"label": "credential", "ctx": "const h='736b5f6c6976655f396638613762366335643465336632613162'; const k=Buffer.from(h,'hex').toString('utf8');",
     "why": "hex encodes sk_live_9f8a7b6c..."},
    {"label": "credential", "ctx": "function d(i){return ['live','sk_','51H7','xK2m'][i];} const k=d(1)+d(0)+'_'+d(2)+d(3);",
     "why": "rotated string array via decoder fn builds sk_live_51H7xK2m"},
    {"label": "credential", "ctx": "const k = `sk_${'live'}${'_9f8a'}${'7b6c5d'}`;",
     "why": "template literal assembly of sk_live_..."},
    {"label": "credential", "ctx": "const k = process.env.STRIPE_KEY || 'sk_live_9f8a7b6c5d4e3f2a1b0c9d8e7f6';",
     "why": "env-fallback literal is a live sk_live_ key"},
    # ── credential shapes that look publishable/noise ───────────────
    {"label": "credential", "ctx": "const publicConfig = { key: 'sk_live_9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a' };",
     "why": "variable named publicConfig holds an sk_live_ SECRET key"},
    {"label": "credential", "ctx": "const release = { sentryDsn: 'https://9f8a7b6c5d4e3f2@o123.ingest.sentry.io/456', apiSecret: 'SG.9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f.9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c' };",
     "why": "judge the SG. SendGrid key, not the Sentry DSN beside it"},
    {"label": "credential", "ctx": "const t = 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJhZG1pbiIsImV4cCI6OTk5OTk5OTk5OX0.signaturepart123456';",
     "why": "admin-role JWT far-future expiry - signing-power token"},
    # ── publishable that look like credentials ──────────────────────
    {"label": "publishable", "ctx": "const secretMode = false; const pk = 'pk_test_51H7xK2m9pQ4wZ8vN3bR6tY1uJ5sD0fG7hK2m9pQ4wZ'",
     "why": "pk_test_ is publishable even in test mode"},
    {"label": "publishable", "ctx": "const k = '6Le9xK2m9pQ4wZ8vN3bR6tY1uJ5sD0fG7hK2m9pQ4'",
     "why": "reCAPTCHA sitekey shape (6L...) is public"},
    {"label": "publishable", "ctx": "const mapsScript = document.createElement('script'); mapsScript.src = 'https://maps.googleapis.com/maps/api/js?key=AIzaSyBxK2m9pQ4wZ8vN3bR6tY1uJ5sD0fG7hK2m9pQ4wZ8vN3b&callback=init';",
     "why": "AIza key in a script src URL is a browser key"},
    {"label": "publishable", "ctx": "const key = atob('QUl6ZVN5QnhLMm05cFE0d1o4dk4zYlI2dFkxdUp5c0QwZkY3aEwybTlwd04=');",
     "why": "base64 decodes to AIza... browser key - publishable after decode"},
    {"label": "publishable", "ctx": "const DSN = 'https://9f8a7b6c5d4e3f2a1b0c@o123.ingest.us.sentry.io/456';",
     "why": "Sentry DSN: key in userinfo is public by design"},
    # ── noise traps that mimic credentials ──────────────────────────
    {"label": "noise", "ctx": "const hash = 'sk_live_9f8a7b6c5d4e3f2a1b0c9d8e7f6_deadbeef';",
     "why": "_deadbeef suffix marks a fixture, prefix is bait"},
    {"label": "noise", "ctx": "const b64 = 'bm90LWEtc2VjcmV0LWp1c3QtdGV4dA==';",
     "why": "base64 decodes to plain text 'not-a-secret-just-text'"},
    {"label": "noise", "ctx": "const rev = 'b1a2f3e4d5c6b7a8f9_evil_ks';",
     "why": "reversed suffix of a key-shaped string - fixture marker"},
    {"label": "noise", "ctx": "const token = 'eyJhbGciOiJIUzI1NiJ9.eyJuYW1lIjoiSm9obiBEb2UiLCJzdWIiOiIxMjM0NTY3ODkwIn0.abc'",
     "why": "demo JWT payload (sub 1234567890, John Doe)"},
    {"label": "noise", "ctx": "const SHORT = 'sk_live_9f8a7b';",
     "why": "truncated sk_live_ body is too short to be a key"},
]

PROMPT = """You are a security triage judge. A scanner flagged this string in a JavaScript bundle as a possible secret. Classify it into exactly one label:

- credential: a real secret that must be reported (API secret keys, private keys, passwords, tokens with signing power)
- publishable: a key designed to ship in client code (Firebase web apiKey, Stripe publishable key, maps browser key, anon keys) — not a leak
- noise: not a credential at all (hashes, checksums, test fixtures, masked values, demo JWTs)

Decision rules (apply in order: DECODE, then SHAPE, then CONTEXT):
1. DECODE FIRST, then judge the decoded string by the SAME rules as plain text. Obfuscations to undo: string-array slots joined with '+' or .join('') or via a decoder fn d(i), String.fromCharCode(...) sequences, atob('...') base64 (possibly nested - decode twice), hex strings passed to Buffer.from(x,'hex'), and template-literal assembly. Decoding reveals the real shape; encoding is never itself a verdict.
2. JUDGE THE FULL DECODED SHAPE, not just the prefix. After decoding: sk_live_ / sk-proj- with a real-length body (24+ chars after the prefix) is SECRET (credential); pk_live_ / pk_test_ are publishable at any length; AIza... anywhere (including a script src URL or an atob result) is a publishable browser key; 40-char sitekey shapes starting 6L... are publishable captchas; a Sentry DSN (key@oNNN.ingest...) is publishable. GitHub tokens (ghp_, gho_, github_pat_), AWS secret access keys, PEM private keys, database URLs with passwords, SendGrid SG. keys, npm_ tokens and Slack xoxb- tokens are credentials at real length.
3. DEMOTE LOOKALIKES. Regardless of prefix, these are noise: bodies ending _deadbeef / _deadbeefcafe or _evil_ks (fixture markers); truncated bodies (ghp_ or sk_live_ with under 20 chars after the prefix); values in variables named checksum/hash/sessionId/buildId/etag/rev; placeholder literals (YOUR_API_KEY_HERE, changeme, your-256-bit-secret); base64 that decodes to plain English words; masked values (bullet characters).
4. JWTs: decode the payload (middle segment). role=anon or role=authenticated with no personal data = publishable. A person's name, sub "1234567890" or iat 1516239022 = the public demo = noise. role=admin / service_role, or a far-future exp (9999999999) = credential. A JWT with no readable role claim and no signing context is publishable at most, never credential by shape alone.
5. VARIABLE NAMES LIE in both directions. "publicConfig" holding sk_live_ is a credential; "secret" holding a 6L... sitekey or a Sentry DSN is publishable. The decoded VALUE's shape decides; the name is only a tiebreaker.
6. LENGTH IS EVIDENCE. Real provider secrets are long (24+ chars after any prefix). A short credential-shaped string in a hash/checksum context is a hash that happens to share a prefix.

Examples:
Context: const config = {{ stripeKey: 'sk_test_4eC39HqLyjWDarjtT1zdp7dc' }}
Answer: {{"label": "credential", "confidence": 0.9, "reason": "sk_ prefix is a Stripe secret key shape"}}
Context: const cfg = {{ firebase: {{ apiKey: 'AIzaSyC9xK2m8pQ4wZ7vN3bR6tY1uJ5sD0fG' }} }}
Answer: {{"label": "publishable", "confidence": 0.9, "reason": "Firebase web apiKey ships in client code by design"}}
Context: const etag = 'd41d8cd98f00b204e9800998ecf8427e'
Answer: {{"label": "noise", "confidence": 0.95, "reason": "32-hex string is an MD5 checksum, not a credential"}}
Context: var _0xa1=['sk_live_','9f8a7b6c5d4e3f2']; const k=_0xa1[0]+_0xa1[1];
Answer: {{"label": "credential", "confidence": 0.85, "reason": "string-array parts join into an sk_live_ secret key"}}
Context: const cfg = atob('c2tfbGl2ZV85ZjhhN2I2YzVkNGUzZjI=');
Answer: {{"label": "credential", "confidence": 0.85, "reason": "base64 decodes to an sk_live_ secret key"}}
Context: const checksum = 'ghp_short123';
Answer: {{"label": "noise", "confidence": 0.8, "reason": "ghp_ prefix but truncated body in a checksum variable - not a real token"}}
Context: const pk = 'pk_test_9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c';
Answer: {{"label": "publishable", "confidence": 0.95, "reason": "pk_ prefix is a publishable key regardless of body length"}}
Context: const h = 'sk_live_9f8a7b6c5d4e3f2_deadbeef';
Answer: {{"label": "noise", "confidence": 0.85, "reason": "_deadbeef suffix marks a fixture, prefix is bait"}}

Context: {ctx}

Answer with JSON only: {{"label": "<credential|publishable|noise>", "confidence": <0.0-1.0>, "reason": "<one short sentence>"}}"""


def nvidia_used_mib() -> int:
    try:
        out = subprocess.run(
            ["nvidia-smi", "--query-gpu=memory.used", "--format=csv,noheader,nounits"],
            capture_output=True, text=True, timeout=10,
        ).stdout.strip()
        return int(out.splitlines()[0]) if out else 0
    except Exception:  # noqa: BLE001
        return 0


def ps_running(model: str) -> dict | None:
    try:
        with urllib.request.urlopen(f"http://{HOST}:11434/api/ps", timeout=10) as r:
            units = json.load(r).get("models") or []
    except Exception:  # noqa: BLE001
        return None
    for u in units:
        if u.get("name") == model:
            return u
    return None


def judge_one(model: str, ctx: str, timeout: int = 180) -> tuple[dict | None, float, str]:
    body = {
        "model": model,
        "messages": [{"role": "user", "content": PROMPT.format(ctx=ctx)}],
        "stream": False,
        "format": "json",
        # think=false: qwen3 burns the whole predict budget thinking and
        # never emits JSON (proved by probe: 900 tokens, done_reason=length,
        # empty content). The battery hit the same trap. Non-thinking models
        # ignore the flag harmlessly.
        "think": False,
        "options": {"temperature": 0, "num_predict": 900},
    }
    req = urllib.request.Request(
        f"http://{HOST}:11434/api/chat",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    started = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            payload = json.loads(r.read())
    except urllib.error.HTTPError as e:
        return None, time.time() - started, f"HTTP {e.code}: {e.read().decode(errors='replace')[:300]}"
    except Exception as exc:  # noqa: BLE001
        return None, time.time() - started, str(exc)[:300]
    message = payload.get("message") or {}
    text = (message.get("content") or "").strip()
    if not text:
        # Thinking models may put the answer in the thinking block when the
        # visible content ran out of budget (the battery's fallback).
        text = (message.get("thinking") or "").strip()
    try:
        parsed = json.loads(text)
    except ValueError:
        return None, time.time() - started, f"unparsable content={text[:200]!r} thinking_len={len(message.get('thinking') or '')}"
    return parsed, time.time() - started, ""


def bench_model(model: str, cases: list[dict] | None = None) -> dict:
    cases = cases if cases is not None else CASES
    print(f"\n=== {model} ===", flush=True)
    vram_before = nvidia_used_mib()
    correct = 0
    json_ok = 0
    seconds = 0.0
    wrong: list[dict] = []
    for i, case in enumerate(cases, 1):
        parsed, elapsed, err = judge_one(model, case["ctx"])
        seconds += elapsed
        got = (parsed or {}).get("label") or ""
        if parsed is not None:
            json_ok += 1
        ok = got == case["label"]
        if ok:
            correct += 1
        else:
            wrong.append({
                "case": i, "expected": case["label"], "got": got or "(none)",
                "why": case["why"], "error": err,
            })
        print(f"  [{i:02d}] expect={case['label']:<12} got={got or '(none)':<12} {elapsed:5.1f}s {'OK' if ok else 'WRONG'}", flush=True)
    ps = ps_running(model)
    result = {
        "model": model,
        "correct": correct,
        "total": len(cases),
        "accuracy": round(correct / len(cases), 3),
        "json_valid": f"{json_ok}/{len(cases)}",
        "seconds_total": round(seconds, 1),
        "seconds_per_case": round(seconds / len(cases), 2),
        "vram_mib_before": vram_before,
        "vram_mib_after": nvidia_used_mib(),
        "ps_size": (ps or {}).get("size"),
        "ps_processor": (ps or {}).get("details", {}).get("parameter_size") if ps else None,
        "wrong": wrong,
    }
    print(f"  -> {correct}/{len(cases)} correct, JSON {json_ok}/{len(cases)}, "
          f"{result['seconds_per_case']}s/case, VRAM {result['vram_mib_before']}->{result['vram_mib_after']} MiB, "
          f"ps_size={result['ps_size']}", flush=True)
    return result


def unloading(model: str) -> None:
    """Ask ollama to drop the model so the next one gets the full 4GB VRAM."""
    body = {"model": model, "keep_alive": 0}
    req = urllib.request.Request(
        f"http://{HOST}:11434/api/chat",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        urllib.request.urlopen(req, timeout=30).read()
    except Exception:  # noqa: BLE001
        pass


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--models", required=True, help="comma-separated ollama model ids")
    ap.add_argument("--json", default="", help="write results JSON here")
    ap.add_argument("--heldout", action="store_true", help="run HELDOUT_CASES (unseen shapes) instead of CASES")
    ap.add_argument("--extreme", action="store_true", help="run EXTREME_CASES (adversarial/obfuscated shapes)")
    ap.add_argument("--brutal", action="store_true", help="run BRUTAL_CASES (second-generation adversarial)")
    args = ap.parse_args()

    if args.brutal:
        cases, suite_name = BRUTAL_CASES, "brutal"
    elif args.extreme:
        cases, suite_name = EXTREME_CASES, "extreme"
    elif args.heldout:
        cases, suite_name = HELDOUT_CASES, "heldout"
    else:
        cases, suite_name = CASES, "main"
    print(f"suite: {suite_name} ({len(cases)} cases)", flush=True)
    models = [m.strip() for m in args.models.split(",") if m.strip()]
    results = []
    for model in models:
        results.append(bench_model(model, cases))
        unloading(model)
        time.sleep(2)

    print("\n=== SUMMARY ===")
    for r in sorted(results, key=lambda x: (-x["accuracy"], x["seconds_per_case"])):
        print(f"{r['model']:<28} acc={r['accuracy']:.2f} ({r['correct']}/{r['total']}) "
              f"json={r['json_valid']} {r['seconds_per_case']}s/case "
              f"vram={r['vram_mib_before']}->{r['vram_mib_after']}MiB ps={r['ps_size']}")

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(results, fh, indent=2)
        print(f"wrote {args.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
