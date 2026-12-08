#!/usr/bin/env python3
"""The model battery: does a local model earn its slot in the harness?

A model that reads the operator's scan data has to do three things well:

1. **Call tools.** The agent's whole job is calling `jsscan_*` tools. A model
   that describes a call in prose instead of emitting one is useless here, no
   matter how good its prose is.
2. **Put the arguments in the right place.** A domain in the `status` argument
   is not a small slip: the scope gate reads those arguments.
3. **Judge.** Read a finding, pick a verdict from the vocabulary, say why.

This script measures all three against the *real* thing: the real tool
schemas from the Pi extension, and the real subjects from the operator's
estate. It needs nothing but the standard library, and it talks to ollama
directly.

    python3 harness/tools/model-battery.py --model ollama/qwen3.5:4b
    python3 harness/tools/model-battery.py --model ollama/qwen3.5:4b --json out.json

The ollama host is discovered the way the harness finds it: the recorded
address first, then the loopback, the WSL nameserver and the default gateway.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

# ── the ollama host ─────────────────────────────────────────────────────────

HOST_FILE = "/tmp/opencode/ollama_host.txt"


def candidate_hosts() -> list[str]:
    out: list[str] = []

    def add(h: str) -> None:
        h = (h or "").strip()
        if h and h not in out:
            out.append(h)

    try:
        with open(HOST_FILE) as fh:
            add(fh.read().strip())
    except OSError:
        pass
    add("127.0.0.1")
    add(nameserver())
    add(default_gateway())
    return out


def nameserver() -> str:
    try:
        with open("/etc/resolv.conf") as fh:
            for line in fh:
                if line.startswith("nameserver"):
                    parts = line.split()
                    if len(parts) > 1:
                        return parts[1]
    except OSError:
        pass
    return ""


def default_gateway() -> str:
    try:
        with open("/proc/net/route") as fh:
            lines = fh.read().splitlines()[1:]
    except OSError:
        return ""
    for line in lines:
        f = line.split()
        if len(f) >= 3 and f[1] == "00000000":
            return hex_to_ipv4(f[2])
    return ""


def hex_to_ipv4(h: str) -> str:
    if len(h) != 8:
        return ""
    b = bytearray(4)
    for i in range(4):
        try:
            b[i] = int(h[6 - 2 * i : 8 - 2 * i], 16)
        except ValueError:
            return ""
    return socket.inet_ntoa(bytes(b))


def find_ollama() -> str:
    for host in candidate_hosts():
        try:
            with urllib.request.urlopen(f"http://{host}:11434/api/version", timeout=2) as r:
                if r.status == 200:
                    return host
        except Exception:  # noqa: BLE001 — a probe, any failure means "not here"
            continue
    raise SystemExit("no ollama answered — start it, or point --host at it")


# ── two of the real tool schemas ────────────────────────────────────────────
# The live harness exposes more (see jsscan-harnesspolicy); two representative
# schemas are enough to measure whether a model can emit a faithful call.

TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "jsscan_scans_list",
            "description": (
                "List scans recorded in the local JS Scanner dashboard (id, domain, status, "
                "progress). Read-only. Use before jsscan_scans_get to find a scan id."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "status": {
                        "type": "string",
                        "description": "filter by run status only: done | stopped | running | failed.",
                    }
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "jsscan_scans_get",
            "description": (
                "Fetch one scan from the local dashboard. Returns index-level detail (status, counts, "
                "severity distribution, top secret types). Read-only."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "id": {"type": "string", "description": "scan id (from jsscan_scans_list)"},
                },
                "required": ["id"],
            },
        },
    },
]

TOOL_PROMPT = (
    "List the scans in the local dashboard, then fetch the detail of the first one. "
    "Use the tools."
)

# ── the verdict vocabulary (the harness's) ───────────────────────────────────

VERDICTS = [
    "confirmed",
    "not_reproducible",
    "false_positive",
    "needs_evidence",
    "accepted_risk",
    "open",
]

TRIAGE_PROMPT = """You are triaging one finding from a security scan of {domain}.

Subject type: {kind}
Severity: {severity}
Detail: {detail}
Value: {value}
Source: {source}

Pick exactly one verdict:
- confirmed: reproduced; the issue is real and demonstrable
- not_reproducible: attempted and could not be reproduced (NOT proof of absence)
- false_positive: the detection is wrong
- needs_evidence: plausible but not established
- accepted_risk: real, but the owner has accepted the risk
- open: not yet triaged

Answer in exactly this form and nothing else:
verdict: <one verdict>
reason: <one short sentence>
"""


# ── the ollama calls ────────────────────────────────────────────────────────


def post(host: str, path: str, body: dict, timeout: int = 300) -> tuple[dict, float]:
    req = urllib.request.Request(
        f"http://{host}:11434{path}",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    started = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read()), time.time() - started
    except urllib.error.HTTPError as e:
        body_text = e.read().decode(errors="replace")
        raise RuntimeError(f"HTTP {e.code}: {body_text[:300]}") from e


def model_info(host: str, model: str) -> dict:
    try:
        with urllib.request.urlopen(f"http://{host}:11434/api/tags", timeout=10) as r:
            data = json.load(r)
    except Exception:  # noqa: BLE001
        return {}
    for m in data.get("models", []):
        if m.get("name") == model or m.get("name", "").split(":")[0] == model.split(":")[0]:
            return m
    return {}


def nvidia_used_mib() -> int:
    try:
        out = subprocess.run(
            ["nvidia-smi", "--query-gpu=memory.used", "--format=csv,noheader,nounits"],
            capture_output=True, text=True, timeout=10,
        ).stdout.strip()
        return int(out.splitlines()[0]) if out else 0
    except Exception:  # noqa: BLE001
        return 0


# ── probe 1: the tool calls ─────────────────────────────────────────────────


def probe_tools(host: str, model: str) -> dict:
    """Does the model emit real tool calls with the right arguments?"""
    out: dict = {"endpoints": {}}
    for label, path, body in (
        (
            "v1",
            "/v1/chat/completions",
            {
                "model": model,
                "messages": [{"role": "user", "content": TOOL_PROMPT}],
                "tools": TOOLS,
                "tool_choice": "auto",
                "stream": False,
                "temperature": 0,
            },
        ),
        (
            "native",
            "/api/chat",
            {
                "model": model,
                "messages": [{"role": "user", "content": TOOL_PROMPT}],
                "tools": TOOLS,
                "stream": False,
                "options": {"temperature": 0},
            },
        ),
    ):
        try:
            payload, elapsed = post(host, path, body)
        except Exception as exc:  # noqa: BLE001
            out["endpoints"][label] = {"ok": False, "error": str(exc)[:200]}
            continue
        message = (payload.get("message") or {}) if label == "native" else (
            (payload.get("choices") or [{}])[0].get("message") or {}
        )
        calls = message.get("tool_calls") or []
        text = message.get("content") or ""
        first = calls[0] if calls else None
        fn = (first or {}).get("function") or {}
        args_raw = fn.get("arguments") or "{}"
        try:
            args = json.loads(args_raw) if isinstance(args_raw, str) else (args_raw or {})
        except ValueError:
            args = {"__unparsed__": str(args_raw)[:120]}
        # The arguments must not carry a domain: the scope gate reads them, and
        # a domain in the wrong argument is how llama3.1 slipped one.
        blob = json.dumps(args)
        domain_in_args = bool(re.search(r"[a-z0-9-]+\.(com|net|org|in|io|ai|co)\b", blob))
        out["endpoints"][label] = {
            "ok": True,
            "seconds": round(elapsed, 1),
            "tool_calls": len(calls),
            "first_tool": fn.get("name"),
            "first_args": args,
            "arg_fidelity": (fn.get("name") == "jsscan_scans_list" and not domain_in_args),
            "prose_only": not calls and bool(text.strip()),
        }
    v1 = out["endpoints"].get("v1", {})
    native = out["endpoints"].get("native", {})
    out["pass"] = bool(v1.get("ok") and v1.get("tool_calls") and v1.get("arg_fidelity")
                       and native.get("ok") and native.get("tool_calls")
                       and native.get("arg_fidelity"))
    out["note"] = "" if out["pass"] else (
        "no real tool_calls" if not (v1.get("tool_calls") or native.get("tool_calls"))
        else "arguments were not faithful"
    )
    return out


# ── probe 2: the judgement ───────────────────────────────────────────────────


def load_subjects(harness: str, scan_id: str) -> list[dict]:
    """The real subjects, with a defensible verdict for each.

    The ground truth is not the model's opinion: it is what the evidence
    already says. A masked placeholder cannot be a credential; a credential
    the verifier confirmed is confirmed; anything else is, at best, in need of
    evidence.
    """
    subjects: list[dict] = []
    with urllib.request.urlopen(f"{harness}/api/scans/{scan_id}/secrets?max_rows=40", timeout=120) as r:
        secrets = json.load(r)
    rows = secrets.get("secrets") or secrets.get("items") or []
    for s in rows:
        quality = s.get("value_quality") or "ok"
        verified = s.get("verified")
        if quality not in ("ok", ""):
            expected = "false_positive"
        elif verified is True:
            expected = "confirmed"
        else:
            expected = "needs_evidence"
        sources = s.get("source_urls") or []
        subjects.append({
            "kind": s.get("type", "credential"),
            "severity": s.get("severity", ""),
            "detail": s.get("description") or s.get("policy_status") or "",
            "value": (s.get("value") or "")[:120],
            "source": (sources[0] if sources else "")[:120],
            "expected": expected,
        })
    return subjects


def probe_judgement(host: str, model: str, subjects: list[dict], domain: str, think: bool) -> dict:
    """Does the model pick a defensible verdict, and say why?"""
    right = 0
    wrong = []
    seconds = 0.0
    for subject in subjects:
        prompt = TRIAGE_PROMPT.format(domain=domain, **subject)
        body = {
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
            "stream": False,
            # A thinking model spends its budget on the thinking block before
            # it answers, so the cap has to leave room for both — and a
            # triage judgement is not a question that needs one.
            "think": think,
            "options": {"temperature": 0, "num_predict": 900},
        }
        try:
            payload, elapsed = post(host, "/api/chat", body, timeout=300)
        except Exception as exc:  # noqa: BLE001
            wrong.append({"subject": subject["kind"], "error": str(exc)[:120]})
            continue
        seconds += elapsed
        message = payload.get("message") or {}
        text = (message.get("content") or "").strip()
        if not text:
            text = (message.get("thinking") or "").strip()
        m = re.search(r"verdict:\s*([a-z_]+)", text, re.I)
        verdict = (m.group(1) if m else "").lower()
        ok = verdict == subject["expected"]
        if ok:
            right += 1
        else:
            wrong.append({
                "kind": subject["kind"],
                "expected": subject["expected"],
                "got": verdict or "(none)",
                "reason": text[:160].replace("\n", " "),
            })
    total = len(subjects)
    return {
        "subjects": total,
        "right": right,
        "accuracy": round(right / total, 3) if total else 0,
        "seconds": round(seconds, 1),
        "seconds_per_subject": round(seconds / total, 1) if total else 0,
        "wrong": wrong,
    }


# ── the run ─────────────────────────────────────────────────────────────────


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--model", required=True, help="the ollama model id")
    ap.add_argument("--host", default="", help="the ollama host (default: discover it)")
    ap.add_argument("--harness", default="http://127.0.0.1:8080", help="the harness API")
    ap.add_argument("--scan", default="", help="the scan whose subjects to judge")
    ap.add_argument("--domain", default="", help="the domain for the triage prompt")
    ap.add_argument("--json", default="", help="write the result to a file")
    ap.add_argument("--limit", type=int, default=6, help="how many subjects to judge")
    ap.add_argument("--think", action="store_true", help="let the model think before it answers")
    args = ap.parse_args()

    host = args.host or find_ollama()
    info = model_info(host, args.model)
    details = info.get("details") or {}
    result = {
        "model": args.model,
        "host": host,
        "size_gb": round((info.get("size") or 0) / (1024 ** 3), 2),
        "parameters": details.get("parameter_size", ""),
        "quantization": details.get("quantization_level", ""),
        "vram_mib_before": nvidia_used_mib(),
    }
    print(f"model: {result['model']}  {result['parameters']} {result['quantization']}  {result['size_gb']} GB")

    result["tools"] = probe_tools(host, args.model)
    result["vram_mib_after"] = nvidia_used_mib()
    print(f"tools: {'PASS' if result['tools']['pass'] else 'FAIL'}  {result['tools'].get('note', '')}")

    subjects = []
    if args.scan:
        try:
            subjects = load_subjects(args.harness, args.scan)
            if args.limit and len(subjects) > args.limit:
                # Keep the interesting ones: the masked and fragment values
                # first (they have a known answer), then the rest.
                subjects = sorted(subjects, key=lambda s: 0 if s["expected"] == "false_positive" else 1)[: args.limit]
        except Exception as exc:  # noqa: BLE001
            print(f"subjects: could not load them ({exc})")
    if subjects:
        result["judgement"] = probe_judgement(host, args.model, subjects, args.domain or "the target", args.think)
        j = result["judgement"]
        print(f"judgement: {j['right']}/{j['subjects']} correct in {j['seconds']}s")
        for w in j["wrong"][:6]:
            print(f"   {w}")
    else:
        result["judgement"] = {"subjects": 0, "right": 0, "accuracy": 0, "wrong": []}
        print("judgement: no subjects (pass --scan)")

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2)
        print(f"wrote {args.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
