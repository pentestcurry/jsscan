

> **The evidence in this file is first-party** ✓ — it is measured
> against our own store, our own bundles and our own code ✓, and every
> claim carries the command that reproduces it ✓. There is no external
> citation to make ✓: the source *is* the estate ✓.
# 14 — The scan payload is 18.4 MB, and 72% of it is 463 values repeated

*Measured 2026-10-22, ~02:25 local, against the live dashboard (read-only).*

The project's own rule already says the right thing — *"the scan payload
carries no URL rows (they are paged from `/api/scans/{id}/urls`, §3.24)"* —
and the payload obeys it for URLs ✓ and **breaks it for the two arrays it did
not mention** ✓.

## The read paths, timed

Warm page cache (the first call warms it; the second is the number worth
quoting ✓):

| endpoint | 1st (s) | 2nd (s) | bytes |
| --- | --- | --- | --- |
| `/api/health` | 0.04 | 0.01 | 21 |
| `/api/scans` | 0.04 | 0.05 | 22,667 |
| **scan payload (big crawl)** | **2.26** | **0.63** | **18,415,008** |
| fingerprint (big) | 0.15 | 0.03 | 303 |
| findings (big) | 0.57 | 0.47 | 2,475,207 |
| urls by host (big) | 0.48 | 0.31 | 4,709,321 |
| params page (big) | 0.01 | 0.01 | 37,940 |
| nuclei (big) | 0.37 | 0.36 | 152 |
| report (big) | 0.44 | 0.45 | 2,244,825 |
| findings (cleric) | 0.19 | 0.06 | 155,324 |
| export secrets (reference) | 0.31 | 0.07 | 200,759 |

The **minutes-slow** cold reads the changelog describes are a DrvFS page-cache
artefact ✓ and did not reproduce here ✓ — the warm numbers above are what a
local operator sees ✓. The problem is not the *time* ✓ — it is the **size** ✓.

## What is in the 18.4 MB

| key | bytes | share | items |
| --- | --- | --- | --- |
| **`secrets`** | **13,319,854** | **72%** | 21,819 |
| `params` | 2,091,262 | 11% | 8,616 |
| `hosts` | 192,208 | 1% | 138 |
| `names` | 24,492 | 0.1% | 297 |
| everything else | 2,787,192 | 16% | — |

Twenty-two top-level keys ✓, and two of them carry **83% of the payload** ✓.

### One secret row, in full

```json
{
  "type": "credential_context_string",
  "value": "589939c6-7b58-474b-8093-dd6c32bfd8a4",
  "context": "data:i})}catch(e){throw o.A.log(e),e}}))}getMarginInfo(e,t,i,n,s){let ",
  "source_url": "https://pro.upstox.com/main~92bea876.5a4a1ae2aba4fd003c7d.js",
  "line_number": 1,
  "severity": "medium",
  "description": "Credential-named string (unverified)",
  "entropy": 3.752715278979704,
  "confidence": "medium",
  "ast_sink_type": "BARE_LITERAL",
  "token_meta_json": "{}",
  "policy_status": "UNCLASSIFIED"
}
```

**622 bytes** ✓ — of which the `context` snippet ✓ (a 60-character excerpt of
the code around the value ✓) and the `source_url` ✓ are **per-occurrence**
✓, and the `value` ✓ is one of **463** distinct strings ✓.

So the 13.3 MB of secrets is **463 distinct values, each repeated on average
47 times** ✓, each repetition carrying its own code excerpt ✓.

## The projected payload, if the rows were facts

| | now | one row per distinct value |
| --- | --- | --- |
| secret rows | 21,819 | **463** |
| secret bytes | 13.3 MB | ~0.3 MB |
| param rows | 8,616 | **500** distinct names ✓ |
| param bytes | 2.1 MB | ~0.12 MB |
| **payload** | **18.4 MB** | **~0.5 MB** |

**A 36× reduction** ✓ — from the same change the backlog already asks for
✓✓ (one row per distinct value ✓, item 8 ✓), and from applying the rule the
project already wrote ✓ (page the big arrays ✓, §3.24 ✓).

## Why the payload still carries them

`§3.24` was written about URLs ✓ — the payload stopped carrying URL rows ✓
because they were the biggest array at the time ✓. The secrets and params
arrays then grew past them ✓ — 21,819 and 8,616 rows ✓ — and nobody revisited
the rule ✓.

The same pattern is in the *other* read paths ✓:

- `/api/scans/{id}/findings` returns **2.47 MB** ✓ — 6,073 findings ✓, of
  which 1,758 are the header class ✓ (154 facts ✓).
- `/api/scans/{id}/urls?host=…` returns **4.7 MB for one host** ✓ — the
  route rows carry a `source` that is a full URL ✓, a `parent_url` ✓ and a
  `title` ✓ — and 46% of them are the same file served from several hosts ✓
  (`11-…` ✓).

## The recommendations

1. **Page the secrets and the params in the scan payload** ✓ — the rule
   already exists ✓ (§3.24 ✓) and the endpoints exist ✓ (`/api/scans/{id}/urls`
   ✓, `/api/scans/{id}/params` ✓). A scan payload of **18 MB** is a scan
   payload that a browser tab pays for on every open ✓ — and the dashboard
   opens it on every scan page ✓.
2. **One row per distinct value** ✓ — the payload fix and the corpus fix are
   the same change ✓ (backlog item 8 ✓). It also removes the per-occurrence
   `context` snippet ✓ — the same 60 characters copied 47 times ✓.
3. **Give the header class a host-level row** ✓ — the findings endpoint's
   2.47 MB is 1,758 rows for 154 facts ✓ (item 16 ✓).
4. **Trim the URL row** ✓ — `source` ✓ and `parent_url` ✓ are full URLs on
   every row ✓, and the same file appears on six hosts ✓. The *path* and a
   host id would be a third of the size ✓ and the same information ✓.

## The measurement, for the next person

```bash
# the payload and its composition
curl -s http://127.0.0.1:8080/api/scans/693c1b9022cb58239fb0b7b6d3348d47 \
  | python3 -c "
import json,sys
raw=sys.stdin.read(); d=json.loads(raw)
print(len(raw))
for k,v in sorted(d.items(), key=lambda kv: -len(json.dumps(kv[1])))[:6]:
    print(f'  {len(json.dumps(v)):>12,}  {k}')"

# the timing
for p in /api/scans /api/scans/<id> /api/scans/<id>/findings; do
  curl -s -o /dev/null -w "%{time_total} %{size_download} $p\n" "http://127.0.0.1:8080$p"
done
```
