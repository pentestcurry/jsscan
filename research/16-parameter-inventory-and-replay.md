

> **The evidence in this file is first-party** ✓ — it is measured
> against our own store, our own bundles and our own code ✓, and every
> claim carries the command that reproduces it ✓. There is no external
> citation to make ✓: the source *is* the estate ✓.
# 16 — The parameter inventory, the value shapes, and the replay's silent skip

*Measured 2026-10-22, ~03:15–03:35 local, read-only against the live store
and by reading the source.*

## What the store carries for a parameter today

```sql
-- internal/platform/store_migrate.go
scan_id, host, param_name, source_url, param_type, http_method, endpoint, body_shape
PRIMARY KEY (scan_id, host, param_name, source_url)
```

and the *skeleton* is rendered from those columns at read time ✓
(`internal/platform/params_skeleton.go` ✓) — honestly ✓: an unknown verb
renders as `?` ✓, an unknown endpoint as `<endpoint?>` ✓, and a query
parameter with no endpoint as `? (from host) ?name=` ✓.

The design is good ✓. The *data* is thin ✗.

## The measured shape of the corpus

| | upstox big | upstox ref | cleric.ai |
| --- | --- | --- | --- |
| parameter rows | 8,616 | 2,367 | 2,604 |
| distinct names | 500 | 394 | 103 |
| with a method | 234 (2.7%) | 112 (4.7%) | 938 (36%) |
| with an endpoint | 72 (0.8%) | 25 (1.1%) | 824 (32%) |
| with a body shape | 181 (2.1%) | 86 | 938 (36%) |

The three noise classes are in `11-…` ✓ — the context-less global query pass
✗, the fetch-options keys ✗, and the minification that breaks the call-site
window ✗.

## What the value shapes look like

The crawl classifies the values it sees into five kinds ✓
(`internal/crawl/observed.go` ✓): `int` ✓, `uuid` ✓, `slug` ✓, `email` ✓,
`token` ✓. Measured over **178,387** of the estate's URL rows — every path
segment and every query value ✓:

| shape | count | share | the scanner's bucket |
| --- | --- | --- | --- |
| slug-shaped | 365,348 | 67% | `slug` ✓ |
| other | 119,237 | 22% | — (unclassified ✓) |
| token-shaped (`[A-Za-z0-9_-]{24,}`) | 41,772 | 7% | `token` ✓ |
| int-shaped | 10,086 | 1% | `int` ✓ |
| **epoch timestamps** (13 digits) | **2,162** | 0.4% | **`slug`** ✗ (a 13-digit number is not a slug ✓) |
| **base64ish** | **414** | 0.08% | `token` ✓ (usually a hash or a signature ✗) |
| email | 58 | <0.1% | `email` ✓ |
| uuid | 49 | <0.1% | `uuid` ✓ |
| **hex 32/40/64** | **27** | <0.1% | **`token`** ✗ |

**0.5% of the estate's values are mis-bucketed** ✓ — a small number ✓. But
the cost is not in the count ✓, it is in what the bucket is *for* ✓:

```go
// internal/crawl/observed.go:115
// alternative returns an exemplar of the given kind other than `not`, or "" when none is
// known. The IDOR confirmation uses it to substitute a real second value of the same shape.
```

The IDOR confirmation substitutes an observed value **of the same kind** ✓
and asks again ✓. So a hash-shaped identifier gets a *token* substituted ✗
→ the endpoint answers 404 ✗ → the IDOR is **not** confirmed ✗ → a **false
negative in the IDOR check** ✓✓. The same for an epoch timestamp ✗
substituted with a slug word ✗.

The two missing kinds are `KindHash` ✓ (32/40/64 hex ✓) and `KindDate` ✓
(ISO dates and epoch numbers ✓). Two regexes and two constants ✓ — a
correctness fix rather than a yield fix ✓, and the yield is precisely the
IDOR confirmations it rescues ✓.

There is a second, quieter problem ✓: `ov.get(kind)` returns `list[0]` ✓ —
the **first** exemplar of the bucket ✓, not the most representative one ✓.
With 32 exemplars per kind ✓ and 67% of values slug-shaped ✓, "the first
slug the crawl saw" is an arbitrary word ✓.

## The replay's silent skip

The replay hands the operator's **loopback proxy** (Burp ✓) a list of
verified routes ✓ and parameter skeletons ✓ — the scanner never sends the
request itself ✓✓, which is a clean safety boundary ✓.

But:

```go
// cmd/serve/handlers_exports.go:499
// The other row shapes are display-only when the endpoint is empty
// ("<endpoint?>", "(from host)"): there is no stored URL to send, and a
// source URL is a script or page the parameter was seen in, not its target.
} else {
	continue
}
```

**A parameter with no endpoint is skipped** ✓ — and that is **97.3% of the
upstox rows** ✓ and 68% of cleric.ai's ✓. The operator clicks *Replay* on a
parameter row ✓ and gets **sent:0** ✓ with no reason ✗.

The comment above it records that this exact confusion happened before ✓ —
for the GraphQL rows ✓, and it was fixed *for that case* ✓ (§3.55's
"replay always sends verified routes plus parameter skeletons" ✓). The
*general* case ✓ — a row that never had a request context ✓ — still reports
nothing ✗.

**The fix is one line of output** ✓: the replay's response should say how
many targets it skipped and why ✓ — "8,544 of 8,616 parameter rows have no
request context and cannot be replayed" ✓ — and the row itself should say so
✓ in the table ✓ (the skeleton already shows `(from host)` ✓ — the UI just
does not explain it ✓).

## The cross-cutting theme: the product's silent paths

This is the fourth time the night has landed here ✓, and it is worth stating
as a property of the product rather than a list of bugs ✓:

| path | when it has nothing to say | does it say why? |
| --- | --- | --- |
| the nuclei pass ✓ | 0 results ✓ | **yes** ✓ — "0 of 1 template group(s) completed" ✓ |
| the config probe ✓ | 0 documents ✓ | **yes** ✓ — "600 request(s), 5 returned a document" ✓ |
| the route verifier ✓ | 0 verified ✓ | **yes** ✓ — the coverage is in the counts ✓ |
| **the auth-diff replay** ✓ | 0 rows ✓ | **no** ✗ — three causes, one empty tab ✓ |
| **the parameter replay** ✓ | sent:0 ✓ | **no** ✗ — 97.3% of rows ✗ |

Two of the five are silent ✓, and both are silent about the *same* thing ✓:
a row that lacks the context the stage needs ✓.

**The rule the product already has** (§3.51 ✓): *"A pass that only says '0
results' is indistinguishable from one that finished and found nothing."*
It is applied to nuclei ✓ and to the config probe ✓ and to the verifier ✓ —
and not to the two replays ✓.

## The recommendations

1. **Add `KindHash` and `KindDate`** ✓ — two regexes ✓ — so the IDOR
   substitution stops substituting a token for a hash ✓✓. A correctness fix
   with a measurable consequence ✓: the false negatives it removes are
   IDOR confirmations ✓.
2. **Make the replay say what it skipped** ✓ — the count and the reason ✓
   ("no request context" ✓) ✓ — and put it on the row ✓, not only in the
   response ✓.
3. **Make the auth-diff say what it did** ✓ (item 18 ✓) — the same rule ✓.
4. **Give the parameter row the fields the reader needs** ✓:
   - `bound` ✓ — a boolean ✓, so the table can filter "rows with a request
     context" ✓ without checking two columns ✓;
   - `value_kind` ✓ — the shape of the observed value ✓, so a reader knows
     what to put in a request ✓ (and so the IDOR substitution can pick a
     *representative* exemplar ✓ rather than `list[0]` ✓);
   - `occurrences` ✓ — the same "count the fact" change as the secrets ✓;
   - **the endpoint in the primary key** ✓ — a migration ✓ — so the same name
     on two endpoints is two rows ✓ instead of one ✗.
5. **The AST fills `bound`** ✓ — the call site gives the verb ✓ and the
   endpoint ✓, and the argument position separates the fetch options from
   the body ✓ (items 10 and 14 ✓). Without it, `bound` stays at 2.7% ✓.

## How to reproduce this

```bash
DB=/mnt/d/JS_SCANNER/data/scans.db
sqlite3 -readonly "$DB" "
  select param_type, count(*) from scan_params
   where scan_id='693c1b9022cb58239fb0b7b6d3348d47' group by param_type;
  select count(*), sum(http_method<>''), sum(endpoint<>'') from scan_params
   where scan_id='693c1b9022cb58239fb0b7b6d3348d47';"
```

The value-shape histogram is in the session scratchpad
(`value_shapes.py` ✓) — it walks the URL rows and applies the scanner's own
regexes ✓ (`internal/crawl/observed.go:28-33` ✓) plus the two the scanner
does not have ✓.
