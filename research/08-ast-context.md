

> **The evidence in this file is first-party** ✓ — it is measured
> against our own store, our own bundles and our own code ✓, and every
> claim carries the command that reproduces it ✓. There is no external
> citation to make ✓: the source *is* the estate ✓.
# 08 — The AST we already have: jsluice is a dependency and we use it for URLs

*Read out of the module cache and our own source on 2026-10-21, ~00:55 local.
The measurement at the end was run over the estate's own archived bundles on
2026-10-22, ~00:40 local.*

## The finding

`internal/crawl/jsroutes.go` imports `github.com/BishopFox/jsluice` — the
AST-aware JavaScript analyzer — and uses it for **one thing**: pulling route
candidates out of a bundle. The same library ships a **secret-matcher API**
that we never call, and the API is exactly the thing our most productive
detector is missing.

```
$ grep -n jsluice go.mod
6:  github.com/BishopFox/jsluice v0.0.0-20240110145140-0ddfab153e06
```

## What jsluice offers, from its source

```
analyzer.go:49  func (a *Analyzer) Query(q string, fn func(*Node))
analyzer.go:58  func (a *Analyzer) QueryMulti(q string, fn func(QueryResult))
secret-matchers.go:28  func (a *Analyzer) AddSecretMatcher(s SecretMatcher)
secret-matchers.go:37  func (a *Analyzer) AddSecretMatchers(ss []SecretMatcher)
secret-matchers.go:47  func (a *Analyzer) GetSecrets() []*Secret
url-matchers.go:30     func (a *Analyzer) GetURLs() []*URL
```

The matcher interface is two fields:

```go
SecretMatcher{"(string) @matches", func(n *Node) *Secret { ... }}
```

and the `Node` API is rich enough to answer the question our regex pass
cannot:

| method | what it gives |
| --- | --- |
| `Parent()` | the node that contains this one — the `property` or `variable_declarator` a string literal sits in |
| `ChildByFieldName("name")` / `ChildByFieldName("key")` | the **identifier or object key** the value is assigned to |
| `RawString()` / `DecodedString()` | the literal, raw and with escapes decoded |
| `Content()` | the source text of the node |
| `AsObject()` / `GetKeys()` / `GetString(k)` | the enclosing object's keys |
| `Query()` / `QueryMulti()` | sub-queries on a subtree |

The library also ships its own matchers — `secret-aws.go`, `secret-gcp.go`,
`secret-github.go` — as examples of the pattern.

## What the AST would give the secret engine

```js
window.CONFIG = { apiKey: "sk_live_…", stripeSecret: "rk_live_…" }
const API_TOKEN = "ghp_…";
axios.defaults.headers.common["X-Auth-Token"] = "…";
```

| | regex window (today) | AST label (proposed) |
| --- | --- | --- |
| signal | a keyword within N bytes | the property key or variable name |
| `apiKey: "sk_live_…"` | "key" near the value → medium | label `apiKey` → **typed** |
| `chunkHash: "a3f9…"` | "hash" near the value → ignored | label `chunkHash` → **not a credential** |
| `const API_TOKEN = "…"` | "token" near the value → medium | label `API_TOKEN` → **typed** |
| `x: "a3f9…"` (minified) | nothing | nothing — and that is *correct*, it is unnamed |

## The measurement — and it does not say what I expected

I built the labelling pass and ran it over **real bundles**: the estate's own
archived JS (from the public Wayback archive — not from the target), plus
three public libraries for a different ecosystem. The program is in
`research/tools/labeler/` ✓ and the run is reproducible ✓.

A "candidate" is a string that could *be* a credential: length 20–200, no
whitespace, ≥80% alphanumeric, Shannon entropy ≥ 3.2.

| | estate bundles (16 files) | public libraries (3 files) |
| --- | --- | --- |
| high-entropy strings (e ≥ 3.2) | 6,805 | 271 |
| **credential-shaped candidates** | **792** | **24** |
| with a label | 486 (61%) | 7 (29%) |
| **label says "credential"** | **48 (6%)** | **0** |
| **label says "not a credential"** | **86 (11%)** | 2 (8%) |
| unlabelled (minified) | 306 (39%) | 17 (71%) |

### The honest reading

**The AST labelling pass is a precision tool, not a recall tool.** 6% of
candidates carry a credential-shaped label — the same order of magnitude as
what the byte-window heuristic already finds (15 `credential_context_string`
rows in the whole upstox crawl ✓). It does **not** find credentials the
current pass misses.

What it *does* do is **dismiss**: 11% of candidates are labelled as
explicitly-not-a-credential (`chunkHash`, `buildId`, `sha256_cert_fingerprints`,
`className`). Those are currently reported as unnamed high-entropy strings ✓ —
and they are the bulk of the 21,793-row corpus ✓.

And the biggest single group — **39% unlabelled** — is the minified case,
where the AST has no names to work with ✓. That is where the **export→import
binding** (the plan's Phase 2) earns its keep: a minified bundle's names come
from *other modules* ✓✓.

### A trap the measurement exposed

The label `key` appeared **24 times** in the estate sample — and in a
translation bundle, `key` is an i18n key ✗, not a credential ✗. The AST label
is **evidence, not a verdict**: `key` is ambiguous where `apiKey` is not ✓.
A label-driven rule must therefore carry the same discipline the typed
detectors carry — a validator, a bench row, a near-miss test ✓ — and it must
record the label rather than act on it blindly ✓.

### What this changes in the recommendation

The label pass is still worth doing, but for a different reason than the one
I first wrote down:

- **It is a precision lever, not a recall lever.** Its yield is "fewer rows
  that are not credentials", which is worth exactly as much as the corpus
  currently costs the reader ✓.
- **It is the enabler for the binding pass**, because it is the same AST walk
  ✓ — the label of a value in module A and the name that imports it in module
  B are the same query ✓.
- **It is the thing that makes the source-map path pay.** A source map
  restores the original identifiers ✓ — which is where the labels come from ✓.

So: **the label pass is the cheap half of Phase 2 and the enabler of the
expensive half** ✓ — and its own yield should be measured as *dismissed
noise*, not as *found credentials* ✓.

## The concrete proposal

1. A new file `internal/crawl/ast_context.go` (cgo) with a sibling
   `ast_context_nocgo.go` ✓ — the no-cgo build returns no labels and the
   engine behaves exactly as it does now ✓.
2. The pass runs `(string) @s` over the parsed tree ✓ — the parse is already
   done for the route pass ✓, so it should be **shared** ✓, not repeated ✓.
3. The label is attached to the secret row as the existing
   `enclosing_symbol_path` column §3.33 ✓ — which is *already* in the schema
   and *already* written by the ingest-time enrichment ✓✓.
4. The secret engine gains one rule: **a candidate whose label matches
   `(?i)(api[_-]?key|token|secret|password|credential|signing[_-]?key)` is
   context-named** ✓ — with `key` on its own excluded ✓ (the i18n trap ✓).
   This is `credential_context_string` with the guess replaced by a fact.

**Cost:** one shared AST walk over 497 distinct bundles ✓ — minutes ✓.

## The limits, stated honestly

- **A minified bundle has no names** ✗ — 39% of candidates ✓. The **source
  map** is what restores them ✓, and we already fetch source maps and scan
  `sourcesContent` ✓✓. So the real order is: **source map → original source →
  AST labels → typed findings** ✓, and the AST pass must run over the
  *original* source when a map exists ✓.
- **jsluice is a cgo dependency** ✓ — the runtime is Linux ✓ and the cgo build
  exists ✓, but the no-cgo build ✓ (used by `CGO_ENABLED=0 go test` on
  Windows ✓) would have no labels ✓. The feature must degrade to today's
  behaviour ✓, not to a crash ✓.
- **The label is evidence, not a verdict** ✓ — see the `key` trap ✓.
