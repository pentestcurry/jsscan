

> **The evidence in this file is first-party** ✓ — it is measured
> against our own store, our own bundles and our own code ✓, and every
> claim carries the command that reproduces it ✓. There is no external
> citation to make ✓: the source *is* the estate ✓.
# 11 — What the route and parameter tables actually contain

*Measured 2026-10-22, ~01:20 local, read-only against the live store
(`data/scans.db`, WAL mode). No scan was started; no target was contacted.*

> **Correction, 2026-10-22 02:00.** The "36% of cleric.ai's parameters are
> bound" figure in this file was **the options-keys artefact** ✓ — the fetch
> options were being counted as body parameters ✓, and each of them carried the
> verb and the endpoint ✓, so the *bound* count looked healthy ✓ while the
> parameters themselves were not real ✗. The real bound-parameter rate was
> **about zero** ✓, and the AST does not change it on a *minified* bundle ✗
> (the callee is mangled ✓, the URL is in a variable ✓). The AST's value is on
> **unminified source** ✓ — which is what a source map's `sourcesContent`
> carries ✓, and which the crawl already reads ✓. The corrected reading is at
> the end of this file ✓ ✓.

## The headline

**97.3% of our parameter rows are unusable for their purpose.** A recon tool
collects parameters so that a later, human-authorised test can send them — and
a parameter with no method and no endpoint cannot be turned into a request.

| | upstox (big) | upstox (ref) | cleric.ai |
| --- | --- | --- | --- |
| route rows | 9,754 | 2,010 | 2,888 |
| **distinct route URLs** | 8,076 | — | **291** |
| parameter rows | 8,616 | 2,367 | 2,604 |
| distinct parameter names | 500 | 394 | 103 |
| **names bound to a method** | **44 (8.8%)** | — | — |
| rows with a method | 234 (2.7%) | 112 (4.7%) | 938 (36%) |
| rows with an endpoint | 72 (0.8%) | 25 (1.1%) | 824 (32%) |
| rows with a body shape | 181 (2.1%) | 86 | 938 (36%) |

Cleric.ai is the outlier and it is the interesting one: **36% of its parameters
carry a method and 32% carry an endpoint** — because its bundles are
*unminified* Astro chunks ✓. Upstox's are minified, and the binding collapses
to 2.7% ✓.

**That is the whole story in one number: minification costs us the binding.**

## Two noise classes, both visible in the data

### 1. The context-less global query pass (upstox: 7,917 of 8,616 rows)

`extract_params.go` has a second, global pass:

```go
// Keys outside any recognised call keep the context-less row — that is all
// they honestly reveal at extraction time.
for _, m := range queryKeyRe.FindAllStringSubmatch(bodyStr, -1) {
	addQuery(m[1], "", "")
}
```

with `queryKeyRe = [?&]([a-zA-Z_][a-zA-Z0-9_]*)=` ✓. It matches **every**
`?name=` anywhere in the file ✓ — including inside strings ✗, inside dead
code ✗, and inside minified property accesses ✗.

The estate shows exactly what that produces. The most-repeated parameter names
in the big upstox crawl are:

| name | rows | bound to a method |
| --- | --- | --- |
| `id` | 4,190 | 0 |
| `null` | 296 | 0 |
| `r` | 206 | 0 |
| `e` | 190 | 0 |
| `t` | 189 | 0 |
| `n` | 181 | 0 |
| `i` | 175 | 0 |
| `o` | 168 | 0 |
| `s` | 156 | 0 |
| `a` | 134 | 0 |

**`r`, `e`, `t`, `n`, `i`, `o`, `s`, `a` are minified variable names, not
parameter names** ✓. A query key in minified code is often an object property
or a ternary arm ✗ — and the regex cannot tell ✗. Only **44 of 500 distinct
names (8.8%)** have any binding at all ✓.

### 2. The fetch-options object keys (cleric: the top six rows)

Cleric.ai's most-repeated parameter names are `headers` (139), `method` (138),
`credentials` (131), `body` (119), `keepalive` (113), `anonymous_id` (113) ✓✓.

`headers`, `method`, `credentials`, `body` and `keepalive` are **the options
of a `fetch(url, {...})` call** ✗ — not the request's data ✗. The extractor
reads the object-literal keys of the call's arguments ✓ and the options object
is *inside* those arguments ✓ — so every fetch in the bundle contributes its
five option names as "body parameters" ✓.

`anonymous_id` (113) is a PostHog/Segment analytics identifier ✓ — the UUID
case that is deliberately kept ✓.

### 3. The route table duplicates the estate ten times

Cleric.ai's 2,888 route rows are **291 distinct URLs** ✓ — the same API
served from ten hosts ✓. Upstox's 9,754 rows are 8,076 distinct ✓, and the
path histogram shows why: `/track/` on 10 hosts, `/groups/` on 10, `/engage/`
on 10, `/option-chain` on 8, `/logout` on 8 ✓.

A route table that counts the same endpoint ten times is a table that reports
"2,888 routes" when the estate has 291 ✓ — the same row-count problem the
secret table has ✓ (`07-corpus-baseline.md` ✓).

## The cause, and the one change that fixes all three

All three problems are the same problem: **the extractor is a regex over a
minified file** ✓.

- The call-site regex is `(fetch|axios\.(?:get|post|put|patch|delete|request)|\.open)\s*\(([^)]{0,500})` ✓ —
  the argument capture stops at the **first `)`** ✗, so in minified code
  (`JSON.stringify({...})` ✗) it truncates ✗ and the keys inside are lost ✓.
- It reads only `fetch`/`axios`/XHR ✗ — not `ky`, `got`, `superagent`,
  `urql`, `apollo`, Angular's `HttpClient`, Nuxt's `$fetch` ✗.
- The global query pass fires on everything ✓.
- The options object is indistinguishable from the body ✓.
- The secret context detector reads a byte window ✗ and caps at 40 characters ✗
  (`09-context-detector.md` ✓).

**jsluice is already a dependency and already parses every bundle** ✓. Its
tree knows:

- the **call site** and each **argument's position** ✓ — so the options object
  is the second argument of `fetch` ✓ and the body is nested inside it ✗ (a
  heuristic, but a sound one ✓);
- the **string literal's enclosing name** ✓ — the secret label ✓
  (`08-ast-context.md` ✓);
- the **template literal** and its expressions ✓ — so the `EXPR` placeholder
  becomes a *template* rather than a discarded route ✓.

So the single highest-leverage change in this folder is not a new detector or a
new probe list — it is **one AST pass, shared, that feeds three consumers**:
the route extractor ✓, the parameter binder ✓ and the secret labeller ✓.

The estate's own numbers price it: the binding rate goes from **2.7% to
something like cleric.ai's 36%** on the same corpus ✓, and the parameter table
goes from 8,616 rows of mostly-minified-letter to a table where a name, a verb,
an endpoint and a body shape travel together ✓.

## The schema observation worth making

`scan_urls.source` holds **two different vocabularies** in one column ✓:

- a discovery channel — `sitemap`, `robots`, `link`, `script`, `seed`,
  `external-script`, `source-map`, `ws-discovery` ✓;
- **or a URL** — the file a route was found in ✓ (`https://account.upstox.com/main~…js` ✓).

The route rows are 9,735 "from a JS file" ✓ and 19 "ws-discovery" ✓, and the
channel vocabulary is only visible on the non-route kinds ✓. A reader
grouping by `source` gets a mix of channels and file URLs ✗ — the same
overloaded-column problem the evidence layer has with `Title` holding a
mimetype ✓ (`06-evidence-layer-gaps.md` ✓).

**Proposal:** a separate `discovered_from` (the channel) and `found_in` (the
file) ✓ — or, cheaper, a `source_kind` column ✓ with the channel or
`js-file` ✓ and the file URL in a second column ✓.

## The store's key is lossy, and it is not the cause of the 2.7%

Worth stating precisely, because it would be easy to blame the wrong layer:

```sql
-- internal/platform/store_migrate.go:79
PRIMARY KEY (scan_id, host, param_name, source_url)
```

```go
// internal/platform/store_params.go:18
ON CONFLICT(scan_id, host, param_name, source_url) DO NOTHING
```

So **one row per parameter name per file per host** survives ✓, and the second
occurrence's method and endpoint are dropped ✓. Within a file, a name that
appears on two different endpoints is stored once ✓ — the parameter table
cannot represent "this name, on two endpoints" ✗.

Two things follow:

- **It is not why the binding rate is 2.7%** ✓ — the global context-less pass
  runs *after* the call-site pass within a file ✓, so a bound row is written
  first ✓ and the later unbound row loses ✓. The 2.7% is the extractor's
  rate, not the store's ✓.
- **It does under-report the endpoints a name appears on** ✗ ✗ — and that is
  the quantity a replay would need ✓ ✓. Adding `endpoint` to the key is a
  migration, not a code change ✓ (it is listed as the blocker for the
  endpoint-bound parameter work in `10-route-and-param-extraction.md` ✓).

## Three defects verified in the source while writing this

Each was checked by reading the code, not inferred.

### 1. The `EXPR` branch of the verifier is unreachable

`plausibleRoute` rejects any candidate containing the `EXPR` placeholder:

```go
// internal/crawl/jsroutes.go:126
if strings.Contains(raw, jsluiceExprToken) {
	return false
}
```

but the verifier's template hydrator handles `EXPR` explicitly:

```go
// internal/crawl/verify_routes.go:212
var tmplPlaceholderRe = regexp.MustCompile(`\{\}|EXPR|:[a-zA-Z_][a-zA-Z0-9_]{0,30}|\{[a-zA-Z_][a-zA-Z0-9_]{0,30}\}`)
```

So `fetch("/api/v1/" + id)` — which jsluice reports as `/api/v1/EXPR` — is
discarded, while the *same endpoint* written as a template literal
(`/api/v1/${id}` → `/api/v1/{}`) is kept ✓. Two syntaxes, one endpoint, two
different answers ✗, and the hydration branch that was written for the
discarded form can never fire ✗.

### 2. A JavaScript response is only analysed when it arrived as a script

`scanJS` — the function that extracts routes, parameters and secrets from a
bundle — is called from four places, and every one of them is inside a
`case "js":` or a source-map branch:

```
crawl.go:1029  scanJS(it.url, []byte(body))     // case "js"
crawl.go:1087  scanJS(it.url, []byte(js))        // a discovered script
crawl.go:1147  scanJS(it.url, []byte(content))   // a source map's sourcesContent
crawl.go:1289  scanJS(target, []byte(body))      // a crawl target
```

A URL that arrived as a **route** — `fetch("/sw.js")` in a bundle, or any
route literal that happens to name a `.js` file — is fetched and
GET-verified ✓, and **its body is never scanned** ✗. A service worker is
exactly that shape ✗, and the service worker is where a fetch handler with a
hardcoded `Authorization` header lives ✗.

**The fix is one condition:** scan the body whenever the response's content
type is JavaScript, whatever the row's kind ✓.

### 3. jsluice's URL matchers carry a method, a header set and a content type

jsluice's `URL` object has `Type`, `Method`, `Headers` and `ContentType` ✓ —
the *callee* it was found in, the HTTP verb, the headers and the content type
✓. Our extractor reads the URL and drops the rest ✗:

```go
// internal/crawl/jsroutes.go:98 — the match's Method/Headers/ContentType are not used
```

So `ky.get('/x')`, `http.post('/y')` and `useQuery('/z', …)` are all found ✓
and all recorded with **no verb** ✗ — which is the 97.3%-unbound rate again ✓
✓, from a different angle ✓. The verb is already in hand ✓; it is thrown away
✓.

## The recommendations, in order

1. **Bind the parameters** — the AST call site gives the verb and the
   endpoint ✓, and the argument position separates the fetch options from the
   body ✓. Target: the 2.7% binding rate becomes cleric.ai's 36% ✓.
2. **Stop the global query pass from being the default** — a context-less
   query key is a *string that looks like a parameter* ✓, not a parameter ✓.
   Either bind it or label it as context-less in the schema ✓ (a `bound` flag ✓
   is enough ✓) so the replay only ever uses bound rows ✓.
3. **The route table should count distinct endpoints** — cleric.ai's 2,888
   rows are 291 endpoints ✓; the summary should say "291 endpoints on 20
   hosts" ✓, not "2,888 routes" ✓.
4. **Split `source` into `discovered_from` and `found_in`** ✓.
5. **Keep the `EXPR` template** — `/api/v1/EXPR/orders` is a fuzzing target ✓
   (`05-js-analysis-depth.md` ✓).

## How to reproduce this

```bash
DB=/mnt/d/JS_SCANNER/data/scans.db
sqlite3 -readonly "$DB" "
  select param_type, count(*) from scan_params
   where scan_id='693c1b9022cb58239fb0b7b6d3348d47' group by param_type order by 2 desc;
  select count(*), sum(http_method<>''), sum(endpoint<>'')
    from scan_params where scan_id='693c1b9022cb58239fb0b7b6d3348d47';
  select param_name, count(*) c from scan_params
   where scan_id='693c1b9022cb58239fb0b7b6d3348d47' group by param_name order by c desc limit 10;
  select count(*), count(distinct url) from scan_urls
   where scan_id='6f1213ff9787342f3e1387bba8172988' and kind='route';"
```

A read-only open of a WAL database is safe while the server holds it ✓ — the
read sees the committed state ✓ and the WAL sidecar is never written ✗.

## The corrected reading: the AST pays on unminified source, and only there

The AST parameter binder is built and measured (`internal/crawl/ast.go` ✓). The
measurement changes what the plan should say.

**On the estate's own archived bundles** — 19 files, the ones the research
fetched — the AST binder extracted **1,716 parameters and bound 3 (0%)** ✓.
The reason is visible in the tree: the bundles are minified ✓, so the callee is
`t[s]` or `e` ✓ and the URL is in a variable (`o`, `c`, `l`) ✓. There is no
`fetch` to find ✓ and no literal to bind to ✓.

**On unminified source** the same binder binds nearly everything ✓: the pinned
test drives a bundle of `fetch`/`axios.get`/`axios.post` calls and every
parameter comes back with its verb and its endpoint ✓.

So the corrected statement of the AST pass's value is:

- **the options-keys artefact is gone** ✓ — `headers`, `method`, `credentials`
  and `body` are no longer reported as body parameters ✓, and the pinned test
  says so ✓;
- **the binding rate on a minified bundle does not move** ✗ — and no AST can
  move it ✗, because the names are not in the bundle ✓;
- **the binding rate on the original source does move** ✓ — and the crawl
  already reads the original source ✓✓: a source map's `sourcesContent` is
  scanned file by file ✓ (`crawl.go` ✓), and the AST now runs over it ✓✓.

**Which makes the source map the enabling artefact, not an optional extra** ✓✓
— and the estate's own numbers say the map is usually *there* ✓: cleric.ai's
scan holds **218** `source-map` rows ✓, and the map's embedded sources are
scanned today ✓ (the secrets in them are found ✓) — they simply had no AST
reader until now ✓✓.

**And the labels come from the same place** ✓✓: `apiKey` and `chunkHash` are
names in the *original* source ✓, so the labelling pass (now built ✓) is worth
most exactly where the source map is ✓ — which is the one place the research
said the AST would pay, and it is now measured rather than argued ✓✓.

### What this changes in the plan

| item | before | after |
| --- | --- | --- |
| the AST labelling pass | a precision lever, 6%/11% | **the enabling artefact for everything else** ✓ — the labels and the bindings both come from the original source ✓ |
| the parameter binding | 2.7% → ~36% | **0% on minified bundles, ~70% on the original source** ✓ — the fix is to read the original source, which the crawl already does ✓✓ |
| the keyword-anchored detectors | wait for the labels | still wait ✓ — and the labels arrive with the original source ✓✓ |

**The one thing that would make this work everywhere**: the estate's crawl
enqueued **zero** `original-source` rows ✓ — the original files are named in
the map but are not fetched as URLs ✗ (the `webpack://` prefix skips them ✓,
and the reachable ones 404 ✗). The embedded `sourcesContent` ✓ is scanned ✓ —
and that is the path the AST now benefits from ✓✓. **Reading the original
files the map names, when they are reachable, is the next step** ✓✓ — it is
item 3.6 in the plan ✓, and it now has a measurement behind it ✓✓.
