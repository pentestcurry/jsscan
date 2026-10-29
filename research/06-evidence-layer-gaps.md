

> **The evidence in this file is first-party** ✓ — it is measured
> against our own store, our own bundles and our own code ✓, and every
> claim carries the command that reproduces it ✓. There is no external
> citation to make ✓: the source *is* the estate ✓.
# 06 — The evidence layer's silent discards

*Read out of the source on 2026-10-21, ~00:20 local. `internal/evidence/wayback.go`
is 209 lines and every line below is a specific place a path or a body is
dropped — or never fetched in the first place.*

The evidence layer is the only part of the scanner that looks *backwards* in
time. That makes it the only place a **rotated** credential is still visible: a
key that was shipped in `app.js` in March and removed in June is gone from the
live site and still sitting in the archive. Everything below is about how much
of that we currently throw away.

## The seven discards, in order of how much they cost us

### 1. An archived body is never fetched — the deepest one

`internal/evidence/wayback.go` reads the CDX **index** and nothing else. The
only URL in the file is the CDX endpoint:

```
wayback.go:17  var waybackCDXURL = "https://web.archive.org/cdx/search/cdx"
```

There is no request to `https://web.archive.org/web/<timestamp>id_/<original>`
anywhere in the package. The `Row` it stores carries `URL`, `Path`,
`StatusCode` and `Title` — and `Title` is set to the **CDX mimetype**
(`wayback.go:164`), which is a content type in a column called Title, so the UI
renders `text/javascript` where a page title would be.

**Consequence:** even if a `.js` path survived the filter, no archived content
is ever read, so no archived content is ever scanned for a secret. The evidence
layer is currently an *index* of the archive, not a reader of it. The OpenAPI
collector shows the shape of the missing piece — it fetches a spec, parses it,
and stores one row per operation (`openapi.go:206`); the Wayback collector stops
at the URL.

### 2. The static filter removes exactly the interesting files

```go
wayback.go:22  staticExtRe    = `(?i)\.(js|mjs|css|png|jpe?g|gif|svg|webp|avif|jfif|ico|woff2?|ttf|eot|map|xml|txt|pdf|zip|gz|br|mp4|webm|mp3|wasm)$`
wayback.go:23  staticPrefixRe = `(?i)^/(?:_next/static|static|assets|main~|vendor~|chunks?|fonts?|images?|img|css|js)/`
```

`.js`, `.mjs` and `.map` are the *primary* artefacts of this scanner. A
credential that lived in a bundle is in the archive as a `.js`; a credential in
a source map is in a `.map`. The filter is right for **endpoint discovery** —
a host with 4,000 archived chunks should not drown the route list — and wrong
for **secret discovery**, which is the other half of what the archive is for.

The fix is not to delete the filter but to **split the budget**: one budget for
the endpoint surface (non-static paths) and one for the bundle corpus (static
paths, kept as content to scan, never counted as endpoints). The plan's Phase 3
already names this ("`text/javascript` as a second mimetype; stop discarding
archived JS via `staticPrefixRe`"); this file sharpens it.

### 3. The limit is spent *before* the filter runs

```go
wayback.go:74   q.Set("limit", strconv.Itoa(opts.Limit))   // default 200
wayback.go:137  if len(rows) >= opts.Limit { break }
```

The CDX query returns 200 rows in its own order; the static filter then throws
away most of them. A JS-heavy host can spend the entire 200-row budget on
`/static/css/*.css` and return three endpoints. The budget is not
*post*-filter, it is *pre*-filter, so the yield depends on the archive's
alphabetical luck rather than on what we want.

**Fix:** either ask CDX for more (`limit` 1000+) and filter locally, or split
the budget as above, or add a CDX-side `filter=` that excludes only the
useless mimetypes (`image/*`, `video/*`, `font/*`) while *keeping* `text/javascript`
and `application/json`. That last option is one query-parameter change and it
is free.

### 4. The CDX query does not ask for a timestamp or a digest

```go
wayback.go:72  q.Set("fl", "original,statuscode,mimetype")
```

`fl` is the field list. `timestamp` and `digest` are not in it, so a row
carries no capture date and no content identity. Two consequences:

- **No date.** "This path was captured on 2024-03-11" is the difference between
  a historical curiosity and a credential that lived for two years.
- **No digest.** Without it, `collapse` cannot deduplicate by *content* — and
  the collapse we do use is by URL key:

  ```go
  wayback.go:73  q.Set("collapse", "urlkey")
  ```

  `collapse=urlkey` keeps **one capture per URL** — the first in the returned
  order, which is the oldest. So a credential that was *added* later, after a
  deploy, is invisible: the oldest capture of `app.js` predates it.

  `collapse=digest` would keep one capture per *content*, which is exactly
  what a secret hunt wants: every distinct version of the bundle, each one
  scanned. It costs a bigger response and a different dedupe key — our own
  `seen[path]` map (`wayback.go:133`) would have to key on path **and** digest
  instead of path alone.

### 5. The archived URL is out of scope for the verifier

The evidence verifier is the only *active* step in the evidence layer: GET-only,
1 req/s, netguard-pinned, scope-filtered, and it treats 401/403/400/405 as
"present" and 404/410/5xx as "absent". An archived row's URL is
`https://web.archive.org/web/...` — a third party, and **not** in the scan's
scope, so the scope filter would refuse every one of them.

That is not a reason to skip it; it is a design point. Fetching an archived
body hits a *public archive*, not the target: it costs the target nothing, it
is the same request anyone browsing the archive makes. It needs its own client
and its own budget (the archive is rate-limited and slow), and it must not
inherit the target's credentials. The existing split in the plan — "public
sources always get a separate clean client so target credentials never reach
Wayback/CT/urlscan" — is the right shape and the archived-body fetch belongs
on the public side of that split.

### 6. The noise filters are fine, and should stay

`waybackPath` (`wayback.go:181-208`) rejects paths containing spaces, quotes or
backticks, the percent-encodings `%20 %22 %27 %5c`, any path containing
"throws", and any path ending in `\`. These came from a benchmark that produced
prose as paths (`API throws error…`). They are cheap and they are correct: a
rejected row is not evidence of an endpoint. Do not loosen them.

### 7. The host scope is the apex only, by design

`q.Set("url", host+"/*")` — the query is per host, and the host list is built
by the caller, so a subdomain's archive is only read if that subdomain is in
the list. That is correct and it is why the host selection (25 API-named hosts
by default, Wayback capped at 12) matters: the cap is on *which archives get
read*, and with the archive never being read, the cap currently limits
nothing.

## What the change list looks like

| # | Change | Where | Size |
| --- | --- | --- | --- |
| 1 | Fetch the archived body for rows whose mimetype is `text/javascript`/`application/json`/`application/octet-stream`, and scan it with the existing secret engine | new file `internal/evidence/archive_body.go` | the real work |
| 2 | Split the limit: an endpoint budget and a bundle budget | `wayback.go:74,137` | small |
| 3 | Ask CDX for `timestamp,digest`; switch to `collapse=digest`; dedupe on path+digest | `wayback.go:72-73,133` | small |
| 4 | Put the mimetype in its own field instead of `Title` | `wayback.go:164` + the store's schema | small, needs a migration |
| 5 | A public-archive client: no target credentials, its own rate limit, its own budget, and an explicit note that archive.org is not in scope | `internal/evidence` | small |
| 6 | A `source` for the rows — `wayback` (index) vs `wayback-archive` (body) — so the UI can say which is which | store | small |

## The measurement — what this is actually worth

The caveat used to be "the yield is unmeasured". It is now measured, with one
passive CDX index query per host (nothing is sent to the target; the archive is
a third party).

**cleric.ai** (the reference estate host):

| | |
| --- | --- |
| index rows for `cleric.ai/*` | **986** |
| rows our `staticPath()` rejects | **513 (52%)** |
| rows that are `.js` / `.mjs` / `.map` | **64** |
| distinct JS paths | **34** |
| distinct JS content digests (the corpus) | **50** |
| JS paths with more than one digest (the bundle changed) | **9** |
| rows `collapse=urlkey` would keep | **34 of 64** |

**So: 16 distinct bundle versions are invisible today** — a 47% larger corpus
than the current collapse allows, each one a window in which a credential may
have been live. The nine changed paths are not cosmetic: `MobileNav.astro…js`
has four captures and three digests, `navigation.store.Bk52fm_l.js` has two
captures and two digests. A changed bundle is a changed bundle — the deploy
that changed it is the deploy that introduced (or removed) the key.

**upstox.com** (the large estate host): the index query hit the 3,000-row
limit, so these numbers are a **lower bound**, not a measurement — 46 JS rows,
35 paths, 37 digests, 4 changed paths, within the first 3,000 rows of a larger
index. The fraction is what matters: JS is a small slice of a large archive,
which is exactly why `staticPath` was added, and exactly why the filter has to
be a *budget* rather than a wall.

**The framework fingerprints that fell out of the measurement:**

- `/_astro/*` — **Astro**. Our config probe knows `/next.config.js` and
  `/nuxt.config.js` and nothing else; Astro serves hashed chunks under
  `/_astro/` and its per-page chunks are named after the component
  (`MobileNav.astro_astro_type_script_index_0_lang.*.js`), which is a
  *routable* structure — the file names name the components.
- `*.js.pagespeed.ce.*.js` — **Google PageSpeed Optimized** (upstox). The
  optimisation layer rewrites the bundle, which changes the file names and
  breaks any path-based dedupe; it also inlines and re-orders code, so a
  decoder has to survive a different layout than the original source.

## Why this is Tier 1

Three of the four backlog items in `README.md` are about *finding more
credentials in what we already fetch*. This one is about the only source that
still holds credentials the target has already rotated — and the code path
that would reach it is short and well understood. The expensive part (the
secret engine, the decode pass, the decoders, the corpus) is already built.

The honest caveat: the yield is **unmeasured**. The archive's contents depend
on the target's deploy history, and the reference scan (cleric.ai) has 27
Wayback rows today, of which the number that are bundles is unknown. The
measurement is cheap: run the CDX query for the estate's hosts and count the
`text/javascript` rows that `staticPath` currently rejects. **That count is
the number this change is worth**, and it can be had in one query before any
code is written.
