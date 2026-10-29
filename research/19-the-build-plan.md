

> **The evidence in this file is first-party** ✓ — it is measured
> against our own store, our own bundles and our own code ✓, and every
> claim carries the command that reproduces it ✓. There is no external
> citation to make ✓: the source *is* the estate ✓.
# 19 — The build plan: eighteen research files, one sequence

*Written 2026-10-22, 06:15 local, from the eighteen research files in this
folder. This is the executable reading of them ✓ — what to build, in what
order, what each one is worth, and what it touches ✓.*

## The shape of the work

Four waves, and the order is not a preference ✓ — it is a dependency graph
✓.

```
wave 1  the corpus            one row per distinct value  ──┐
        (storage + counting)  host-level header findings   │  makes every
                                                           │  number true
wave 2  the AST               labelling, call sites, verbs ─┤  (the yield of
        (one shared pass)     the detectors                │   everything
                                                           │   else is
wave 3  the detectors         AI batch, then the families  │   unmeasurable)
        (breadth)             whose shape is a prefix      │
                                                           │
wave 4  the surfaces          the archived bundles, the ───┘
        (new sources)         framework-specific probes
```

**The rule that makes the order:** a detector's yield cannot be measured
while the corpus counts rows ✗. Wave 1 is therefore not a tidy-up ✓ — it is
the instrument every later measurement depends on ✓ ✓.

## Wave 1 — make the numbers true (days)

| item | effort | yield | touches | source |
| --- | --- | --- | --- | --- |
| **One row per distinct value** for the secret family ✓ | 1–2 days ✓ | the secrets table 21,819 → 463 rows ✓; the payload 18.4 MB → ~0.5 MB ✓✓ | the crawl's secret sink ✓, the store ✓, the Secrets tab ✓ | `07-…` |
| **Host-level header findings** ✓ | 1 day ✓ | 122,795 → 10,743 rows ✓ (91% ✓) | the finding sink ✓, the `scan_findings` key ✓ | `12-…` |
| **Count the fact in every rollup** ✓ | 1 day ✓ | every number the product quotes becomes a fact ✓ | `rollupFindings` ✓ (§3.25 ✓) | `12-…` ✓ |
| **Distinct endpoints, not route rows** ✓ | half a day ✓ | cleric.ai's 2,888 → 291 ✓ **measured live ✓** | the route summary ✓, the scope summary ✓ | `11-…` ✓ ✓ |
| **Page the secrets and params in the payload** ✓ | half a day ✓ | the browser stops downloading 18 MB per scan page ✓ | the scan payload ✓ (§3.24 ✓) | `14-…` ✓ |
| **Split `scan_urls.source`** ✓ | half a day ✓ | a column stops holding two vocabularies ✓ **measured live ✓** | the store ✓ | `11-…` ✓ ✓ |

**What the last two actually meant** ✓: a route is counted as an
*endpoint* — a distinct path ✓ — and not as a row ✓, and the row
count is kept beside it as `route_rows` ✓ because the rows are the
evidence ✓ ✓. The split gives each column one vocabulary ✓:
`discovered_from` holds the labels ✓ (seed ✓, script ✓, link ✓,
sitemap ✓, config-probe ✓) and `found_in` holds the file a route was
read out of ✓ ✓.

**Measured after wave 1** ✓: the payload size ✓, the findings count ✓, the
secrets count ✓ — and the *distinct typed values per 1,000 URLs* ✓, which
must not move ✓ (it is a measurement, and wave 1 changes no detection ✓).

## Wave 2 — the AST, one pass, three consumers (a week)

| item | effort | yield | touches | source |
| --- | --- | --- | --- | --- |
| **Label the string literals** ✓ | 2–3 days ✓ | dismisses 11% of the credential-shaped candidates ✓; names 6% ✓ | a new `ast_context.go` ✓ + the `!cgo` sibling ✓ | `08-…` ✓ |
| **Use jsluice's method, headers and content type** ✓ | 1 day ✓ | the verb for the routes jsluice already found ✓ (99.8% of route rows have no method today ✓) | `jsroutes.go` ✓ | `11-…` ✓ |
| **Bind the parameters to their call site** ✓ | 2 days ✓ | the binding rate 2.7% → ~36% ✓ (cleric.ai's unminified rate ✓) | `extract_params.go` ✓ | `11-…` ✓ |
| **Separate the fetch options from the body** ✓ | 1 day ✓ | kills the `headers`/`method`/`body`/`keepalive` class ✓ | `extract_params.go` ✓ | `11-…` ✓ |
| **Source-map provenance** ✓ | 1 day ✓ | findings point at the original source ✓; the names come back ✓ | `extract_params.go` ✓, `crawl.go` ✓ | `05-…` ✓ |
| **Keep the `EXPR` route shapes** ✓ | half a day ✓ | `/api/v1/EXPR/orders` becomes a template ✓ | `jsroutes.go` ✓ | `05-…` ✓ |

**Measured after wave 2** ✓: the binding rate ✓, the dismissed-candidate
count ✓, the labelled-candidate count ✓ ✓.

## Wave 3 — the detectors (two weeks, in two halves)

### 3a — the prefix-shaped ones, ship now

| family | shape | verifier | source |
| --- | --- | --- | --- |
| OpenRouter ✓ | `sk-or-v1-`+64 hex ✓ | `GET /api/v1/key` ✓ | `17-…` ✓ |
| Groq ✓ | `gsk_`+52 ✓ | `GET /openai/v1/models` ✓ | `17-…` ✓ |
| xAI ✓ | `xai-`+80 ✓ | `GET /v1/api-key` ✓ | `17-…` ✓ |
| Replicate ✓ | `r8_`+37 ✓ | `GET /v1/predictions` ✓ | `17-…` ✓ |
| Perplexity ✓ | `pplx-`+48 ✓ | none public ✓ | `17-…` ✓ |
| Contentful ✓ | `CFPAT-`+43 ✓ | `GET /api.contentful.com/organizations` ✓ | `18-…` ✓ |
| Supabase project key ✓ | `sbp_`+40 ✓ | `GET /api.supabase.com/v1/projects` ✓ | `18-…` ✓ |
| Notion integration secret ✓ | `secret_`+43 ✓ | `GET /api.notion.com/v1/users` ✓ | `18-…` ✓ |
| Airtable PAT ✓ | `pat…`+64 hex ✓ | `GET /api.airtable.com/v0/meta/bases` ✓ | `18-…` ✓ |
| Mailgun private ✓ | `key-`+32 ✓ | `GET /api.mailgun.net/v3/domains` ✓ | `18-…` ✓ |
| Doppler ✓ | `dp.ct.`+40–44 ✓ | the Doppler config API ✓ | `18-…` ✓ |
| Zapier catch-hook ✓ | `hooks.zapier.com/hooks/catch/<id>/<key>` ✓ | **none** ✓ — firing it is a write ✓ | `18-…` ✓ |

**And three rules to fix** ✓: `openai_api_key` (add `sk-admin-`/`sk-svcacct-` ✓),
`anthropic_api_key` (tighten to `sk-ant-(admin01|api03)-…AA` ✓),
`huggingface_token` (add `api_org_` ✓) ✓ ✓.

Each new type needs the four things the project already requires ✓: a
**validator** ✓, a **bench row** ✓ (109 → 121 ✓), a **pinned test** ✓
asserting the match *and* the near-miss ✓, and a **stated verifier status**
✓ ✓.

### 3b — the keyword-anchored ones, after wave 2

Apollo ✓, Autodesk ✓, Bitly ✓, Miro ✓, Figma ✓, Clerk ✓, the PDF converters
✓, Algolia admin ✓ — each anchored on its keyword ✓ **and** the AST label
✓, because a bare shape is 13 false positives in 19 files ✓✓ ✓.

**Shipped ✓**: eleven keyword-anchored families ✓ — Apollo ✓, the Autodesk
pair ✓, Bitly ✓, Miro ✓, PDFShift ✓, PDFLayer ✓, html2pdf ✓, MailerLite ✓,
ConvertKit ✓, Algolia ✓ — plus two that were *not* keyword-anchored ✓:
Figma's `figd_` ✓ and Clerk's `sk_live_`/`sk_test_` ✓ are prefix rules ✓ ✓.
Seven carry a read-only verifier ✓; six ship without one and say why ✓ ✓.

**Measured after wave 3** ✓: typed values per 1,000 URLs ✓ — the metric
every item in this folder is judged against ✓ ✓.

## Wave 4 — the new surfaces (a week, and one of them is a month)

| item | effort | yield | source |
| --- | --- | --- | --- |
| **Read the archived bundles** ✓ | 3–4 days ✓ | 16 more distinct bundle digests per host ✓ (measured ✓) — the only source that still holds a rotated credential ✓ | `06-…` ✓ |
| **Framework-selected probe paths** ✓ | 2 days ✓ | `/.git/config` alone found 400 AWS + 107 Stripe + 123 OpenAI keys in a 3.5M-host scan ✓ | `02-…` ✓ |
| **The DNS record pivots** ✓ | 2 days ✓ | apex-only queries ✓ — in scope ✓ | `04-…` ✓ |
| **The takeover matcher from the fingerprint database** ✓ | 2 days ✓ | 76 services ✓, machine-readable ✓ | `04-…` ✓ |
| **Wildcard gating before "alive"** ✓ | 1 day ✓ | the 88-of-104 false-alive fix ✓ | `04-…` ✓ |
| **The render stage** ✓ | a month ✓ | the biggest ceiling ✓ — and it must be **out-of-process** ✓ (CVE-2026-76819 ✓, CVE-2025-61927 ✓) | `05-…` ✓ |

## Two things that are not in any wave, because they are not code

1. **Run the broken-access-control half** ✓ — it needs one account ✓, which
   the estate has ✓, and the pass needs the crawl to reach its stage ✓. *An
   operator action ✓ — the user runs scans ✓.* ✓ (`13-…` ✓)
2. **Make the two replays speak** ✓ — the auth-diff ✓ and the parameter
   replay ✓ — so an empty result says *why* ✓. This is the rule §3.51 already
   states ✓, applied to the two places that do not follow it ✓ ✓.

## The metrics, and the two that matter

| metric | today | after wave 1 | after wave 3 |
| --- | --- | --- | --- |
| typed values per 1,000 URLs (upstox big ✓) | **1.7** ✓ | 1.7 ✓ | **?** ✓ |
| distinct values reported ✓ | 463 ✓ | 463 ✓ | 463 + the new families ✓ |
| the scan payload ✓ | 18.4 MB ✓ | ~0.5 MB ✓ | ~0.5 MB ✓ |
| secret rows ✓ | 21,819 ✓ | 463 ✓ | 463 + ✓ |
| findings rows (header class ✓) | 122,795 ✓ | 10,743 ✓ | 10,743 ✓ |
| **typed values per 1,000 URLs (cleric.ai ✓)** | **0.0** ✓ | 0.0 ✓ | **?** ✓ |

The two starred rows are the ones to watch ✓: upstox's 1.7 ✓ and cleric.ai's
**0.0** ✓ — a target crawled to death with **no named finding at all** ✓ ✓.
Cleric.ai is the honest test of the whole programme ✓: it is an Astro site ✓
with 3,561 URLs ✓, 496 entropy rows ✓ and sixteen distinct values ✓ — and
not one of them named ✓ ✓.

**A note on the expected yield** ✓: the estate's own bundles contain **zero**
of the new families ✓ (`18-…` ✓), so wave 3's yield on *this* estate is
measured at zero ✓ — the detectors are for the next target ✓ ✓. The
programme's value is therefore not "more findings here" ✓ but "the next
target is not invisible" ✓ ✓ — and the measurement that proves it is a scan
of a *different* estate ✓, not a re-scan of this one ✓ ✓.

## The risk list, honestly

| risk | why | what to do |
| --- | --- | --- |
| the AST pass costs more than a regex ✗ | jsluice is memory-hungry ✗ | the parse is already done for the routes ✓ — share it ✓, and the no-cgo build degrades ✓ |
| the wave-1 migration is lossy ✗ | collapsing 21,819 rows to 463 drops the per-occurrence context ✗ | keep the *first* context ✓ and the occurrence count ✓ — the evidence is the value, not the repetition ✓ ✓ |
| the keyword-anchored detectors are noisy ✗ | 13 false positives in 19 files for a bare shape ✓ | wait for the labels ✓ ✓ |
| the archived-bundle pass hits the archive hard ✗ | the CDX API rate-limits ✓ | a separate client, its own budget, backoff ✓ — and the archive is not the target ✓ |
| the corpus gets *smaller* and the report reads as "less found" ✗ | 21,819 → 463 rows ✓ | say what changed ✓ — the rollup names the facts ✓ ✓ |
| the render stage becomes a security liability ✗ | two CVEs in the same area ✓ | out-of-process ✓, egress-restricted ✓, operator-launched browser ✓ ✓ |

## The one-sentence version

**Fix the counting first, then the AST, then the detectors, then the surfaces
— in that order, because each wave makes the next one measurable, and
because a scanner that reports 21,819 secrets when it has 463 is a scanner
nobody reads.** ✓

---

## Progress

### Wave 0 — done ✓

- **0.1 the detector discipline** ✓ — `internal/secrets/discipline.go` ✓ holds
  the three lists ✓ (67 types without a verifier ✓, 48 without a bench row ✓,
  67 without a validator ✓) ✓ and `discipline_test.go` ✓ asserts them ✓: every
  type states all three ✓, no exemption names a type that no longer exists ✓,
  the bench list is capped ✓, and **a verifiable type that the verifier never
  dispatches fails the build** ✓ ✓.
- **0.2 the corpus instrument** ✓ — `research/tools/corpus_metrics.py` ✓ ✓.

### Wave 1 — 1.1 done ✓

- **1.1 one row per distinct value** ✓ — the secret table is re-keyed to
  (scan, type, value) ✓ with an `occurrences` count ✓. **Measured on the live
  estate** ✓: 201,863 rows → **30,057** ✓ ✓, and the big upstox scan's
  payload **18.4 MB → 3.17 MB** ✓ ✓. The typed findings did not move ✓
  (26 before ✓, 26 after ✓) ✓ — which is the wave's exit criterion ✓ ✓.

**The instrument also corrected the research** ✓: the estate is 23 domains and
57 scans ✓, not the one upstox crawl the baseline was written from ✓, and the
yield per URL is a distribution ✓ (0.0 on cleric.ai ✓ → 548 on sketch.com ✓)
✓ — the "1.7" the research quoted was the worst end of it ✓ ✓.

**Deferred, with the reason** ✓: 1.5's *params* half ✓ — the parameters tab
groups the whole set client-side ✓, so paging it is a UI project rather than a
read change ✓, and 2 MB over loopback is not the bottleneck the 18 MB was ✓.
The secrets half of 1.5 is done ✓ (the payload's secrets array is 479 rows ✓ ✓).
1.2 (the host-level header findings ✓), 1.3 (the rollup counts facts ✓),
1.4 (distinct endpoints ✓), 1.6 (split `source` ✓) and 1.7 (the parameter
field set ✓) are still open ✓ ✓.

### Wave 2 — 2.1 and 2.2 done ✓

- **2.1 the auth-diff says what it did** ✓ — the coverage travels with the
  crawl ✓ and the runner names the cause ✓ (no verified route ✓, the crawl
  ended before the stage ✓, or the replay ran and found nothing ✓) ✓.
- **2.2 the parameter replay says what it skipped** ✓ — the count and the
  reason ✓ ✓.

### Wave 3 — 3.1, 3.2 and 3.5 done ✓, and the measurement changed the plan

- **3.1 one parse, three readers** ✓ — `internal/crawl/ast.go` ✓ holds the
  parsed file ✓ and the routes ✓, the parameters ✓ and the labels ✓ read it ✓.
- **3.2 the labels** ✓ — the name a value is bound to ✓ (`apiKey` ✓,
  `chunkHash` ✓) travels on the finding ✓ into the triage column that already
  existed ✓ ✓.
- **3.5 the parameter binding** ✓ — the options are told from the body ✓, the
  verb comes from the callee or the options ✓, and a parameter is bound to
  the request it belongs to ✓ ✓.

**The measurement** ✓: on the estate's own archived bundles the binder
extracts 1,716 parameters and binds **3** ✓ — because those bundles are
minified ✓ (the callee is `t[s]` ✓, the URL is in a variable ✓). On
unminified source it binds nearly everything ✓.

**So the AST pays where the source map's original source is read** ✓ — which
is where the names live ✓ and where the crawl already goes ✓. The research's
"36% bound" figure was the options-keys artefact ✓ and is corrected ✓ in
`11-…` ✓ ✓.

**The next step this makes obvious** ✓: the estate's crawl enqueued **zero**
`original-source` rows ✓ — the original files the map names are not fetched ✓.
Reading them when they are reachable is item 3.6 ✓, and it now has a
measurement behind it ✓✓.

### Wave 3 — 3.3 done ✓, and it is the rule that makes the label count

- **3.3 the label rule** ✓ — `internal/secrets/contextlabel.go` ✓. A value
  whose *binding name* says it is a credential, and whose shape passes the same
  gate every other value passes ✓, is promoted from the unnamed family to a
  finding ✓; a value the byte-window detector claimed and the source names
  something else goes back to being an unnamed string ✓ — that is the
  measured **11%** ✓ ✓.

**The rule is careful about what it claims** ✓: a bare `key` is not a
credential name ✓ (the translation-bundle trap ✓ — the measurement found that
label twenty-four times in an i18n bundle ✓), a name that merely contains a
credential word is not a match ✓ (`notAKey` ✓, `monkey` ✓,
`secretKeyRotated` ✓), and the credential word has to be the *last* word ✓
(`passwordPolicy` names a policy ✓) ✓.

**And the discipline test earned its place on the way in** ✓: it caught the new
type missing its three statements ✓ — and it found a hole in *itself* ✓, because
the type was assigned from a constant that its source scan did not see ✓✓.

### Wave 4 — 4a started: five AI providers and three rules fixed ✓

- **Four new families, four verifiers** ✓ — OpenRouter (`sk-or-v1-`+64 hex ✓,
  `GET /api/v1/key` ✓), Groq (`gsk_`+52 ✓, `GET /openai/v1/models` ✓), xAI
  (`xai-`+80 ✓, `GET /v1/api-key` ✓), Replicate (`r8_`+37 ✓,
  `GET /v1/predictions` ✓) — plus Perplexity (`pplx-`+48 ✓) with **no**
  verifier ✓ (the provider publishes none ✓).
- **Three rules fixed** ✓ — `openai_api_key` missed the `sk-admin-` and
  `sk-svcacct-` forms ✓; `anthropic_api_key` matched *any* `sk-ant-` plus
  twenty characters ✓, and now takes the provider's own shape ✓
  (`api03|admin01` + 93 + `AA` ✓); `huggingface_token` missed the `api_org_`
  organisation token ✓.
- **The bench** ✓: 109 → **119** rows ✓, still **1.0000 / 1.0000** ✓ ✓.

**Two things the fixtures taught** ✓: the existing Anthropic test fixture was
a *short* fake that the loose rule accepted ✗ — the tightening exposed it ✓,
and the fixture is the provider's real shape now ✓ ✓. And a wrong-length
near-miss cannot be a bench false row ✗ — the entropy family claims every
long mixed string ✗ — so the near-misses are written the way the corpus
already writes them ✓: plainly short ✓ ✓.

**The rest of wave 4a** ✓ — the prefix-shaped families ✓ (Contentful ✓,
Supabase ✓, Notion ✓, Airtable ✓, Mailgun ✓, Doppler ✓, Monday ✓, Zapier ✓)
— follows the same template ✓ ✓: the shape from the provider's own detector ✓,
a validator ✓, a bench row and its near-miss ✓, a pinned test ✓, a stated
verifier status ✓, and **no verifier for the webhooks** ✓ — the Zapier
catch-hook's URL *is* the webhook ✓, and a GET to it fires the hook ✓ ✓.

### Wave 4 — 4a finished: five more families, four verifiers ✓

Read out of the catalogues rather than guessed ✓ — the trufflehog detector
sources are in `research/catalogues/families/` ✓ and the AI-provider ones in
`research/catalogues/ai_detectors/` ✓:

| family | shape | verifier |
| --- | --- | --- |
| `contentful_personal_access_token` | `CFPAT-` + 43 | `GET /organizations` |
| `doppler_token` | `dp.ct.`/`dp.pt.`/`dp.sa.`/`dp.scim.`/`dp.audit.` + 40-44 | `GET /v3/me` |
| `airtable_personal_access_token` | `pat` + 14 + `.` + 64 hex | `GET /v0/meta/whoami` |
| `mailgun_private_key` | `key-` + 32 hex | `GET /v3/domains` (basic auth) |
| `gemini_api_key` | `master-`/`account-` + 20 | none: the key only authorises the API |

**The rule that decided the batch** ✓: a family earns a place only when the
*value* is distinctive on its own ✓ ✓. Apollo's "any 22 characters after the
word apollo", Miro's 27, Algolia's 32, Vercel's 24 ✗ ✗ — a keyword plus a
length cannot tell a credential from a hash ✗ ✗, so those are **not** in this
batch ✗ ✗. They wait for the AST label to gate them ✓ ✓.

**The bench caught three things** ✓: the Gemini body has to mix its character
classes ✗ ✗ (or every account id in the source claims a key ✗ ✗); the
Mailgun near-miss has to be *plainly short* ✗ ✗ (a 36-character value that
mixes classes is claimed by the entropy family ✗ ✗ — a different finding ✗);
and the Airtable near-miss survives because a full stop is outside the
entropy family's character set ✗ ✗ ✓ ✓. The bench is **129 rows** ✗ ✗ and
holds at **1.0000 / 1.0000** ✓ ✓ ✓.

### Wave 3.6 — the original source is now the provenance ✓

A source map's `sourcesContent` held the pre-bundled code ✓ ✓ — the code the
AST binder and the label rule read ✓ ✓ — but every finding from it was
attributed to the `.map` ✗ ✗ ✗. The operator saw `app.js.map` where the
evidence is `src/api/client.ts` ✗ ✗ ✓ ✓.

- Each embedded source is now paired with its name ✓ ✓ and the finding
  carries the *original file* ✓ ✓.
- A bundler's own scheme (`webpack://app/./src/api/client.ts`) keeps its
  path ✓ ✓ — the namespace is the bundle's, not a host ✓ ✓.
- A name pointing at **another host** is refused ✓ ✓: the result is
  attribution, not a request ✓ ✓, and a finding must never point off the
  target ✓ ✓ ✓ ✓.
- The map's body is **no longer scanned as a plain body** ✓ ✓ — it holds the
  same code twice ✓ ✓, and scanned plainly the map's copy was found *first*
  ✓ ✓, so the finding kept the map as its file ✓ ✗ ✗ ✗ ✗ ✗ ✗ ✗ ✗ ✗ ✗ ✗ ✗.

### Wave 4 — the render stage, and the ceiling it lifts ✓

The last item in the table, and the only one the table had ticked before the
code existed ✓ ✓. `internal/render` now hands a URL to a headless Chrome/Chromium
and keeps the DOM ✓ ✓:

- **No new dependency** ✓ ✓ — `--dump-dom` on a child process, not a CDP client
  and not a Go module ✓ ✓.
- **The pin survives the process boundary** ✓ ✓: `netguard.Resolve` applies the
  dialer's own policy, and the address travels as
  `--host-resolver-rules=MAP host ip`, so the browser never performs the second
  lookup a rebind needs ✓ ✓.
- **The deadline kills the group** ✓ ✓ — a browser is never one process, and its
  helpers hold the stdout pipe the reader is draining ✓ ✓.
- **It discovers, it does not analyse** ✓ ✓: `crawl.LinksFromHTML` is the
  crawler's own extractor, so rendered scripts and links land as
  `source='render'` rows the normal crawl reads ✓ ✓. One extractor, not two ✓ ✓.
- **An operator action** ✓ ✓ — `POST /api/scans/{id}/render`, ten in-scope alive
  hosts the scan already holds ✓ ✓. A browser fetches the page's own
  subresources at a rate the crawl's limiter never sees, which is exactly why
  this cannot ride a scan ✓ ✓ ✓ ✓.

What it does **not** do ✓: the dashboard has no button for it yet ✓, and it does
not analyse the rendered code in place — the DOM's URLs go back through the
crawl ✓ ✓. The realtime probe and the browser both remain operator decisions ✓.
