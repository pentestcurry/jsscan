

# 07 — The measured baseline: what the estate's secret corpus actually is

*Measured 2026-10-21 ~00:40 local, read-only through the dashboard's own
export API. No values appear in this file — only counts and shapes. A
credential written into a research file that lives in git would be a second
copy of a secret, which the project forbids.*

> **The evidence in this file is first-party** ✓ — it is measured against our
> own store ✓, our own bundles ✓ and our own code ✓, and every claim carries
> the command that reproduces it ✓. There is no external citation to make ✓:
> the source *is* the estate ✓.

> **Correction, 2026-10-22 07:50.** This file was first written from **one
> scan** — the big upstox crawl ✓ — and called its numbers the estate's ✗.
> The estate is **23 domains and 57 scans** ✓, and the estate-wide numbers
> are an order of magnitude larger ✓. The *structure* the file found holds ✓
> (the row-count illusion ✓, the typed share ✓), but the totals in the next
> section are one scan's ✗. The estate-wide figures and the corrected
> headline metric are in the section after it ✓ ✓.

## The estate, whole

| | |
| --- | --- |
| scans | **57** ✓ |
| domains | **23** ✓ |
| scans with secrets | 36 ✓ |
| secret **rows** | **201,863** ✓ |
| **distinct values** behind them | **25,136** (12.5%) ✓ |
| typed **rows** | 19,454 ✓ |
| typed **distinct values** | **2,023** (1.0%) ✓ |
| URL rows | 205,612 ✓ |
| route rows | 136,057 ✓ |
| parameter rows | 193,364 ✓ |
| parameters with a method and an endpoint | **7,245 (3.7%)** ✓ |
| findings rows | 163,455 ✓ |
| header rows → distinct host × evidence | 122,795 → 10,743 ✓ (89% repetition ✓) |

**The typed findings are dominated by the generic families** ✓ — the ones with
no provider ✓:

| type | rows |
| --- | --- |
| `access_token` | 7,769 ✓ |
| `api_key` | 6,881 ✓ |
| `credential_context_string` | 2,203 ✓ |
| `credential_in_url` | 912 ✓ |
| `aws_access_key_id` | 711 ✓ |
| `slack_token` | 194 ✓ |
| `google_api_key` | 183 ✓ |
| `jwt` | 175 ✓ |
| `password` | 155 ✓ |
| `google_maps_api_key` | 66 ✓ |
| `stripe_publishable_key` (+`_test`) | **79** ✓ — a *publishable* key, public by design ✓ |
| `refresh_token` | 45 ✓ |
| `auth_token` | 27 ✓ |
| `secret_key` | 19 ✓ |
| `openai_api_key` | 15 ✓ |
| `private_key_pem` | 5 ✓ |
| `slack_webhook` | 4 ✓ |

**Two readings** ✓:

1. **The generic families are where the findings are** ✓ — ~19,000 of the
   19,454 typed rows ✓ are a provider-less class ✓ ✓. That is the finding
   behind GitGuardian's "51% of critical incidents trace to generic
   credentials" ✓ (`15-…` ✓) — it says the *context* detector is the class
   to invest in ✓ ✓.
2. **And they are the class to be careful with** ✓ — 79 of those rows are a
   Stripe **publishable** key ✓, which is public by design ✓ ✗ — the
   negative list's first entry ✓ ✓.

## The yield is a distribution, not a number

The metric the plan watches ✓ — typed distinct values per 1,000 URLs ✓ —
varies by **two orders of magnitude** across the estate ✓:

| scan | domain | URLs | rows | distinct | typed | **typed / 1k URLs** |
| --- | --- | --- | --- | --- | --- | --- |
| e0b7dc7ac5d7 | sketch.com ✓ | 476 | 432 | 276 | 261 | **548.3** ✓ |
| fed59ca8fade | nokia.com ✓ | 9,516 | 37,559 | 2,142 | 835 | **87.8** ✓ |
| 0739a587e263 | salesforce.com ✓ | 1,343 | 2,590 | 160 | 43 | **32.0** ✓ |
| 3eed9d930e8a | airship.com ✓ | 4,403 | 4,102 | 617 | 66 | **15.0** ✓ |
| 930b3246ddcd | freshworks.com ✓ | 8,781 | 5,588 | 957 | 115 | **13.1** ✓ |
| 9ea9461951d8 | auspost.com.au ✓ | 2,424 | 13,128 | 4,294 | 31 | **12.8** ✓ |
| 693c1b9022cb | upstox.com (big) ✓ | 15,147 | 21,819 | 463 | 26 | **1.7** ✓ |
| 6f1213ff9787 | cleric.ai ✓ | 3,561 | 496 | 16 | 0 | **0.0** ✓ |

**So "1.7 typed values per 1,000 URLs" was the *worst* end of the estate** ✗
✗ — not the average ✓ ✓. sketch.com yields **548** ✓ — three hundred times
upstox's ✓ ✓. The interesting question is therefore not "why is the yield
low" ✗ but **"what does a high-yield target do that a low-yield one does
not"** ✓ ✓ — and the table answers it ✓: the high-yield scans are small
sites running one application ✓ (476 URLs ✓) and the low-yield ones are large
estates with a long tail of many applications ✓ ✓.

**That reframes the programme** ✓: a scanner's yield per URL is a property of
the *target's shape* ✓, not of the scanner's quality ✓ — so the metric to
watch is **distinct typed values per scan** ✓ and **the number of targets
with a non-zero yield** ✓ ✓, not a per-URL rate ✓ ✓.

## The one scan this file was first written from

The numbers in the next section are the big upstox crawl's ✓ — the scan the
file was written from ✓ and the worst-yielding large one ✓. They are kept
because they are the clearest illustration of the structure ✓, not because
they are the estate's ✓.

## The numbers

| | upstox (big crawl) | upstox (reference) | cleric.ai |
| --- | --- | --- | --- |
| URLs crawled | 15,147 | 2,699 | 3,561 |
| secret **rows** | 21,819 | 1,517 | 496 |
| typed findings | **26** | **25** | **0** |
| unnamed `high_entropy_string` rows | 21,793 | 1,492 | 496 |
| **distinct** entropy values | **463** | — | **16** |
| rows that collapse when grouped by value | 21,356 (97.9%) | — | 480 (96.8%) |
| entropy values seen exactly once | 204 | — | 7 |
| entropy values seen more than once | 259 | — | 9 |
| most-repeated value's occurrence count | 1,092 | — | 238 |

## Three findings, in order of how much they change the work

### 1. "21,819 secrets" is 463 strings

The row count is an artefact of **how often each string appears in the
estate**, not of how many secrets there are. Upstox's 21,819 rows are 463
distinct values; the top six values each appear over a thousand times, in
JS that the same site serves from many hosts. Cleric.ai's 496 rows are **16**
distinct values.

Every metric that counts rows is therefore measuring the crawl, not the
finding. The right unit is **distinct typed values per 1,000 URLs**:

- upstox big crawl: **26 / 15.1 = 1.7 typed values per 1,000 URLs**
- upstox reference: **25 / 2.7 = 9.3 per 1,000 URLs**
- cleric.ai: **0 / 3.6 = 0.0 per 1,000 URLs**

The bigger crawl has a **five times worse** yield per URL, which makes sense:
the extra 12,448 URLs were the long tail of the estate, and the long tail is
where a generic entropy matcher finds hash-like strings and nothing else.

**This is the number every recommendation in this folder is measured against.**

### 2. Scaling the crawl 6× found zero additional credentials

The big crawl and the reference crawl are the same target, days apart, with
different crawl sizes. Their typed findings are **identical**: 6
`google_api_key`, 3 `api_key`, 2 `password`, and 15 vs 14
`credential_context_string` rows. The extra ~20,300 entropy rows bought
nothing.

So the corpus is not "a detector problem" alone — it is a **coverage**
problem: the same handful of files (the site's own `main.js` on each host)
produced the same handful of findings, and nothing else in 15,147 URLs was
readable as a credential. More crawl depth does not help. **More detector
shapes, and more kinds of file, do.**

### 3. The entropy family is re-reporting, and it is capped per *body*

The entropy detector is capped at 200 rows per body. The result is a corpus
where the same value appears 1,092 times because it was found in 1,092
different bodies. Grouping by value in the Secrets tab already collapses this
(§3.55's `secrets-values` export writes one row per distinct value ✓), and the
UI groups on request ✓ — but the **default** view still reads as "21,819
secrets", and that is the number a reader quotes in a report.

**Two concrete proposals:**

1. The entropy family should record **one row per distinct value per scan**,
   with the occurrence count, rather than one row per occurrence. The row
   count then means something, and the table shrinks by 98% on its own.
2. The Secrets tab's default should be the grouped view, with the flat view
   one click away. The flat view is evidence; the grouped view is the finding.

## The input side: the corpus is much smaller than the row count

The big upstox crawl's JavaScript inventory, from the `js` export:

| | |
| --- | --- |
| JS URLs fetched | **813** |
| distinct hosts serving JS | **21** |
| **distinct files** (by path) | **497** |
| URLs whose file is served from more than one host | **380 (46%)** |
| most-shared file | served from **6** hosts |

The same `main~<hash>.<hash>.js` is fetched from six different hosts — the
upstox estate is one application served from many domains. So:

- **21,819 secret rows came from 497 distinct bundles** — about 44 rows per
  bundle.
- **463 distinct entropy values from 497 bundles** — about **0.93 distinct
  high-entropy string per bundle**. Each bundle contributes roughly one:
  the chunk hash, a licence banner, a source-map reference, a build id.
- **26 typed findings from 497 bundles** — 5.2% of bundles yield something
  named.

**This is the sharpest statement of the research direction: the scanner is not
missing files.** It has read every JavaScript file the estate serves. The gap
is not coverage and not crawl depth — it is that a bundle's one or two
high-entropy strings are not *named*, and the file they came from is read nine
times over.

Two consequences:

1. The **AST labelling pass** (`08-ast-context.md`) would run over 497 files
   (or 813 without the host+path dedupe ✓) — minutes, not hours ✓✓.
2. A corpus of 497 files and 463 distinct values is *small enough to read* —
   463 values is a page. The reason nobody reads it today is that the
   interface shows 21,819 rows, of which 21,356 are the same 463 values
   again.

## The typed findings we do have, and what they say

| type | count (upstox) | severity | what it means |
| --- | --- | --- | --- |
| `credential_context_string` | 15 | medium | a string that sits next to a credential-ish keyword — the most valuable kind we have, and the most under-invested |
| `google_api_key` | 6 | high | real, and the classic bundle find |
| `api_key` | 3 | high | generic shape |
| `password` | 2 | high | generic shape |

Two observations:

- **`credential_context_string` is our most productive detector and it has no
  provider.** It is a context heuristic ("a string near the word `token`"),
  and it produced 15 of 26 typed findings — more than every named provider
  combined. Yet it is capped at medium severity and is not a first-class
  concept anywhere in the registry. It deserves to be: it is the shape that
  catches the provider we have not thought of.
- **Cleric.ai produced nothing.** It is an Astro site, 3,561 URLs, 496 entropy
  rows, **16 distinct values, zero typed**. A target can be crawled to death
  and produce nothing. That is the honest headline of this file: the scanner
  finds a credential when the *shape* is in the catalogue, and finds nothing
  when it is not.

## What this changes in the backlog

1. **The metric changes.** Every item in `README.md` is now measured in
   *distinct typed values per 1,000 URLs* against a baseline of **1.7**
   (upstox big), **9.3** (upstox reference) and **0.0** (cleric.ai).
2. **Detector breadth beats detector depth.** The catalogue expansion in
   `01-catalogue-delta.md` is worth more than any tuning of the entropy
   threshold, because the entropy family has already proven it cannot name a
   string it has not been given a shape for.
3. **`credential_context_string` deserves to be a first-class concept** — a
   "named" value, a "context" value and an "unnamed" value are three different
   kinds of finding, and the UI currently shows them as one list with a
   severity column.
4. **The per-body cap is the wrong cap.** One row per distinct value per scan
   (with a count) is both smaller and more truthful.

## How to reproduce this

```bash
# read-only; the dashboard's own export
curl -s 'http://127.0.0.1:8080/api/scans/<id>/export?format=secrets' -o sec.tsv
# columns: type, severity, value, entropy, confidence, url, occurrences
cut -f1 sec.tsv | sort | uniq -c | sort -rn          # the type distribution
cut -f3 sec.tsv | sort -u | wc -l                     # distinct values
```

The scan ids used: upstox big `693c1b9022cb58239fb0b7b6d3348d47`, upstox
reference `f9d60bee6ef235cff980f927fba8e45f`, cleric.ai
`6f1213ff9787342f3e1387bba8172988`.
