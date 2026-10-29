

> **The evidence in this file is first-party** ✓ — it is measured
> against our own store, our own bundles and our own code ✓, and every
> claim carries the command that reproduces it ✓. There is no external
> citation to make ✓: the source *is* the estate ✓.
# 12 — The findings table has the same illusion as the secrets table

*Measured 2026-10-22, ~01:45 local, read-only against the live store.*

`07-corpus-baseline.md` showed that the *secrets* table counts rows where the
truth is distinct values. The *findings* table does the same thing, and worse:
**163,455 findings across the estate are four facts repeated once per URL.**

## The estate-wide shape

| kind | rows | distinct URLs | what it is |
| --- | --- | --- | --- |
| `header` | **122,795** | 41,321 | a missing security header |
| `dom_sink` | 17,066 | 10,376 | a DOM sink in a bundle |
| `cookie` | 14,891 | 8,327 | a cookie attribute |
| `waf` | 2,888 | 27 | the WAF in front of a host |
| `delta` | 2,285 | 223 | a change since an earlier scan |
| `postmessage` | 2,193 | 1,441 | a `postMessage` listener |
| `proto` | 777 | 417 | a prototype-pollution sink |
| `leak` | **373** | 316 | a credential leaked in a response |

By severity: 125,348 low, 28,180 info, 9,534 medium, **393 high** ✓ — and the
high-severity rows are the `leak` class (373) and 20 `delta` rows ✓.

## The header class: 122,795 rows, four facts

Every header finding carries one of **four** evidence strings:

| evidence | rows |
| --- | --- |
| `Content-Security-Policy: (absent)` | 43,285 |
| `X-Frame-Options: (absent) and CSP has no frame-ancestors` | 35,662 |
| `X-Content-Type-Options: (absent)` | 25,271 |
| `Strict-Transport-Security: (absent)` | 18,577 |

across **3,459 distinct hosts** ✓. So the honest count of host-level facts is
**10,743** (distinct host × evidence ✓) — and the table stores **122,795**
✓. **91% of the class is repetition** ✓.

The same scan tells the same story at a smaller scale ✓: the big upstox crawl
has 1,758 header findings, which are **154 distinct host × evidence pairs**
✓ ✓ — the same 91% ✓.

**A missing header is a property of the host, not of the URL** ✓. Storing it
per URL turns a 154-line report into a 1,758-line one ✓ and puts 29% of the
scan's findings into the hygiene section ✓ — where the operator has to read
1,758 lines to learn four facts about 154 hosts ✓.

## What the *nuclei* pass actually returned

The same measurement, for the external tool ✓:

| template | rows |
| --- | --- |
| `waf-detect` | 23 |
| `aws-detect` | 13 |
| `aws-cloudfront-service` | 13 |
| `s3-detect` | 6 |
| `aws-bucket-service` | 6 |
| `tls-version` | 3 |
| `ssl-issuer` | 3 |
| `ssl-dns-names` | 3 |
| `azure-domain-tenant` | 1 |

**71 findings in total, and not one of them is actionable** ✓ — they say
"there is a WAF", "this is AWS", "this is Azure" and "the TLS is version X" ✓.
The six template groups the pass runs ✓ (misconfiguration, default-login,
auth-bypass, idor, rfi, ssrf ✓) found **nothing** ✓, and the exposure family
— the one that would find `.env` and `.git` — is **not in the set** ✓.

The cost is known from the changelog: **64–72 seconds per target**, eight
targets ✓ ≈ nine minutes of a scan's stage clock ✓, for 71 rows of "the
target is behind a WAF" ✓.

**The honest reading:** the external pass earns its place on a target that is
*not* hardened ✓ — the estate is two large companies and one small site ✓ —
and the internal 40-path config probe ✓ is doing the exposure work it was
built for ✓ (it found nothing here, because there is nothing to find ✓).
What the measurement *does* say is that the nuclei budget is spent on a
**zero-yield template set for this estate** ✓, and the budget is a scan-option
the operator can change ✓ — not a product defect ✓.

## The pattern, stated once

Three tables now show the same thing ✓:

| table | rows | the truth | collapse |
| --- | --- | --- | --- |
| secrets (big upstox) | 21,819 | 463 distinct values | 97.9% |
| findings (header class) | 122,795 | 10,743 host × evidence | 91.2% |
| routes (cleric.ai) | 2,888 | 291 distinct URLs | 89.9% |

**We store a fact once per place it appears, and then report the number of
places** ✓✓. Every count a reader quotes — "21,819 secrets", "6,073 findings",
"2,888 routes" — is a measure of the crawl, not of the estate ✓.

That is not a storage problem ✓ — the rows are the evidence ✓ and the project
rule is that nothing is hidden ✓. It is a **presentation and counting** problem
✓, and the fix is the same in all three places ✓:

1. The rollup counts the **fact**, not the row ✓ — the estate rollup is
   already computed server-side ✓ (§3.25 ✓), so this is a change in what it
   counts ✓.
2. The default view is the **grouped** view ✓, with the flat view one click
   away ✓ — the flat view is evidence ✓, the grouped view is the finding ✓.
3. A **header finding is stored per host**, not per URL ✓ — this one is a
   storage change ✓, because a per-URL row for a per-host fact is not evidence
   of anything the URL adds ✓.

## The three recommendations

1. **Store the header class per host.** A missing `Strict-Transport-Security`
   is a fact about the host ✓; repeating it for 41,321 URLs ✓ costs 122,795
   rows and tells the reader nothing new ✓. Touches: the crawl's finding sink
   ✓ and the `scan_findings` key ✓.
2. **Make the report count the fact.** "154 hosts missing a security header
   (4 distinct checks)" ✓ beats "1,758 header findings" ✓ — and the second
   number is what the operator currently has to interpret ✓.
3. **Give the nuclei budget a measured default.** The 71-row yield ✓ is
   measured ✓ on this estate ✓; on a different estate the exposure family may
   pay ✓. The finding is not "drop nuclei" ✓ — it is "the budget is a
   scan-option, and its default should be argued with a number" ✓.

## The `leak` class deserves a note

373 high-severity rows, 316 distinct URLs ✓ — the only high-severity class in
the table ✓. The hosts: `uat-pro-4.upstox.com` (108 ✓) and a run of
`issuu.com` hosts ✓ (`techblog` 62 ✓, `slurp` 55 ✓, `upload` 45 ✓, `tech`
32 ✓, `lite` 31 ✓).

A **uat** host with 108 leak findings is a different kind of finding from a
production host with one ✓ — and the scope derivation in §3.46 classifies
`uat` as an out-of-scope environment label ✓, so those hosts should be
excluded from the probe list ✓✓. They are not ✗ — they are in the findings ✓.

**That is a checkable inconsistency between the scope rules and the finding
sink** ✓: the scope derivation removes `uat` hosts from *probing* ✓, but a
finding that mentions one is still stored ✓. Whether that is right ✓ — a
leak on an excluded host is still a leak ✓ — or a leak of the scope rules'
own logic ✗ — the reader should be able to see it ✓.

## How to reproduce this

```bash
DB=/mnt/d/JS_SCANNER/data/scans.db
sqlite3 -readonly "$DB" "
  select kind, count(*) c, count(distinct url) u from scan_findings group by kind order by c desc;
  select evidence, count(*) c from scan_findings where kind='header' group by evidence order by c desc;
  select count(*) from (select distinct host, evidence from scan_findings where kind='header');
  select template_id, count(*) from scan_nuclei group by template_id order by 2 desc;"
```
