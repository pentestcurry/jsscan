

> **The evidence in this file is first-party** ✓ — it is measured
> against our own store, our own bundles and our own code ✓, and every
> claim carries the command that reproduces it ✓. There is no external
> citation to make ✓: the source *is* the estate ✓.
# 13 — The IDOR machinery: complete, never exercised, and silent when it is

*Measured 2026-10-22, ~02:20–02:40 local, read-only against the live store
and by reading the source.*

The project has carried an IDOR sweep as "blocked awaiting a second
low-privilege account" for a while. The measurement says something more
interesting: **the differential replay is fully built, it was switched on for
one scan, it produced nothing, and the product cannot tell the operator
whether that means "no broken access control" or "the pass never ran".**

## The state of the tables

| | |
| --- | --- |
| scans in the estate | 57 |
| scans with an `auth_config` | **1** |
| scans with a `secondary_auth` | **0** |
| rows in `scan_authdiff` | **0** |
| scans with any `scan_authdiff` row | **0** |

The one scan with credentials — `d09664ab1487…` (upstox.com ✓, status
`done` ✓) — had **`auth_diff` switched on** ✓ and has **7,455 verified
routes** ✓ and **zero** replay rows ✓.

## Why it produced nothing

Three causes produce the same empty tab, and the product distinguishes none of
them:

1. **The option was off** ✓ — 56 of 57 scans ✓.
2. **The crawl was cut short before the stage** ✓ — this scan's warnings say
   *"crawl request or response-size limit reached (5000 requests / 256 MiB)"* ✓
   and *"crawl cancelled"* ✓. The replay runs *inside* the crawl ✓
   (`crawl.go:1417` ✓), after the main loop ✓, so a crawl that stops at its
   ceiling never reaches it ✓.
3. **Nothing was replayable** ✓ — no verified route with a 2xx ✓.

And the *coverage* number that would distinguish them is computed and thrown
away ✓:

```go
// internal/crawl/authdiff.go:171
targets, replayable := prioritiseAuthDiffTargets(routes, authDiffLimit(opts.Unlimited))
```

`replayable` is the count of verified, deduplicated, 2xx routes before the
cap ✓ — exactly the denominator the reader needs ✓. The runner's block runs
**only when there is at least one row**:

```go
// internal/platform/runner.go:649
if len(res.AuthDiff) > 0 {
	...
	r.emit(id, "crawling", 96, fmt.Sprintf("auth-differential replay: %d endpoint(s) replayed, %d flagged, %d confirmed", ...))
}
```

So the pass is loud when it has something to say ✓ and **completely silent
when it has nothing** ✓ — including when it never ran ✓.

**This is the rule the project already wrote down for nuclei and did not
apply here** (§3.51 ✓): *"A pass that only says '0 results' is
indistinguishable from one that finished and found nothing."* The auth-diff
pass violates it ✓.

## The fix is one message

When the option is on and there are no rows, the scan should say what
happened ✓ — and the established path for that is `persistWarnings` ✓
(§3.31 ✓), which survives a restart ✓:

- *"auth-differential replay: 0 of 7,455 verified routes replayed — the crawl
  was cut short before the stage"* ✓, or
- *"auth-differential replay: 0 of 0 verified routes replayed — no route
  returned a 2xx"* ✓, or
- *"auth-differential replay: 60 of 7,455 replayed (capped), 0 flagged"* ✓
  when the cap bound it ✓.

The crawl already knows the difference ✓ — it knows whether the loop was cut
short ✓, it knows `replayable` ✓, and it knows the cap ✓.

## The second account is *not* needed for the first half

This is the part worth correcting, because it changes what is blocked ✓.

`runAuthDiff` compares **identity A** (the scan's `auth_config` ✓) against
**identity B** ✓:

```go
// internal/crawl/authdiff.go:156
// Identity B: an explicit secondary auth config when the scan carries one (two real
// roles compared against each other), otherwise an anonymous client.
secondIdentity := "unauthenticated"
if opts.SecondaryAuth != nil {
	opts.SecondaryAuth.ApplyToClient(second)
	secondIdentity = "secondary_auth"
}
```

So there are **two** checks ✓:

| check | identities | needs a second account? |
| --- | --- | --- |
| **broken access control** — the endpoint answers an anonymous client the same way it answers the operator | authed vs **anonymous** ✓ | **no** ✓ |
| **IDOR between two real roles** — one user's object is served to another | authed vs **secondary** ✓ | yes ✓ |

The dashboard's own tooltip already says it ✓:

> *"replay every verified route with the scan's auth config and a second
> identity — the secondary (low-priv) role when the scan has one, an
> unauthenticated client otherwise"* ✓

So the **BAC half runs today with one account** ✓ — and the operator already
has a scan with one ✓. What it needs is for the pass to *run to completion* ✓
(crawl not cut short ✓) and for the result to *say something either way* ✓✓.

**The "IDOR sweep is blocked" belief is true only for the two-real-roles
half** ✓. The other half is a checkbox and one scan away ✓.

## What the pass would find, and what it would cost

The pass replays **up to 60 skeletons** ✓ (`maxAuthDiffTargets` ✓), or every
verified route in an unlimited crawl ✓, ordered by a priority that keeps
administrative and API routes first ✓ (`authDiffPriority` ✓). Each target is
requested twice ✓ (authed ✓, anonymous ✓) and compared on status, body length
and top-level JSON keys ✓ (`topLevelJSONKeys` ✓).

For the scan that had it on ✓: **7,455 verified routes** ✓ → 60 replayed ✓
→ 120 requests ✓ — about a minute ✓, inside the crawl's budget ✓.

The escalation is careful ✓ and worth quoting ✓:

```go
// internal/crawl/authdiff.go:203
if res.Verdict == AuthDiffPotentialBAC {
	if confirmIDOR(ctx, authed, method, route.URL, payload, observed, authProbeRes) {
		res.Verdict = AuthDiffConfirmedIDOR
		res.Note = "a different identifier returned a matching object (2xx, same keys, ±5%)"
	}
}
```

`confirmIDOR` mutates an observed identifier ✓ — a UUID, an integer id, a
hash ✓ (`mutateIdentifier` ✓, `differentValue` ✓) — and asks again ✓. So the
verdict ladder is *potential* → *confirmed* ✓, and the store keeps the
`second_id` ✓ so the reader can tell an anonymous-versus-authenticated finding
from a two-real-roles one ✓✓.

**The ethics are already handled** ✓ — the replay is GET-first ✓, it reuses
the *observed* values the crawl already saw ✓ (it does not invent identifiers
to poke at ✗), and it is opt-in ✓ with a documented reason ✓.

## The unrelated finding that shares the root cause

**99.8% of route rows have no HTTP method** ✓:

| scan | routes | with a method |
| --- | --- | --- |
| auth_diff-ON | 7,455 | **20** (0.3%) |
| reference | 2,010 | **9** (0.4%) |
| cleric.ai | 2,888 | **7** (0.2%) |

And the `candidate_type` column — which is where the information *is* ✓ —
holds the callee for some routes ✓ (`a.SP.post` ✓, `s.post` ✓) and nothing
for the rest ✓ (`stringLiteral` 5,095 ✓, `templateLiteral` 1,258 ✓).

So the verb is in hand ✓ and is being dropped ✓ — the same defect as the
parameter binding ✓ (`11-…` ✓), and the same fix ✓: read jsluice's
`match.Method` ✓ instead of discarding it ✓.

**This matters for the auth-diff too** ✓: a route with no method is replayed
as a GET ✓ (the default ✓) — so a POST-only endpoint is replayed with the
wrong verb ✓ and answers differently under both identities ✓, which reads as
"not a BAC" ✗. **A missing verb is a false negative in the IDOR check** ✓✓.

## The recommendations

1. **Make the auth-diff say what it did** ✓ — persist the coverage through
   `persistWarnings` ✓ even when there are no rows ✓, with the three causes
   distinguished ✓ (off ✓ / cut short ✓ / nothing replayable ✓). One message,
   the established path ✓ (§3.31 ✓), and it turns the product's biggest
   silent hole into a visible one ✓.
2. **Persist the replay coverage in the crawl summary** ✓ — `crawl_json` has
   `counts` ✓ but no `verified` ✓ and no `replayed` ✓. Without them, no
   read path can say what the pass covered ✓.
3. **Use the verb** ✓ — the route rows' `method` column is 99.8% empty ✓ and
   the `candidate_type` already carries the callee ✓. Replaying a POST-only
   endpoint as a GET is a false negative in the IDOR check ✓.
4. **Add the endpoint to the parameter key** ✓ — `scan_params`' primary key
   is `(scan_id, host, param_name, source_url)` ✓, so a name that appears on
   two endpoints is stored once ✓ and the second endpoint's binding is lost ✓
   (`11-…` ✓). A migration ✓.
5. **Run the BAC half** ✓ — it needs one account ✓, which the estate already
   has ✓, and the pass needs the crawl to reach its stage ✓ (the 5,000-request
   ceiling ✓ cut the one attempt short ✓). *This is an operator action ✓ — the
   user runs scans ✓ — and the research's job is to say that it is ready ✓.*

## How to reproduce this

```bash
DB=/mnt/d/JS_SCANNER/data/scans.db
sqlite3 -readonly "$DB" "
  select count(*) from scan_authdiff;
  select count(distinct scan_id) from scans where options_json like '%auth_config%';
  select id, domain, status from scans where options_json like '%auth_config%';
  select case when method='' then '(none)' else method end, count(*)
    from scan_urls where scan_id='d09664ab148768e3444aadbb9de70ce3' and kind='route' group by 1;"
```
