# Wave 6 — the signals crate, passive half (2026-10-29)

**Goal:** the analyzer layer that turns fetched bytes into findings exists and is pinned
against the Go tests; the active confirmers wait for their only caller.

**Spec:** `internal/signals/signals.go` (`DedupeHostFindings`, `Score`, `SortFindings`,
`AnalyzeHeaders`, `AnalyzeCookies`, `AnalyzeJWT`, `AnalyzeJS`, `ClassifyLeak`,
`ParseOpenAPI`, `AnalyzeGraphQL`, `FingerprintWAF`, `BlastRadius`, `UserAgentForHost`,
`NewCanary`), tested by `signals_test.go` (the passive cases).

## Landed

- `Finding` with Go's JSON shape, the sixteen kind constants and four severities.
- `dedupe_host_findings` (the 91%-repetition fix), `score` (severity base plus the
  exploitable bonus, capped at 100), `sort_findings`.
- Header, cookie (with a Set-Cookie parser), JWT (no signature check, no cracking),
  JavaScript (DOM sinks, jQuery/attribute/navigation sinks, origin-unchecked message
  listeners, prototype-pollution shapes, runtime/HMR demotion), leak, OpenAPI, GraphQL,
  WAF and blast-radius analyzers.
- Deterministic host-stable User-Agent, and the canary generator.

## Design notes

- Headers are `Vec<(String, String)>`, not a typed map: the crawler already produces that
  shape, Go hands the analyzers `http.Header`, and a typed struct would bind the crate to
  one HTTP implementation.
- OpenAPI and GraphQL iterate `BTreeMap` order. Go iterates a map, so its cap of 200/100
  findings can truncate a different subset between runs; deterministic order is a
  deliberate improvement, not a drift — the finding set is the same.
- The JWT expiry evidence formats epoch seconds with a civil-date conversion rather than
  pulling a time crate for one `RFC3339` string; the test pins `1970-01-01T00:00:00Z` and
  `2023-11-14T22:13:20Z`.

## Not yet, with the reason

`ConfirmReflection`, `ConfirmRedirect`, `ConfirmMiddlewareBypass`, `ConfirmCORS`,
`ConfirmCache`, `getCanary`, `doCanary`, `retryAfterDelay`, `middlewareStatus`,
`withParam`, `BrowserTransport` and the browser fetch profile. They take an HTTP client
whose caps, redirect policy and netguard dialer the caller owns, and the caller is the
runner — which does not exist yet. Porting them now would ship network code with no
consumer and no way to pin its request shape.
