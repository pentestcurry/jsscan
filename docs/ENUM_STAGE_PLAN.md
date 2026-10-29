# Enumeration Stage (Stage 1) Reliability Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make stage 1 (subdomain enumeration) report honestly, stop spending the stage's wall clock on sources that contribute nothing, and remove fabricated candidates without ever losing a host that stage 2 would have found.

**Architecture:** Three independent seams inside `internal/enum`, each testable in isolation. (1) **Measurement** — the merge step already knows which source found which name; that knowledge becomes the reported metric and the warning basis, replacing a record-share heuristic that pointed at the wrong source. (2) **Source selection** — one recommended set decides what runs by default, and a cheap health check makes "available" mean "runs" rather than "file exists". (3) **Candidate quality** — a name carrying an all-digit label is dropped only when its DNS lookup fails *authoritatively* (NXDOMAIN), so the filter is evidence-based rather than a name-shape guess. Stage 2 gains the missing wildcard-clone classification that currently inflates "alive" on catch-all domains.

**Tech Stack:** Go 1.26 (stdlib only — no new dependencies), `net.DNSError.IsNotFound` for authoritative-failure classification, embedded vanilla-JS dashboard.

**Spec:** this document, §1 Background and §2 Decisions. The measurements behind it were taken from the 45 stored scans in `data/scans.db` (2026-10-04 → 2026-10-19) and are re-derived by the tests in Task 1 and Task 4.

**Location note:** authored in `~/.commandcode/plans/`. Task 7 Step 1 copies it into the repo at `docs/ENUM_STAGE_PLAN.md` (the repo keeps `docs/` flat — `PROJECT-CHANGELOG.md`, `TRIAGE_PIPELINE.md`).

## As implemented — four deviations from the plan above

The plan was written before the code existed. Four things changed while implementing, each
because the measurement or the dependency graph said so. The changelog (§3.49) carries the
final rules; this note records why the plan and the code differ.

1. **The dominance warning threshold is "more than half of the uncorroborated names, and at
   least 2 of them"** — not "at least 5". The plan's own test expects a source that supplied
   2 of 2 uncorroborated names to be named, which the "5" rule would have suppressed. A live
   A/B run then showed even that fires on the *good* source whenever the estate is well
   corroborated (upstox: 137 of 141 uncorroborated names came from `subfinder-json`, and 161
   of 301 names were confirmed by a second source), so the rule also requires the estate to be
   **mostly uncorroborated** (`sole*2 > unique`). Measured: upstox (141 of 301) stays quiet;
   nokia (27,560 of 27,573) is named. The estate behaviour is unchanged: a source with zero
   uncorroborated names is never named.
2. **Source health is read from the scans, not probed.** The plan proposed running each tool
   against `example.invalid` with a 10 s timeout. That is slow (amass and subfinder run for
   minutes), and it mislabels a tool that simply does not support the flag it guesses. The
   implementation reads the failure rate the last 20 scans already recorded
   (`Store.SourceReliability`): self-correcting (a reinstalled tool starts passing), zero cost,
   and it cannot be wrong about a tool it never ran.
3. **The wildcard-clone fix is a fingerprint-length fix, not a peer-count heuristic.** The
   profile hashed the first 64 KiB of the catch-all body while the live probe hashed the first
   4 KiB, so for any page over 4 KiB the two hashes could never be equal and the clone filter
   matched nothing. Both sides now read `enum.WildcardBodyCap` (4 KiB). This is why crowdin
   reported 88 of 104 "alive" hosts that were one landing page.
4. **The DNS filter has a lookup budget (5,000 candidates per run).** Names past the budget are
   kept unverified rather than dropped — a name that was never checked is never removed — and
   the count of unverified names is reported.

The plan's "explicitly not doing" list still holds: no stage-2 probe budget (the live stage
already pays dead candidates with a DNS failure and no HTTP request), and no recovery of the
per-name provenance lost in the 2026-10-18 corruption recovery.

---

## 1. Background — the measurements this plan is built on

Read across every stored scan's `enum_json` (counts, per-source records, per-upstream records, source errors, skipped sources) and, for the 12 scans whose per-name provenance survived, the `scan_names` rows and the live-stage outcome.

**Estate totals:** 45 scans, 23 domains, 42,534 names and 2,367 alive hosts across the 12 scans with full provenance.

| Source | Runs | Failed | Records | Names | Sole-source names | Records per name |
|---|---:|---:|---:|---:|---:|---:|
| `subfinder-json` | 30 | 1 (3%) | 48,070 | 41,209 | 28,644 | 1.0× |
| `findomain` | 36 | 0 | 16,188 | 12,694 | 274 | 1.0× |
| `knockpy` | 23 | 3 (13%) | 3,020 | 1,070 | 737 | 1.0× |
| `certspotter` | 40 | 4 (10%) | 4,237 | 495 | 0 | 3.1× |
| `dnsrecon` | 23 | 10 (43%) | 6,901 | 473 | 11 | 6.3× |
| `subfinder` | 15 | 0 | 3,373 | 385 | 0 | 1.0× |
| `assetfinder` | 39 | 0 | 3,472 | 211 | 9 | 1.2× |
| `hackertarget` | 38 | 20 (53%) | 851 | 133 | 0 | 1.0× |
| `fierce` | 17 | 0 | 185 | 116 | 26 | 1.1× |
| `ct` | 41 | 22 (54%) | 72,028 | 108 | 0 | 31.8× |
| `urlscan` | 38 | 0 | 1,236 | 70 | 0 | 7.6× |
| `wayback` | 38 | 13 (34%) | 110,915 | 8 | 1 | **4,974.6×** |
| `amass` | 35 | 16 (46%) | 57 | 0 | 0 | — |
| `anubis` | 36 | **36 (100%)** | 0 | 0 | 0 | — |
| `sublist3r` | 23 | **23 (100%)** | 0 | 0 | 0 | — |

**What is already good (do not touch):** output stability (upstox 297–300 across 14 runs, 1.0% spread; cleric.ai 82–84, 2.4%); coverage (both API hosts the evidence layer found were found by enumeration — 0 missed); corroboration (59 of 63 alive hosts confirmed by 2+ sources, only 4 by a single source); the wildcard stop (on catch-all domains, live-DNS sources are skipped with the reason recorded); failure visibility (every source error is recorded with its message); scope exclusions (163 of 300 upstox hosts excluded before any request).

**Failure taxonomy:** `anubis` HTTP 403 (36/36); `sublist3r` Python traceback at import (23/23); `hackertarget` "API count exceeded - Increase Quota with Membership" (20/38, a paid-quota wall); `ct` HTTP 502 (22/41); `amass` 3-minute timeout (16/35); `dnsrecon` "output file not found" (9/23 — the tool's own invocation is broken); `wayback` HTTP 502/503/504 (13/38); `certspotter` HTTP 4xx/5xx (4/40); `knockpy` decode error (3/23).

**The warning points at the wrong thing.** On upstox `776e`, `wayback` produced 4,999 of 5,732 records (87%) → the current record-share warning fires on it. But `wayback` contributed **1 of 300 names (0%)**. The source that actually carried the result, `subfinder-json`, supplied **298 of 300 names (99%)** from 298 records (5% of records) → no warning at all. The one case where the record heuristic was right (nokia, `subfinder-json/crtsh` = 27,700 of 54,221 records) was right by accident, not by design.

**The enum-level Wayback source is structurally broken, not merely low-yield.** `url=*.domain/*&collapse=urlkey` returns urlkeys in sort order, so the limit truncates at the apex's own archived paths. Measured live against `*.upstox.com/*`: `limit=200` → 2 distinct hosts (`upstox.com`, `www.upstox.com`); `limit=5000`, `20000`, `50000` → the same 2 hosts. `collapse=domainkey` is rejected (HTTP 400) — CDX has no hostname-collapse mode. One query took 6–60 s. The evidence layer (`internal/evidence/wayback.go`) already queries CDX **per host**, where it produced 21 useful API paths on `api.upstox.com`; that is where Wayback belongs.

**Fabricated candidates are real and measurable.** nokia.com produced 38,040 names, 10,283 of which carry an all-digit label, from one upstream's `crtsh` feed (`#.ops.software.nokia.com` alone = 6,068 names). **None** of the numeric ones was alive; 110 of 38,040 names were.

**The naive fix is unsafe.** Dropping every all-digit-label name estate-wide removes 10,206 names but also **5 genuinely alive hosts**: `202.tracking.e360.salesforce.com`, `16090032.iot.test.odoo.com`, `375890188827852934.my.auvik.com`, `2005.tevaintranet--ntedev.cs51.my.salesforce.com`, `wildcard.iad.001.sf.code-builder-stg.platform.salesforce.com`. Corroboration does not separate them either — the fabricated ones are found by **two** sources. What separates them is DNS: the fabricated names do not exist.

**Historical data loss (not a live bug).** 33 of 45 scans report `unique: 299` but store **zero** `scan_names` rows. The correlation is exact: every scan created before `2026-10-18T08:59` lost its rows, every scan after kept them. Cause: the 2026-10-18 corruption recovery — the pre-recovery copy still has the table but is itself unreadable. Consequence: per-name provenance exists for only 12 scans, which is why the source-contribution analysis could only run on those.

**Boundary finding — stage 2, but it inflates stage 1's apparent yield.** The wildcard clone filter under-fires. On wildcarded domains, alive hosts share one `response_hash` in groups of 5+ but are not marked `wildcard_clone`: crowdin **88 of 104** alive share one hash with 0 marked; odoo 229 alive in shared groups with 6 marked; freshworks 82 in shared groups with 322 marked. (Host rows carry `response_hash`, not `body_hash` — an earlier reading of mine used the wrong field and has been corrected.)

---

## 2. Decisions

| # | Decision | Rationale | Rejected alternative |
|---|---|---|---|
| D1 | Report and warn on **names** (contributed / sole-source), not records | The record share named the wrong source in 13 of 15 cases | Keeping the record-share warning: it is a false positive on `wayback` and blind to `subfinder-json` |
| D2 | Add a **tool health check** so "available" means "runs" | `sublist3r` is reported `available: true` while failing 100% of runs | A static "known broken" list: it goes stale the moment the tool is reinstalled |
| D3 | **Default source set** = recommended set only | 15 sources run per scan today; 3 never work, 3 more fail 43–54% | Unchecking in the UI only: the API's no-selection default (`buildSources`) would still run everything |
| D4 | **Retire the enum-level Wayback source** from the advertised set; keep the constructor for stored scan options | It enumerates 2 hosts per query, 4,974 records per name, and up to 60 s per query | Dropping the constructor: a rescan of a stored scan naming `wayback` would fail to build its sources |
| D5 | Drop an all-digit-label candidate **only on authoritative NXDOMAIN** | A name that does not exist can never become an alive host, so the filter is lossless by construction | The name-shape filter: loses 5 real alive hosts. A family-size heuristic: safe on the estate we have, but a guess; the DNS check is evidence |
| D6 | Keep every dropped name **counted and reported** in the summary and a scan warning | "A partial result that looks complete is worse than an error" (enum package doc) | Dropping silently |
| D7 | `Unlimited` lifts the DNS filter | Unlimited already means "coverage over ceilings" | A separate scan option: another flag, another UI control, another doc |
| D8 | Fix the wildcard clone filter in stage 2 | "alive" on a catch-all domain is currently inflated, which flatters stage 1's yield | Leaving it: the "alive" baseline for every measurement stays suspect |

**Explicitly not doing:** a separate stage-2 *probe budget*. The live stage already pays dead candidates cheaply (DNS failure = dead, no HTTP request), so a cap would risk losing real hosts for little saving. Task 4 removes the waste at the source instead.

**Explicitly not doing:** recovering per-name provenance for the 33 pre-10-18 scans. It would need 33 re-scans' worth of traffic to rebuild history nobody is using.

---

## Global Constraints

- **Stdlib only.** No new module dependencies in `go.mod`. Everything here is `net`, `strings`, `sort`, `context`.
- **Never mask, truncate or redact a stored value.** The enum summary gains counts, not filtered values.
- **Pinned test for every behaviour change.** Each task below ends with a test that fails before the change and passes after.
- **Scope and safety guards stay intact.** Nothing here touches netguard, rate limits or the published-scope exclusion path.
- **The user runs scans.** This plan ships code and tests; it does not start a scan. Live verification is a read-only query against the already-running dashboard.
- **Linux/WSL is the runtime; Windows is compile-only.** `CGO_ENABLED=0 go test ./...` must pass on Windows; the full suite runs in WSL.
- **Docs are part of the deliverable.** `AGENTS.md` and `docs/PROJECT-CHANGELOG.md` are updated in Task 7, not left to a later pass.
- **The dashboard UI is embedded at build time.** Any UI change needs a rebuild + restart before it is visible.

## Review Focus

The five conditions most likely to bite a user, each pinned by a test in the task that owns the code:

1. **A legitimate host with a numeric label** (`202.tracking.e360.salesforce.com`) must survive the filter. → Task 4 test.
2. **A transient DNS failure must not delete a candidate.** Only authoritative NXDOMAIN may drop one; a timeout keeps the name. → Task 4 test.
3. **A source that returns thousands of records for one name** must not dominate the reported metrics or trigger a warning. → Task 1 test.
4. **A stored scan whose options name a retired source** must still build its sources (no error, no crash). → Task 3 test.
5. **A tool whose binary exists but does not run** must not be reported as available or pre-checked. → Task 2 test.

---

## File Structure

| File | Responsibility |
|---|---|
| `internal/enum/enum.go` | merge → filter → count → warn. Owns `Result`, `Counts`, `DiscoverOptions`, the merge index and the warning rules. |
| `internal/enum/fabrication.go` | **New.** The all-digit-label test, the DNS-verified drop, the family report. One responsibility: decide which candidates are provably absent. |
| `internal/enum/registry.go` | Which sources exist (`PassiveSources`), which run by default (`RecommendedPassiveSources`, `RecommendedTools`). |
| `internal/enum/tools.go` | `ToolSpec` registry, `ReportToolStatus`, and the new health probe. |
| `internal/enum/tools_kali.go` | Kali apt tools: `KaliSources`, `NewKaliSource`, `ReportKaliToolStatus`. |
| `internal/enum/sources_free.go` | Passive HTTP sources. The Wayback source is deprecated here (Task 3). |
| `internal/platform/runner.go` | `buildSources` (default set), `persistEnum` (summary), `runEnum` (filter wiring). |
| `internal/platform/types.go` | `EnumSummary` — the persisted shape of the new counters. |
| `internal/live/live.go` | The wildcard clone classification (Task 5). |
| `cmd/serve/handlers_admin.go` | `/api/tools` — the new `recommended` sets and the health field. |
| `cmd/serve/ui/app.js` | Source checkboxes (recommended-only) and the new summary counters. |

New test files: `internal/enum/fabrication_test.go`, `internal/enum/metrics_test.go`, `internal/live/wildcard_clone_test.go` (or additions to existing test files in the same package).

---

### Task 1: Name-based quality counters and warnings

**Files:**
- Modify: `internal/enum/enum.go` (`Result`, `Counts`, `merge`, `finalise`, `warn`)
- Modify: `internal/platform/types.go` (`EnumSummary`)
- Modify: `internal/platform/runner.go` (`enumSummaryFrom`)
- Test: `internal/enum/metrics_test.go` (new)

**Interfaces:**
- Consumes: nothing new.
- Produces:
  ```go
  // internal/enum/enum.go
  type Counts struct {
      Collected int
      Unique int
      ExcludedAsWildcard int
      ExcludedAsApex int
      ExcludedOutOfDomain int
      Confirmed int   // names found by 2+ sources
      Sole     int   // names found by exactly one source
  }
  // Result gains:
  SourceNameCounts map[string]int // names each source contributed to the final set
  SourceSoleCounts map[string]int // names only that source found
  ```
  ```go
  // internal/platform/types.go
  type EnumSummary struct {
      Wildcarded bool
      Counts map[string]int
      SourceCounts map[string]int
      UpstreamCounts map[string]int
      SourceNameCounts map[string]int `json:"source_name_counts,omitempty"`
      SourceSoleCounts map[string]int `json:"source_sole_counts,omitempty"`
      SourceErrors []any
      SkippedSources []any
  }
  ```
  `enumSummaryFrom(enumRes)` copies the two new maps into the summary.

- [ ] **Step 1: Write the failing test** in `internal/enum/metrics_test.go`, reusing the existing `stub` source in `internal/enum/enum_test.go` (a `stub{names, label, dns, err}` implements `Source`):

  ```go
  func TestQualityCountersMeasureNamesNotRecords(t *testing.T) {
      // "flood" returns 5,000 copies of one name; "real" returns that name plus two more.
      flood := stub{names: append([]string{"a.example.com"}, repeat("a.example.com", 4999)...), label: "flood"}
      real := stub{names: []string{"a.example.com", "b.example.com", "c.example.com"}, label: "real"}
      res, err := Discover(context.Background(), "example.com", []Source{flood, real}, wildcardDNS{})
      if err != nil { t.Fatal(err) }
      if got := res.Counts.Unique; got != 3 { t.Errorf("Unique = %d, want 3", got) }
      if got := res.Counts.Confirmed; got != 1 { t.Errorf("Confirmed = %d, want 1 (a.example.com)", got) }
      if got := res.Counts.Sole; got != 2 { t.Errorf("Sole = %d, want 2", got) }
      if got := res.SourceNameCounts["real"]; got != 3 { t.Errorf("SourceNameCounts[real] = %d, want 3", got) }
      if got := res.SourceSoleCounts["real"]; got != 2 { t.Errorf("SourceSoleCounts[real] = %d, want 2", got) }
      if got := res.SourceSoleCounts["flood"]; got != 0 { t.Errorf("SourceSoleCounts[flood] = %d, want 0", got) }
      // The flood source must not be named by a warning: it contributed 0 sole names.
      for _, w := range res.Warnings {
          if strings.Contains(w, "flood") { t.Errorf("warning names the record-flood source: %q", w) }
      }
      // The source that supplied names alone must be named.
      found := false
      for _, w := range res.Warnings { if strings.Contains(w, "real") { found = true } }
      if !found { t.Errorf("no warning for the source carrying sole names: %v", res.Warnings) }
  }
  ```
  The warning rule the test pins: a source is named when it contributed **more than half of the sole-source names** and at least 5 of them. The record-share rule is removed, so "flood" (5,000 records, 0 sole names) is never named.

- [ ] **Step 2: Run the test to verify it fails**

  Run: `go test ./internal/enum -run TestQualityCountersMeasureNamesNotRecords -v`
  Expected: FAIL — `res.Counts.Confirmed` does not exist (compile error).

- [ ] **Step 3: Implement the counters** in `internal/enum/enum.go`:
  - `merge` already appends a source to `res.Names[i].Sources` on a duplicate. After all sources are merged, compute in `finalise`: for each name, `len(name.Sources)` → 1 ⇒ `Sole++`, ≥2 ⇒ `Confirmed++`; and for each source, `SourceNameCounts[src]++` per name it appears in, `SourceSoleCounts[src]++` per name where it is the only source.
  - Replace the source record-share warning in `warn` with the sole-name-share rule (source owns > half of the sole names and ≥5 of them). **Keep** the upstream record-share warning — it is the one that correctly caught nokia's `crtsh` flood.
  - The new warning text names the source, the count and the share, e.g. `source "subfinder-json" supplied 27560 of 27573 names no other source confirmed; check its upstream breakdown before trusting these names`.
  - `finalise` sets `Counts.Unique = len(res.Names)` as today, plus `Counts.Confirmed` and `Counts.Sole`.
  - `enumSummaryFrom` copies `SourceNameCounts` and `SourceSoleCounts` into `EnumSummary`, and `Counts["confirmed"]` / `Counts["sole"]`.

- [ ] **Step 4: Run the test to verify it passes**

  Run: `go test ./internal/enum -count=1`
  Expected: PASS (the whole enum package, not just the new test).

- [ ] **Step 5: Run the platform tests that persist the summary**

  Run: `go test ./internal/platform -count=1`
  Expected: PASS.

- [ ] **Step 6: Commit**

  ```bash
  git add internal/enum/enum.go internal/enum/metrics_test.go internal/platform/types.go internal/platform/runner.go
  git commit -m "feat(enum): report name-based quality counters and warn on uncorroborated names"
  ```

---

### Task 2: Recommended default source set and tool health

**Files:**
- Modify: `internal/enum/registry.go` (`PassiveSources`, new `RecommendedPassiveSources`, `RecommendedTools`)
- Modify: `internal/enum/tools.go` (`ToolStatus`, `ReportToolStatus`, new health probe)
- Modify: `internal/enum/tools_kali.go` (`KaliToolStatus`, `ReportKaliToolStatus`)
- Modify: `internal/platform/runner.go` (`buildSources` default branch)
- Modify: `cmd/serve/handlers_admin.go` (`handleTools` payload)
- Modify: `cmd/serve/ui/app.js` (source checkboxes)
- Test: `internal/enum/tools_test.go` (additions)

**Interfaces:**
- Consumes: nothing from Task 1.
- Produces:
  ```go
  // internal/enum/registry.go
  var RecommendedPassiveSources = []string{"certspotter", "urlscan"}
  var RecommendedTools = []string{"subfinder-json", "assetfinder", "findomain", "knockpy", "fierce"}
  ```
  ```go
  // internal/enum/tools.go
  type ToolStatus struct {
      Name string
      Available bool
      Path string
      Resolves bool
      Install string
      Error string
      FoundElsewhere string
      Working bool          // NEW: the binary runs
      WorkingError string   // NEW: why it does not
  }
  // same two fields on KaliToolStatus
  ```
  `handleTools` gains `"recommended": {"passive": [...], "tools": [...]}`.

- [ ] **Step 1: Write the failing test** in `internal/enum/tools_test.go`:

  ```go
  func TestRecommendedSetExcludesDeadSources(t *testing.T) {
      for _, dead := range []string{"anubis", "sublist3r", "amass", "wayback", "subfinder"} {
          if contains(RecommendedPassiveSources, dead) || contains(RecommendedTools, dead) {
              t.Errorf("%s must not be in the recommended set", dead)
          }
      }
      if len(RecommendedPassiveSources) == 0 || len(RecommendedTools) == 0 {
          t.Fatal("recommended set must not be empty")
      }
  }

  func TestToolStatusReportsBrokenBinaryAsNotWorking(t *testing.T) {
      // A runner whose Run always fails stands in for a tool that exists but crashes.
      st := reportToolStatusWith(fakeRunner{runErr: errors.New("Traceback (most recent call last)")})
      if st.Working { t.Error("Working = true for a tool that fails to run") }
      if st.WorkingError == "" { t.Error("WorkingError must carry the reason") }
  }
  ```
  The health probe is: run the tool with its normal arguments against `example.invalid` (RFC 2606, never resolvable) under a 10 s timeout; a non-zero exit or a `Traceback` in stderr ⇒ `Working=false` with the stderr tail. The result is cached for 10 minutes so `/api/tools` stays fast.

- [ ] **Step 2: Run the test to verify it fails**

  Run: `go test ./internal/enum -run 'TestRecommendedSet|TestToolStatusReportsBroken' -v`
  Expected: FAIL — `RecommendedPassiveSources` undefined.

- [ ] **Step 3: Implement**:
  - `registry.go`: add the two recommended lists with the comment recording *why* each exclusion was made (measured failure rate, and the one host `wayback` uniquely found).
  - `runner.go` `buildSources`: the no-selection default becomes `sources = RecommendedPassiveSources`, `tools = RecommendedTools` instead of `enum.PassiveSources` + `enum.AllDashboardToolNames()`. **The stored-options path is untouched** — a scan whose saved options name `wayback` or `sublist3r` still builds them.
  - `tools.go` / `tools_kali.go`: add `Working` / `WorkingError`, the health probe and the 10-minute cache. The probe is skipped when the binary is not on PATH (`Available=false` already says it is missing).
  - `handlers_admin.go`: add the `recommended` map to the payload.
  - `app.js`: a passive/tool checkbox is `checked` only when its name is in the recommended set; everything stays selectable. The health field renders as a third state ("broken") next to "ok"/"missing", and a broken tool is not pre-checked.

- [ ] **Step 4: Run the tests to verify they pass**

  Run: `go test ./internal/enum ./internal/platform ./cmd/serve -count=1`
  Expected: PASS.

- [ ] **Step 5: Verify the served payload by hand**

  Run: `curl -s http://127.0.0.1:8080/api/tools`
  Expected: `recommended.passive` = `["certspotter","urlscan"]`, `recommended.tools` = the five recommended tools, and `sublist3r` present with `"working": false` and a `WorkingError` naming the traceback. (Requires the dashboard to be rebuilt and restarted — see Task 7 Step 4.)

- [ ] **Step 6: Commit**

  ```bash
  git add internal/enum/registry.go internal/enum/tools.go internal/enum/tools_kali.go internal/enum/tools_test.go internal/platform/runner.go cmd/serve/handlers_admin.go cmd/serve/ui/app.js
  git commit -m "feat(enum): run only the recommended source set by default and report tools that do not run"
  ```

---

### Task 3: Retire the enum-level Wayback source

**Files:**
- Modify: `internal/enum/registry.go` (`PassiveSources`)
- Modify: `internal/enum/sources_free.go` (the `WaybackSource` type → deprecated)
- Test: `internal/enum/registry_test.go` (new) or additions to `internal/enum/enum_test.go`

**Interfaces:**
- Consumes: nothing.
- Produces: `PassiveSources` no longer advertises `"wayback"`. `NewPassiveSource("wayback")` **keeps working** — a stored scan's options may name it.

- [ ] **Step 1: Write the failing test**

  ```go
  func TestWaybackIsNotAdvertisedButStillConstructible(t *testing.T) {
      for _, name := range PassiveSources {
          if name == "wayback" { t.Error("wayback must not be advertised as a selectable source") }
      }
      src, err := NewPassiveSource("wayback")
      if err != nil { t.Fatalf("stored options naming wayback must still build: %v", err) }
      if src.Name() != "wayback" { t.Errorf("Name = %q, want wayback", src.Name()) }
  }
  ```

- [ ] **Step 2: Run the test to verify it fails**

  Run: `go test ./internal/enum -run TestWaybackIsNotAdvertised -v`
  Expected: FAIL — `wayback` is still in `PassiveSources`.

- [ ] **Step 3: Implement**
  - Remove `"wayback"` from `PassiveSources` in `registry.go`.
  - Mark `WaybackSource` in `sources_free.go` deprecated, with a comment recording the measurement: the wildcard CDX query returns 2 distinct hosts at any limit, `collapse=domainkey` is rejected (HTTP 400), one query costs 6–60 s, and the per-host CDX client in `internal/evidence/wayback.go` is where Wayback is used.
  - Do **not** delete the type or the constructor: `buildSources` resolves stored scan options through `NewPassiveSource`, and a rescan of an old scan naming `wayback` would fail to build its sources.

- [ ] **Step 4: Run the test to verify it passes**

  Run: `go test ./internal/enum -count=1`
  Expected: PASS.

- [ ] **Step 5: Commit**

  ```bash
  git add internal/enum/registry.go internal/enum/sources_free.go internal/enum/registry_test.go
  git commit -m "feat(enum): retire the wildcard CDX source from the selectable set"
  ```

---

### Task 4: DNS-verified drop of all-digit-label candidates

**Files:**
- Create: `internal/enum/fabrication.go`
- Modify: `internal/enum/enum.go` (`DiscoverOptions`, `DiscoverWithProgressOpts` — apply the filter between merge and `finalise`)
- Modify: `internal/platform/runner.go` (`runEnum` — pass `KeepUnresolvable` from `opts.Unlimited`)
- Test: `internal/enum/fabrication_test.go` (new)

**Interfaces:**
- Consumes: `enum.Resolver` (already aliased to `dns.Resolver` in `enum.go`).
- Produces:
  ```go
  // internal/enum/fabrication.go
  // FilterReport records what the filter did. Nothing is dropped silently.
  type FilterReport struct {
      Candidates int           `json:"candidates"`
      Dropped    int           `json:"dropped"`
      Kept       int           `json:"kept"`
      Families   []FamilyReport `json:"families,omitempty"`
  }
  type FamilyReport struct {
      Template string   `json:"template"`
      Size     int      `json:"size"`
      Dropped  int      `json:"dropped"`
      Sources  []string `json:"sources,omitempty"`
  }
  // FilterOptions tunes the pass.
  type FilterOptions struct {
      MaxLookups   int
      LookupTimeout time.Duration
  }
  // FilterUnresolvable drops candidate names whose DNS lookup failed
  // authoritatively. It returns the kept names and the report.
  func FilterUnresolvable(ctx context.Context, names []Name, r Resolver, opt FilterOptions) (kept []Name, report FilterReport)
  // FamilyKey collapses a run of consecutive all-digit labels into "#".
  func FamilyKey(name string) string
  // HasNumericLabel reports whether any label of name is entirely digits.
  func HasNumericLabel(name string) bool
  ```
  `Result` gains `Dropped FilterReport`; `DiscoverOptions` gains `KeepUnresolvable bool`.

- [ ] **Step 1: Write the failing tests** in `internal/enum/fabrication_test.go`:

  ```go
  func TestFilterUnresolvableKeepsLiveNumericHost(t *testing.T) {
      // "202.tracking.e360.salesforce.com" is a real host with a numeric label.
      names := []Name{{Name: "202.tracking.e360.salesforce.com", Sources: []string{"knockpy"}}}
      kept, report := FilterUnresolvable(context.Background(), names, resolvingDNS{}, FilterOptions{})
      if len(kept) != 1 { t.Fatalf("kept = %d, want 1 (a live numeric host must survive)", len(kept)) }
      if report.Dropped != 0 { t.Errorf("Dropped = %d, want 0", report.Dropped) }
  }

  func TestFilterUnresolvableDropsAuthoritativelyAbsentName(t *testing.T) {
      names := []Name{{Name: "0.100.ops.software.nokia.com", Sources: []string{"subfinder-json"}}}
      kept, report := FilterUnresolvable(context.Background(), names, notFoundDNS{}, FilterOptions{})
      if len(kept) != 0 { t.Fatalf("kept = %d, want 0", len(kept)) }
      if report.Dropped != 1 || report.Candidates != 1 { t.Errorf("report = %+v", report) }
      if len(report.Families) != 1 || report.Families[0].Template != "#.ops.software.nokia.com" {
          t.Errorf("families = %+v, want the masked template", report.Families)
      }
  }

  func TestFilterUnresolvableKeepsNameOnTransientFailure(t *testing.T) {
      // A timeout is not proof of absence: the name must survive.
      names := []Name{{Name: "5.cloud1.nokia.com", Sources: []string{"subfinder-json"}}}
      kept, _ := FilterUnresolvable(context.Background(), names, timeoutDNS{}, FilterOptions{})
      if len(kept) != 1 { t.Fatalf("kept = %d, want 1 (a timeout must not delete a candidate)", len(kept)) }
  }

  func TestFilterUnresolvableIgnoresNamesWithoutNumericLabel(t *testing.T) {
      names := []Name{{Name: "api-v2.upstox.com", Sources: []string{"findomain"}}}
      kept, report := FilterUnresolvable(context.Background(), names, notFoundDNS{}, FilterOptions{})
      if len(kept) != 1 { t.Fatalf("kept = %d, want 1", len(kept)) }
      if report.Candidates != 0 { t.Errorf("Candidates = %d, want 0", report.Candidates) }
  }
  ```
  The three resolver stubs are local to the test file: `resolvingDNS` returns an IP, `notFoundDNS` returns `&net.DNSError{IsNotFound: true}`, `timeoutDNS` returns `&net.DNSError{IsTimeout: true}`.

- [ ] **Step 2: Run the tests to verify they fail**

  Run: `go test ./internal/enum -run TestFilterUnresolvable -v`
  Expected: FAIL — `FilterUnresolvable` undefined.

- [ ] **Step 3: Implement** in `internal/enum/fabrication.go`:
  - `HasNumericLabel(name)`: true when any dot-separated label is entirely digits. A label of `"0"` counts (nokia's `0.cloud1…` family is caught this way).
  - `FamilyKey(name)`: collapse each **run** of consecutive all-digit labels into a single `"#"` label, so `#.92.#.127.ops.software.nokia.com` and `0.cloud1.xpress.nokia.com` group by their shape rather than by each combination.
  - `FilterUnresolvable`: select candidates (`HasNumericLabel`), resolve each with the injected `Resolver` under `LookupTimeout` (default 3 s). Classify the error: authoritative ⇒ `*net.DNSError` with `IsNotFound` ⇒ the name does not exist ⇒ **drop**; anything else (timeout, temporary failure, resolver error) ⇒ **keep**. A name that resolves to at least one address is kept. Record the dropped names per family in `FilterReport.Families` (template, size, dropped count, sources).
  - `DiscoverWithProgressOpts`: after the merge loop and before `finalise`, call the filter unless `opts.KeepUnresolvable` or `opts.Unlimited`. `finalise` then computes `Counts.Unique` over the kept names, so the unique count reflects the filter. `Counts` gains `"dropped_unresolvable"`.
  - `runner.go` `runEnum`: pass `enum.DiscoverOptions{Unlimited: opts.Unlimited, KeepUnresolvable: opts.Unlimited}` — the scan's `unlimited` flag lifts the filter (D7). No new scan option.
  - Add a scan warning when anything was dropped, e.g. `dropped 10176 candidate name(s) that carry a numeric label and do not exist in DNS; the largest family was #.ops.software.nokia.com (6068 names)`.

- [ ] **Step 4: Run the tests to verify they pass**

  Run: `go test ./internal/enum -count=1`
  Expected: PASS.

- [ ] **Step 5: Run the platform tests**

  Run: `go test ./internal/platform -count=1`
  Expected: PASS.

- [ ] **Step 6: Commit**

  ```bash
  git add internal/enum/fabrication.go internal/enum/fabrication_test.go internal/enum/enum.go internal/platform/runner.go
  git commit -m "feat(enum): drop numeric-label candidates that DNS proves do not exist"
  ```

---

### Task 5: Wildcard clone classification

**Files:**
- Modify: `internal/live/live.go` (the clone decision in `probeOne` / `finalise`)
- Test: `internal/live/live_classify_test.go` (additions) or a new `internal/live/wildcard_clone_test.go`

**Interfaces:**
- Consumes: nothing from the enum tasks. The clone rule needs the response hash, which `live.Host` already carries (`ResponseHash`).
- Produces: alive hosts that share a response hash with many peers **on a wildcarded domain** are recorded with status `wildcard_clone` instead of `alive`.

- [ ] **Step 1: Write the failing test**

  ```go
  func TestWildcardedDomainMarksSharedResponseHostsAsClones(t *testing.T) {
      // 8 hosts answered with the identical body on a wildcarded domain.
      // They must not be reported as 8 distinct live hosts.
      res := ... // drive probeOne over a stub server that returns the same body for every host
      for _, h := range res.Hosts {
          if h.Status == "alive" { t.Errorf("%s reported alive, want wildcard_clone", h.Host) }
      }
  }
  ```
  The test drives the existing `probeOne` path with the same stub server the file's other tests use, so the clone decision is exercised through the real code path rather than a re-implementation.

- [ ] **Step 2: Run the test to verify it fails**

  Run: `go test ./internal/live -run TestWildcardedDomainMarksShared -v`
  Expected: FAIL — the hosts are reported `alive`.

- [ ] **Step 3: Implement**:
  - In `live`, when the domain has a wildcard profile, treat an alive host whose `ResponseHash` equals the profile's fingerprint hash **and** whose HTTP status and content length match the profile as a clone. The wildcard profile already carries status code, response hash and content length (`WildcardProfile`); the clone decision is "hash and length match the profile" — no peer-count heuristic, so a real estate of identical landing pages on a non-wildcarded domain is untouched.
  - Keep the current `isWildcardDNSMatch` (a name that resolves into the wildcard's IP range) as the first rule; the response-hash rule is the second.
  - Only apply the second rule when the wildcard probe said the domain is a catch-all (`wildcarded`). A non-wildcarded domain with many hosts sharing one hash (crowdin-like) keeps its current behaviour.

- [ ] **Step 4: Run the test to verify it passes**

  Run: `go test ./internal/live -count=1`
  Expected: PASS.

- [ ] **Step 5: Commit**

  ```bash
  git add internal/live/live.go internal/live/wildcard_clone_test.go
  git commit -m "fix(live): mark hosts sharing the wildcard response as clones"
  ```

---

### Task 6: Surface the new counters in the dashboard

**Files:**
- Modify: `cmd/serve/ui/app.js` (the scan detail summary line and the source panel)
- Modify: `cmd/serve/contract_test.go` (assert the new fields are present in the scan payload)

**Interfaces:**
- Consumes: Task 1's `EnumSummary` fields (`source_name_counts`, `source_sole_counts`, `counts.confirmed`, `counts.sole`, `counts.dropped_unresolvable`) and Task 2's `/api/tools` `recommended` map.
- Produces: no new API. The dashboard renders what the summary already carries.

- [ ] **Step 1: Write the failing test** in `cmd/serve/contract_test.go`: create a scan, save an enum summary carrying `source_name_counts` and `counts.confirmed`, fetch `GET /api/scans/{id}`, and assert the fields survive the round trip. Run: `go test ./cmd/serve -run TestAPIContract -v` — Expected: FAIL until the summary type carries them (Task 1 provides that; this test pins the wire shape).

- [ ] **Step 2: Implement** in `app.js`: on the scan page, show `names` (unique), `confirmed` (2+ sources) and `sole` (1 source) next to the existing counts, and show a warning banner when `dropped_unresolvable > 0` naming the count. In the source panel, show each source's **name** count and **sole** count, not its record count, and mark a source whose sole share dominates.

- [ ] **Step 3: Run the tests**

  Run: `go test ./cmd/serve -count=1` and `node --check cmd/serve/ui/app.js`
  Expected: PASS.

- [ ] **Step 4: Commit**

  ```bash
  git add cmd/serve/ui/app.js cmd/serve/contract_test.go
  git commit -m "feat(ui): show name-based enumeration quality in the scan summary"
  ```

---

### Task 7: Documentation and the live rebuild

**Files:**
- Create: `docs/ENUM_STAGE_PLAN.md` (this plan, copied from the plans directory)
- Modify: `AGENTS.md` (the new stage-1 rules, next to the existing pipeline rules)
- Modify: `docs/PROJECT-CHANGELOG.md` (new §3.49)
- Modify: `README.md` (the enumeration section and the API table)
- Modify: `README_UI.md` (the scan-detail data-flow table)

**Interfaces:**
- Consumes: every task above.
- Produces: no code.

- [ ] **Step 1: Copy the plan into the repo**

  ```bash
  cp ~/.commandcode/plans/ENUM_STAGE_PLAN.md docs/ENUM_STAGE_PLAN.md
  ```

- [ ] **Step 2: Write the changelog entry** — §3.49 "Enumeration stage: honest metrics, a recommended source set, and DNS-verified candidate pruning". It must carry: the measured before/after (sources run per scan 15 → 7; names dropped and alive hosts lost = 0; the warning that used to name `wayback`), the rule that NXDOMAIN is the only authority for absence, the rule that `Unlimited` lifts the filter, and the decision **not** to ship the name-shape filter (with the 5 alive hosts it would have lost).

- [ ] **Step 3: Update `AGENTS.md`** with the rules a future session must not break: the name-based warning basis; "a candidate is dropped only on authoritative NXDOMAIN"; "the recommended source set is the default; stored options still build retired sources"; "`Unlimited` lifts the numeric filter"; "the enum summary must report every drop".

- [ ] **Step 4: Update `README.md`** (enumeration section + the API table rows for `/api/tools` and the scan summary) and `README_UI.md` (the scan-detail data-flow row for the enum summary).

- [ ] **Step 5: Rebuild and restart the dashboard, then verify by hand**

  ```bash
  # in WSL
  cd /mnt/d/JS_SCANNER && go build -o /tmp/jsscan-serve ./cmd/serve
  # stop the running instance, then: bash _start_serve.sh
  ```
  Then, against the running dashboard:
  ```bash
  curl -s http://127.0.0.1:8080/api/tools | head -40
  curl -s "http://127.0.0.1:8080/api/scans/776ea43bb1fcc10010332295a366347a" | grep -o '"confirmed":[0-9]*'
  ```
  Expected: the `recommended` sets are present; `sublist3r` shows `working: false`.

- [ ] **Step 6: Run the full verification set**

  ```bash
  # Windows (compile-only)
  CGO_ENABLED=0 go test ./... -count=1
  # WSL (full suite)
  go test ./... -count=1
  go vet ./...
  # harness
  node harness/tests/extension-smoke.mjs
  ```
  Expected: all green. A platform test flake (`TempDir RemoveAll cleanup: directory is not empty`) is known on Windows and is a rerun, not a regression — confirm by rerunning the single test.

- [ ] **Step 7: Commit**

  ```bash
  git add AGENTS.md docs/PROJECT-CHANGELOG.md docs/ENUM_STAGE_PLAN.md README.md README_UI.md
  git commit -m "docs: record the enumeration reliability batch"
  ```

---

## Self-review

**1. Spec coverage.** Every gap from the review maps to a task: A1/A2/A3 → Task 1 (name-based counters; the evidence layer's `unique_operations` already exists from §3.47, so nothing is duplicated); B1/B2/B3 → Task 4 (DNS-verified, with the name-shape filter explicitly rejected); C1–C3/C8/E1 → Task 2; D → Task 3; F1 → §2 "not doing" (no code, with the reason); G1 → Task 5.

**2. Step scan.** Every step names a file, a signature or a test name, and a command. The two bodies deliberately left to the implementer are the error classification (a three-line `*net.DNSError.IsNotFound` check) and the family-key masking (defined by its example output, which the test pins).

**3. Type consistency.** `Counts.Confirmed`/`Counts.Sole` are defined in Task 1 and read in Task 6; `SourceNameCounts`/`SourceSoleCounts` are defined in Task 1 and surfaced in Task 6; `FilterReport`/`FamilyReport` are defined in Task 4 and written into `EnumSummary.Counts` in Task 4; `RecommendedPassiveSources`/`RecommendedTools` are defined in Task 2 and read by `buildSources` and `handleTools` in the same task, and by `app.js` in Task 6.

**4. Review Focus.** Each of the five lines has a named test: (1) `TestFilterUnresolvableKeepsLiveNumericHost`; (2) `TestFilterUnresolvableKeepsNameOnTransientFailure`; (3) `TestQualityCountersMeasureNamesNotRecords`; (4) `TestWaybackIsNotAdvertisedButStillConstructible`; (5) `TestToolStatusReportsBrokenBinaryAsNotWorking`.

**5. Proportion.** The plan is longer than the code it describes in one place only — the measurement tables — and those are the evidence for the decisions, which the spec requires. The code itself is roughly: one new file (`fabrication.go`, ~120 lines), four edited files in `internal/enum`, one in `internal/live`, one in `internal/platform`, one in `cmd/serve`, plus the dashboard.

**Corrections made during planning.** (a) An earlier reading used `body_hash` on host rows; the column is `response_hash` — the clone numbers in §1 Background are re-measured. (b) The nokia fabrication is *not* only whole-numeric labels: `0.cloud1.xpress.nokia.com` carries the numeric label `0`, so the candidate test is "any label is entirely digits", not "a label of 2+ digits". (c) The stage-2 probe budget was dropped from the plan: the live stage already pays dead candidates with a DNS failure and no HTTP request, so a cap would risk real hosts for little saving; Task 4 removes the waste at the source instead.

## Execution Handoff

Plan complete and saved to `~/.commandcode/plans/ENUM_STAGE_PLAN.md`. Please review the plan. Does it capture what you want, and which approach should we use?

- **Subagent-driven** — a fresh subagent implements each task and a fresh reviewer checks it before the next starts, then a whole-branch review at the end. Most thorough; costs a fresh context per task and per review.
- **Native** — I implement every task myself in this session, then one fresh review of the whole branch at the end. Cheapest and fastest; no independent review until the end.

**For this plan I recommend Subagent-driven**, because the tasks are independent files in a Go package with pinned tests, the measurement claims (0 alive hosts lost) need an independent reviewer to re-derive from the stored scans, and Task 5 touches the live stage where a mistake is a real scan behaviour change. Does the plan capture what you want, and which approach should we use?
