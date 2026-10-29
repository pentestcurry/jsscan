# Platform module host — turn the JS Scanner dashboard into a multi-tool site

> **Status:** implemented 2026-10-27. Authored in the host's plans directory and
> copied here as the deliverable. Deviations from the plan are recorded in
> *As implemented* at the bottom; `docs/PLATFORM.md` is the standing contract and
> supersedes this file wherever they disagree.

**Goal:** introduce a module registry so the dashboard hosts *tools*, with the JS scanner as the first registered module, without changing one handler, one table, or one existing URL.

**Architecture:** a new dependency-free `internal/module` package owns a `Registry` of `Module` values. Each module declares a descriptor (id, name, summary, home hash) and mounts its own routes. The default module keeps the root paths; every other module is mounted under `/api/m/<id>`. `cmd/serve` registers the scanner as the default module, serves the registry at `GET /api/modules`, and the SPA gains a tool picker at `#/` with the scanner moving to `#/scan`.

**Tech stack:** Go stdlib only, Go 1.22+ `http.ServeMux` method patterns, the existing embedded SPA. No new dependency, no schema change, no pipeline change.

**Non-goals:** store ownership, per-module migrations, per-module agents, auth, public binding. All listed under *Not in this wave*.

---

## 1. Background — what the code looks like today (measured)

The seam is better than it first looks, and the coupling is narrower than it looks.

`cmd/serve/server.go:11` is one function, `routes(mux *http.ServeMux)`, that registers 90-ish literal patterns (`"GET /api/scans"`, `"POST /api/scans/{id}/resume"`, …) directly onto the mux. Handlers are methods on `*server` (`main.go:162`), so route table and handler set are fused to one struct — but the function *takes an external mux*, which is the hook a host needs. `setupUI(mux)` (`handlers_admin.go:76`) is already a separate mount step, and `main.go:104` already wraps the whole mux in `withLocalAccess`.

The store is scan-centric: 17 tables, 15 of them children of `scans` by convention only (no FKs anywhere), and `Store` is one concrete type with ~88 methods and no interfaces (`internal/platform/store.go:56`, `store_migrate.go:7`). Nothing in it needs to change for this wave — which is the point of picking the registry-only scope.

The UI is a single 4241-line IIFE (`ui/app.js:1`), hash-routed by `hashParts()` (`:337`) and `route()` (`:398`), with the chrome in `index.html:21-45` and `updateChrome(parts)` (`app.js:4163`) rewriting only the crumb text. `#/` renders the scan launch form via `renderHome()` (`app.js:422`, form id `start-form` at `:429`). All assets are root-absolute (`index.html:15`, `:75`), so **hash routing means the shell needs no server change at all**.

The pins that constrain this work: `contract_test.go:104` (`TestAPIContract`) and `handlers_notfound_test.go:22` pin the exact `/api/...` paths; `contract_test.go` (`TestDashboardExportsAndParams`) asserts `GET /` contains `"JS Scanner"` and `GET /assets/app.js` contains `"getElementById"`; `harness/tests/dashboard-smoke.mjs` drives the real router and asserts `#/` renders `start-form`. A grep for `module|plugin|registry|mount|/api/v1|capabilit` across all Go files returns **zero** platform infrastructure — the only `registry` hit is a JSON key in `/api/tools`, and `module-exports` is webpack data, not a platform concept.

Naming collision to avoid: the scan page already has a **"Modules" tab** meaning webpack source-map modules (`app.js:1554`, `renderModulesContent` `:2943`). The new concept is therefore called *tools* in the UI and `module` in Go.

## 2. Decisions

| # | Decision | Rationale | Rejected alternative |
|---|---|---|---|
| D1 | New package `internal/module` with `Registry`/`Module`/`Descriptor` | Zero deps, unit-testable without a server, names the domain directly | Putting the registry in `cmd/serve` — untestable without a DB and a mux |
| D2 | Modules prefix their own patterns with the `base` the host passes | One mux, no `StripPrefix`, no double-prefix bugs, works for in-process modules | Nested `ServeMux` + `StripPrefix` — produces `/api/m/jsscan/api/scans` |
| D3 | The default module mounts at the root (`base == ""`); all others at `/api/m/<id>` | Every pinned route, the SPA and the smoke rig keep working byte-identically | Moving the scanner to `/api/m/jsscan` now — breaks 82 test literals for no gain |
| D4 | Split `routes()` into `routesHost` + `routesJSScan`, with `routes()` = host + `registry.Mount` + UI | Keeps the single test entry point (`srv.routes(mux)`) so no test factory changes | Adding mount logic inside the existing body — re-entrant once the adapter calls back |
| D5 | `#/` becomes the tool picker; the launch form moves to `#/scan` | A platform home that is one tool's form is not a platform, and the next module forces this migration anyway | Keeping `#/` as the launch form — the switcher would then be decorative, and the migration debt moves to wave 2 |
| D6 | Platform brand is a `-brand` flag (default `Attack Surface Platform`) | Renaming must not need a code edit; the scanner keeps its own name | Hardcoding a platform name in the shell |
| D7 | No prefixed alias for the scanner in this wave | The alias would need the 90 literals rewritten or a double-`/api` URL; nothing consumes it | `/api/m/jsscan/api/...` compatibility alias |
| D8 | Store ownership stays undocumented-in-code; the rule lives in `docs/PLATFORM.md` | The chosen scope excludes store edits; a written rule plus a wave-2 list is honest | Adding a `Tables()` hook nothing calls |

## 3. Global constraints (bind every task)

Stdlib only — no new dependency without asking. Linux/WSL is the real runtime; Windows is `CGO_ENABLED=0` compile-only. Never mask, truncate or redact a finding. Loopback-only binding and `withLocalAccess` stay exactly as they are. `styles.css` is **append-only**. No schema change, no `internal/platform` edit, no `internal/crawl|secrets|enum` edit. Every behaviour change lands with a pinned test. A batch is not done until AGENTS.md, `docs/PROJECT-CHANGELOG.md`, README, README_UI and STATE-OF-PLAY are updated.

## 4. Review focus

The five things most likely to break: (1) the mux panic on a duplicate pattern if any module registers a path twice; (2) `routes()` re-entering itself through the adapter; (3) the `#/` → `#/scan` move silently breaking in-app links and the smoke test; (4) `updateChrome`/`document.title` showing the wrong crumb inside the picker; (5) the `/` assertion in `TestDashboardExportsAndParams` — it is a legitimate pin update, and it must be justified in the changelog, not quietly deleted.

## 5. File structure

| File | Change |
|---|---|
| `internal/module/module.go` | **new** — `Descriptor`, `Module`, `Registry`, `Mount` |
| `internal/module/module_test.go` | **new** — registry unit tests incl. a fake prefixed module |
| `cmd/serve/modules.go` | **new** — `jsscanModule` adapter, `newRegistry`, `handleModules` |
| `cmd/serve/modules_test.go` | **new** — descriptor + `/api/modules` tests |
| `cmd/serve/server.go` | split `routes` → `routesHost` + `routesJSScan`; `routes` mounts the registry |
| `cmd/serve/main.go` | `-brand` flag; `registry`, `brand` on `server` |
| `cmd/serve/contract_test.go` | pin `/api/modules`; retarget the `GET /` assertion |
| `cmd/serve/ui/index.html` | brand → platform, tool switcher, contextual nav |
| `cmd/serve/ui/app.js` | picker at `#/`, launch at `#/scan`, switcher render, chrome/title |
| `cmd/serve/ui/styles.css` | append switcher + picker styles |
| `harness/tests/dashboard-smoke.mjs` | `#/` → picker check, add `#/scan` → `start-form` check |
| `docs/PLATFORM.md` | **new** — module contract, ownership rules, how to add a tool |
| `docs/PLATFORM_MODULES_PLAN.md` | **new** — this plan, copied in |
| `docs/PROJECT-CHANGELOG.md` | new `§3.N` entry |
| `AGENTS.md`, `README.md`, `README_UI.md`, `docs/STATE-OF-PLAY.md` | platform section + module rule |

---

## 6. Tasks

### Task 1 — the registry package

**Files:** `internal/module/module.go`, `internal/module/module_test.go`

**Interfaces (produces):**

```go
package module

type Descriptor struct {
	ID      string `json:"id"`        // url-safe: "jsscan"
	Name    string `json:"name"`      // display: "JS Scanner"
	Summary string `json:"summary"`   // one line, for the picker
	Default bool   `json:"default"`   // mounted at the root paths
	Home    string `json:"home_href"` // hash route the switcher opens; "" = no UI
}

type Module interface {
	Descriptor() Descriptor
	// Register mounts this module's routes. base is "" for the default module
	// and "/api/m/<id>" otherwise; patterns must be prefixed with base.
	Register(mux *http.ServeMux, base string)
}

func NewRegistry() *Registry
func (r *Registry) Add(m Module) error            // empty/dup id, second default
func (r *Registry) Descriptors() []Descriptor      // registration order
func (r *Registry) Base(id string) string          // "" | "/api/m/<id>"
func (r *Registry) Mount(mux *http.ServeMux) error // Register per module
```

- [ ] **Step 1: failing test** — `TestRegistryMountsDefaultAtRoot` and `TestRegistryMountsPrefixedModule` build a fake `Module` whose `Register` calls `mux.HandleFunc("GET "+base+"/ping", …)`, mount via `NewRegistry().Add(fake).Mount(mux)`, and assert `GET /ping` (default) and `GET /api/m/fake/ping` both return 200.
- [ ] **Step 2: run** — `cd JS_SCANNER && go test ./internal/module/` → **FAIL** (`package not found`).
- [ ] **Step 3:** write `module.go` until green.
- [ ] **Step 4:** add `TestRegistryRejectsDuplicateID`, `TestRegistryRejectsSecondDefault`, `TestRegistryOrderIsStable`, `TestRegistryBase`.
- [ ] **Step 5:** green — `go test ./internal/module/` → **PASS**.

### Task 2 — wire the scanner in as the default module

**Files:** `cmd/serve/modules.go` (new), `cmd/serve/server.go`, `cmd/serve/main.go`

**Interfaces:**

```go
// cmd/serve/modules.go
func newRegistry(s *server) *module.Registry          // adds jsscanModule
type jsscanModule struct{ srv *server }               // Descriptor + Register
func (s *server) handleModules(w http.ResponseWriter, r *http.Request)

// cmd/serve/main.go — server gains two fields
registry *module.Registry
brand    string
```

`jsscanModule.Register(mux, base)` calls `m.srv.routesJSScan(mux)` when `base == ""` and returns immediately otherwise (D7).

- [ ] **Step 1:** rename the body of `routes` (`server.go:11-98`) to `routesJSScan`, leaving it byte-identical apart from the four host routes it no longer owns.
- [ ] **Step 2:** add `routesHost` holding `GET /api/health`, `GET /api/build`, `GET /api/debug/goroutines`, `GET /api/modules` (same literal paths as today).
- [ ] **Step 3:** new `routes` = lazily build `s.registry` if nil → `routesHost` → `registry.Mount(mux)` (log.Fatalf on error) → `setupUI(mux)`.
- [ ] **Step 4:** `main.go` — add `-brand` (default `"Attack Surface Platform"`), pass it into `run`, set `srv.brand`; nothing else in `run` changes.
- [ ] **Step 5:** existing suites still green — `go test ./cmd/serve/ -run 'TestAPIContract|TestLoopback|TestScanCRUD'` → **PASS**, and `TestUnknownScanIsAlwaysNotFound` still 404s all 18 id-scoped routes.

### Task 3 — the modules endpoint

**Files:** `cmd/serve/modules.go`, `cmd/serve/modules_test.go`, `cmd/serve/contract_test.go`

Wire shape (one fetch for the shell):

```json
{ "brand": "Attack Surface Platform",
  "modules": [{"id":"jsscan","name":"JS Scanner","summary":"…","default":true,"home_href":"#/scan"}] }
```

- [ ] **Step 1: failing test** — add to `TestAPIContract` a case `GET /api/modules` → 200 containing `"jsscan"` and `"default":true`; add `TestModulesEndpointListsOneDefault` in `modules_test.go` decoding the body and asserting exactly one module, `Default == true`, `Home == "#/scan"`.
- [ ] **Step 2: run** → **FAIL** (404).
- [ ] **Step 3:** implement `handleModules`; nil-normalise the slice (house rule — a nil slice must serialise as `[]`).
- [ ] **Step 4:** green.

### Task 4 — the shell: picker at `#/`, scanner at `#/scan`

**Files:** `cmd/serve/ui/index.html`, `cmd/serve/ui/app.js`, `cmd/serve/ui/styles.css`

- [ ] **Step 1:** `index.html` — brand becomes `{{BRAND}}`-free static "Tools" home link; add `<nav id="tool-nav">` with a `<select id="tool-switcher">` (or a button + list) above the existing nav; keep `id="app"`, keep both asset paths root-absolute; footer line becomes the platform + loopback note. **No server templating is added** — `handleIndex` keeps substituting only `{{BUILD}}`; the brand text is static and the switcher is filled by `app.js` from `/api/modules`.
- [ ] **Step 2:** `app.js` — `loadModules()` (single fetch, cached in `state.modules`, ~15 lines); `renderToolPicker()` as a new view (~45 lines, cards from the payload, each linking to `home_href`); in `route()` (`:398`) dispatch `parts.length === 0` to the picker and add `parts[0] === "scan" && parts.length === 1` → the existing `renderHome()`; retarget the brand link and the palette "New scan" action from `#/` to `#/scan`; extend `updateChrome(parts)` (`:4163`) so the nav shows Home / Tools outside the scanner and Launch scan / Run history / Agent inside it; extend the per-route `document.title` block (`:405`) with "Tools · <brand>".
- [ ] **Step 3:** `styles.css` — **append only**: `.tool-picker`, `.tool-card`, `.tool-switcher`, reusing existing tokens (`--surface`, `--line`, `--r-md`, `--shadow-sm`) and the existing `.panel`/`.badge` vocabulary.
- [ ] **Step 4:** deep links still work — `#/scan/{id}`, `#/history`, `#/agent` unchanged, and `sseViewMatches` (`:390`) is untouched because `parts[0]` is still `"scan"`.

### Task 5 — retarget the two pinned UI checks

**Files:** `harness/tests/dashboard-smoke.mjs`, `cmd/serve/contract_test.go`

- [ ] **Step 1:** smoke — change `await route("#/", "start-form", "launch page")` to `route("#/", "tool-picker", "tool picker")` and add `route("#/scan", "start-form", "launch page")` immediately after.
- [ ] **Step 2:** contract — `TestDashboardExportsAndParams` asserts `GET /` contains `"JS Scanner"`; change it to assert the module-neutral shell (`id="app"` plus `id="tool-switcher"`) and keep the `/assets/app.js` `getElementById` assertion as is. Record the reason in the changelog entry.
- [ ] **Step 3:** run both on WSL with the dashboard up (see Verification).

### Task 6 — docs

**Files:** `docs/PLATFORM.md` (new), `docs/PLATFORM_MODULES_PLAN.md` (new, this plan), `docs/PROJECT-CHANGELOG.md`, `AGENTS.md`, `README.md`, `README_UI.md`, `docs/STATE-OF-PLAY.md`

- [ ] **Step 1:** `docs/PLATFORM.md` — the module contract (`Module`, `Descriptor`, base-path rule, default module), the ownership rule for future modules (*shared: scans lifecycle, hosts, URLs, exclusions, vdp, agent events; owned: everything a tool writes itself*), the URL scheme (`/api/...` default, `/api/m/<id>/...` others), and a numbered "how to add a third tool" recipe with the test each step needs.
- [ ] **Step 2:** copy this plan to `docs/PLATFORM_MODULES_PLAN.md`, matching `docs/ENUM_STAGE_PLAN.md` house style, and add an **As implemented** section recording every deviation.
- [ ] **Step 3:** changelog — read the tail first, then append the next `§3.N` (109 entries exist, so `3.110` unless the in-flight untracked batch already claims it) with: what shipped, the two pin retargets and why, files touched, and the deferred store work.
- [ ] **Step 4:** `AGENTS.md` — one non-regression rule: *host endpoints live in `routesHost`, module endpoints in a module; never register a module route at the root, never bypass the registry*.
- [ ] **Step 5:** `README.md` / `README_UI.md` — new `/api/modules` row, the `#/` vs `#/scan` route table change, the tool picker, and the shipped-vs-remaining status section. `STATE-OF-PLAY.md` — platform layer added to the architecture section.

---

## 7. Verification

Windows is compile-only; the real runs go on WSL/Kali, one command per line.

```
cd JS_SCANNER && CGO_ENABLED=0 go vet ./...
```
```
cd JS_SCANNER && CGO_ENABLED=0 go build ./...
```
```
cd JS_SCANNER && go test ./internal/module/ -v
```
```
cd JS_SCANNER && go test -race ./cmd/serve/ -run 'TestAPIContract|TestModules|TestLoopback|TestUnknownScanIsAlwaysNotFound'
```
```
cd JS_SCANNER && go test -race ./...
```
```
cd JS_SCANNER && bash _start_serve.sh
```
```
curl -s http://127.0.0.1:8080/api/modules
```
```
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/api/scans
```
```
cd JS_SCANNER && node harness/tests/dashboard-smoke.mjs
```

Acceptance is the rendered page, not the test result: open `http://127.0.0.1:8080`, confirm `#/` is the tool picker with one "JS Scanner" card, click into `#/scan` and confirm the launch form is unchanged and a scan can still be started, then deep-link straight to an existing `#/scan/<id>` and confirm the tabs and SSO still behave. Regression check on the same stage: `curl /api/scans` and `/api/scans/<id>` return byte-identical shapes to before the change.

## 8. Not in this wave (documented, not silently dropped)

| Item | Why not now | Anchor |
|---|---|---|
| Per-module migration registry + module-owned table declarations | Chosen scope excludes store edits; the schema is already partitioned by table family, so this is a contract change, not a data move | `store_migrate.go:7` |
| `scan_stage_state` — move `enum_json`/`live_json`/`crawl_json`/`nuclei_json` off the `scans` row | Biggest store change; needs its own plan and before/after measurement | `store_migrate.go:9-24`, `store_utils.go:206` |
| `DeleteScan` cascade misses 6 scan-scoped tables (`scan_params`, `scan_findings`, `scan_authdiff`, `scan_module_exports`, `scan_source_names`, `scan_evidence_runs`) | Real bug, wrong wave — it needs the table registry above to be fixed properly | `store_scans.go:175-183` |
| Parameterised `piSupervisor` so each module can own an agent | Only one agent exists; the supervisor already takes a config struct, so the change is mechanical later | `pi_supervisor.go:53` |
| Moving `#/history` and `#/agent` under `#/m/jsscan/…` | Pure churn until a second tool exists; the rule for *new* module views is written down instead | `app.js:398-420` |
| Authentication, public binding | Loopback-only is the standing safety property; a public site is a separate product decision | `main.go:43`, `middleware.go:11` |
| A prefixed `/api/m/jsscan/...` alias | Would need the 90 literals rewritten or a double-`/api` path; nothing consumes it | `server.go:11` |

## 9. Operator actions (not the agent's)

Decide the platform brand string (default proposed: `Attack Surface Platform`) and whether the word "tool" is what you want users to see in the switcher. Run the WSL test suite and the dashboard smoke rig — the agent does not run scans or start the live dashboard against a real estate.

## 10. Self-review

**Spec coverage:** registry (T1), scanner as default module (T2), the endpoint the shell needs (T3), the shell itself (T4), the two pins the change legitimately touches (T5), docs (T6). Nothing in the user's four answers is unaddressed, and each answer maps to a decision D2/D3/D1/D8.

**Step scan:** every task has a failing test before its implementation (T1, T3) or a pinned check that must still pass (T2, T4, T5), so no step is unfalsifiable.

**Type consistency:** `Descriptor` is the only type crossing the HTTP boundary and is the one serialised by `handleModules`; `Module` is consumed only by `Registry`; `server.registry` is built in exactly one place (`routes`), so the test factory in `contract_test.go:27` stays valid unchanged.

**Proportion:** two new Go files, one new test file, four edited Go files, three edited UI files, one edited harness file, six doc files. No handler, no table, no crawl/secrets/enum file is touched — consistent with the chosen scope.

**Known risk this plan accepts:** the `#/` → picker move is a real UX change for a single-tool deployment (one extra click). It is chosen deliberately: the alternative is paying the same migration later with more links pointing at the old route.

## 11. As implemented — deviations from the plan above

Seven changes from the plan as written, each deliberate:

1. **The header switcher hides itself while only one tool is registered**
   (`paintToolSwitcher`: `sel.hidden = mods.length < 2`). The plan said the
   switcher lists every module; with one module a dropdown with one option is
   noise. The picker at `#/` carries the platform shape instead, and the
   switcher appears the moment a second module is added.
2. **`#/` link retargeting went wider than the plan listed.** Beyond the brand
   link and the palette action, the `N` shortcut's guard moved from
   `"" || "#/"` to `"#/scan"`, the run history's empty-state "New scan" button
   moved to `#/scan`, and the palette gained an "Open tools" action. Without
   those, a user on the picker would have been sent back to the picker.
3. **`handleModules` falls back to `defaultBrand` when `server.brand` is empty**
   rather than relying on the flag always being set. That keeps the test factory
   in `contract_test.go` valid (`&server{store, hub, runner, policyPath}` has no
   brand) without teaching tests about a display string.
4. **The startup log line uses the brand** (`"%s dashboard → http://%s"`) instead
   of the literal "JS Scanner dashboard", so the console and the shell agree.
5. **`Registry.Add` validates ids with a hand-rolled loop**, not the `regexp`
   package. Same contract, no compiled pattern at package init.
6. **No prefixed alias for the scanner** — `jsscanModule.Register` returns
   immediately when handed a non-empty base. This is D7 executed: the alias would
   have produced `/api/m/jsscan/api/...`.
7. **`TestAPIContract` gained the `/api/modules` case the plan asked for**, and
   `TestDashboardExportsAndParams`' `GET /` assertion now checks
   `id="app"` + `id="tool-switcher"` instead of the string "JS Scanner" — the
   shell no longer names one tool. The `/assets/app.js` assertion is untouched.

Two things the plan expected that this pass did **not** do, and why:

- **The dashboard smoke rig was not run here.** It drives a live dashboard and
  needs an existing scan to open; that is the operator's run
  (`node harness/tests/dashboard-smoke.mjs` against
  `bash _start_serve.sh`). The harness itself was updated and syntax-checked
  (`node --check`), and the two Go pins that cover the same ground
  (`TestDashboardExportsAndParams`, `TestAPIContract`) pass.
- **`docs/PLATFORM.md`'s "how to add the next tool" recipe has no test of its
  own** beyond `TestRegistryMountsPrefixedModule`, which exercises a fake module
  at `/api/m/fake/ping`. A second real tool will be its own pin.

Verified in this pass: `CGO_ENABLED=0 go build ./...` and `go vet ./...` clean;
`go test ./internal/module/` 8/8 PASS;
`go test ./cmd/serve/ -run 'TestAPIContract|TestLoopbackEnforcement|TestUnknownScanIsAlwaysNotFound|TestDashboardExportsAndParams|TestModulesEndpointListsOneDefault|TestJSScanModuleDescriptor'`
all PASS, including the `/api/modules` subtest and the 18-route 404 sweep;
`node --check` clean on both `app.js` and the smoke harness. The remaining
operator step is the WSL suite (`go test -race ./...`) and the rendered page.

**Closed after this plan:** §3.111 fixed the `DeleteScan` cascade that §8 listed.
The delete now iterates `scanScopedTables` (fourteen tables, up from eight), and
`TestDeleteScanCoversEveryScanScopedTable` reads `pragma_table_info` so any table
that grows a `scan_id` column fails the test until it is listed. No table registry
was needed; the schema itself is the registry.
