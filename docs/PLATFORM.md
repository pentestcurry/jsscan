# The platform layer — hosting more than one tool

The dashboard is a **host**: the JS scanner is the first tool registered on it, and every
future scanner is another registration rather than another website.

This file is the contract. Read it before adding a tool; read it before changing the
platform routes in `crates/jsscan-server/src/lib.rs` (`ROUTES`) and `src/app.rs`.

## The shape

```
                        ┌──────────────────────────────┐
  GET /api/modules ────►│  jsscan_module::Registry     │
                        │  ├── jsscan  (default)       │──► root paths  /api/...
                        │  └── <next>  (prefixed)      │──► /api/m/<id>/...
                        └──────────────────────────────┘
                                     │
                     crates/jsscan-server mounts: host routes + module routes + UI
```

Two pieces, both small:

- `crates/jsscan-module` (`src/lib.rs`) — `Descriptor`, `Registry`, `RegistryError`.
  No dependency on the server, the store, or anything else in the tree.
- `crates/jsscan-server/src/modules.rs` — the adapter that presents the scanner and the
  VAPT assistant to the registry, plus `GET /api/modules` for the browser shell.

## The contract

```rust
pub struct Descriptor {
    pub id: String,        // url-safe, [a-z0-9_-], unique: "jsscan"
    pub name: String,      // display name: "JS Scanner"
    pub summary: String,   // one line for the tool picker
    pub category: String,  // groups the picker: "Web / AppSec", "Network VAPT", …
    pub is_default: bool,  // serialized as "default"; at most one module
    pub home: String,      // serialized as "home_href"; dashboard hash route, e.g. "#/scan"
}

pub enum RegistryError {
    InvalidId(String),
    DuplicateId(String),
    SecondDefault(String),
    EmptyCategory(String),
}

// Registry::new() -> Registry
// Registry::add(Descriptor) -> Result<(), RegistryError>
// Registry::default_module() -> Option<&Descriptor>
// Registry::descriptors() -> &[Descriptor]
// Registry::base(id) -> String   // "" for the default module, "/api/m/<id>" otherwise
```

Rules that fall out of it:

1. **Only one default.** The default module owns `/api/...`. It exists so the scanner's
   routes, the SPA, the contract tests and the stress rig never have to move. A second
   default is a startup error (`RegistryError::SecondDefault`).
2. **Non-default modules are prefixed.** A module's routes are mounted under `base` =
   `/api/m/<id>`; the host does no rewriting and no `StripPrefix`, so there is exactly one
   path shape per route.
3. **Ids are URL-safe and stable.** They appear in URLs and in the registry payload;
   `Registry::add` rejects anything outside `[a-z0-9_-]` (1–32 chars, starting alphanumeric).
4. **Routes are a static table, not a second registry.** The server's route table (`ROUTES`
   in `crates/jsscan-server/src/lib.rs`) dispatches to handlers in `src/app.rs` and
   `src/app/routes_*.rs`; platform routes stay separate from a module's routes. The registry
   lists the modules — it does not register routes.

## Where a route belongs

| Route | Owner | File |
| --- | --- | --- |
| `/api/health`, `/api/build`, `/api/modules` | platform | `crates/jsscan-server/src/lib.rs` (`ROUTES`) + `src/app.rs` |
| every `/api/scans/...`, `/api/vdp`, `/api/policy`, `/api/agent`, `/api/tools` | the `jsscan` module | `crates/jsscan-server/src/app.rs` → `src/app/routes_{scans,vdp,agent,verify}.rs` |
| `/api/m/netvapt/interfaces`, `/api/m/netvapt/runs[...]` | the `netvapt` module | `crates/jsscan-server/src/netvapt_module.rs` (+ `src/netvapt_module/`) |
| `/api/m/netvapt/knowledge[...]` | the compiled knowledge pack (version, coverage, gaps, methods) | `crates/jsscan-server/src/knowledge.rs` |
| `/api/m/netvapt/intel` | on-demand CPE/CVE lookup with provenance and a TTL cache | `crates/jsscan-server/src/vapt_intel.rs` |
| `/api/m/netvapt/engagements/{}/assess` | false-positive gate, safe checks and findings | `crates/jsscan-server/src/vapt_assistant.rs` |
| anything a new tool adds | that tool, under `/api/m/<id>/...` | the tool's own handler module |
| `GET /`, `GET /scan/{id}`, `GET /history`, `/assets/` | the shell (platform) | `crates/jsscan-server/src/ui.rs` (embedded `ui/`) + `src/app.rs` |

**Never** register a module's route in the platform branch of `ROUTES`, and never leave a
module endpoint outside the table — the registry is the only place that knows a tool exists.

(The Go-era `GET /api/debug/goroutines` route was deliberately not ported.)

## Data ownership

The store is not modular yet; the rule is a convention the code must keep, not something the
schema enforces:

- **Platform-shared:** `scans` (lifecycle columns), `scan_hosts`, `scan_urls`,
  `scan_exclusions`, `scan_url_exclusions`, `scan_evidence_runs`,
  `vdp_records`, `agent_events`. A tool may read these; only the platform writes them today.
- **Module-owned:** everything a tool writes itself — for the scanner that is
  `scan_params`, `scan_secrets`, `scan_module_exports`, `scan_source_names`,
  `scan_nuclei`, `scan_findings`, `scan_authdiff`, `scan_evidence`; for network recon it is
  `net_runs`, `net_hosts`, `net_ports`, keyed by `run_id` and carrying **no `scan_id`** so
  the scanner's delete cascade cannot see them.
- A new tool must **not** add columns to `scans`. The five stage-summary blobs already on
  that row (`enum_json`, `live_json`, `crawl_json`, `nuclei_json`, `progress_json`) are the
  mistake not to repeat.
- Storage is one SQLite file per deployment (the server's positional store path, default
  `data/scans.db`). A tool that needs a separate file has to say so explicitly; the default
  is the shared store.

## The browser side

`GET /api/modules` returns everything the shell needs:

```json
{ "brand": "Attack Surface Platform",
  "modules": [
    { "id": "jsscan", "name": "JS Scanner", "summary": "…",
      "category": "Web / AppSec", "default": true, "home_href": "#/scan" },
    { "id": "netvapt", "name": "VAPT Assistant", "summary": "…",
      "category": "Network VAPT", "default": false, "home_href": "#/m/netvapt/engagements" }
  ] }
```

- The brand default is `DEFAULT_BRAND` in `crates/jsscan-server/src/modules.rs`
  ("Attack Surface Platform"); the shell writes it into `[data-brand]` elements.
- `category` groups the picker and the switcher (`<optgroup>`). It is required:
  `Registry::add` rejects a tool that does not name one.
- `home_href` is a hash route the shell already knows how to render. Empty means the module
  has an API but no view, and the picker marks it "API only".
- The header switcher stays hidden while only one tool is registered — one tool is not a
  choice. The picker at `#/` is always visible.

Route layout today: `#/` is the tool picker, `#/scan` is the scanner's launch form, and
`#/scan/{id}`, `#/history`, `#/agent` are the scanner's own views. **New tools use
`#/m/<id>/...`.**

## Adding the next tool — the recipe

1. Write a crate: `crates/jsscan-<tool>` with its logic and its own tables (see
   *Data ownership*).
2. Add handler module(s) under `crates/jsscan-server/src/` and extend the route table
   (`ROUTES` in `src/lib.rs` + dispatch in `src/app.rs`). Use the `/api/m/<id>` prefix for
   every route, and the module's own store methods — never another module's.
3. Register the descriptor through `Registry::add` in `crates/jsscan-server/src/modules.rs`
   — one `add` call.
4. Extend the registry test in `modules.rs` and add a test that hits `/api/m/<id>/<route>`
   and gets 200, so the prefix contract cannot rot.
5. If it has a view, add the hash routes under `#/m/<id>/` and set `home` to the entry
   point; the picker and the switcher pick it up from the registry.
6. Update this file's route table, the changelog and `README_UI.md`'s route table.

## What is deliberately not here

Per-module migration hooks, a declared table registry, per-module agents, and per-module
storage files. Each is listed with its reason in `docs/PLATFORM_MODULES_PLAN.md` §8. The one
item there that was a real bug rather than deferred design — `DeleteScan` leaving rows behind
in six scan-scoped tables — is fixed (§3.111): it clears every table carrying a `scan_id`,
and a schema-derived test fails if a table added later is forgotten.
