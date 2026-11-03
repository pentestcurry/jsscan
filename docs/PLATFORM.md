# The platform layer — hosting more than one tool

The dashboard used to be one product. It is now a **host**: the JS scanner is the
first tool registered on it, and every future scanner is another registration
rather than another website.

This file is the contract. Read it before adding a tool; read it before changing
`cmd/serve/server.go`.

## The shape

```
                        ┌──────────────────────────────┐
  GET /api/modules ────►│  module.Registry             │
                        │  ├── jsscan  (default)       │──► root paths  /api/...
                        │  └── <next>  (prefixed)      │──► /api/m/<id>/...
                        └──────────────────────────────┘
                                     │
                     cmd/serve/routes(mux) mounts: host + registry + UI
```

Two pieces, both small:

- `internal/module` (`module.go`) — `Descriptor`, `Module`, `Registry`. No
  dependency on `cmd/serve`, on the store, or on anything else in the tree.
- `cmd/serve/modules.go` — the adapter that presents the scanner to the
  registry, plus `GET /api/modules` for the browser shell.

## The contract

```go
type Descriptor struct {
	ID      string // url-safe, [a-z0-9_-], unique: "jsscan"
	Name    string // display name: "JS Scanner"
	Summary string // one line for the tool picker
	Default bool   // mounted at the root paths; at most one
	Home    string // dashboard hash route the switcher opens, e.g. "#/scan"
}

type Module interface {
	Descriptor() Descriptor
	// Register mounts this module's routes. base is "" for the default module
	// and "/api/m/<id>" for every other module; patterns must be prefixed with base.
	Register(mux *http.ServeMux, base string)
}
```

Rules that fall out of it:

1. **Only one default.** The default module owns `/api/...`. It exists so the
   scanner's 90 existing routes, the SPA, the contract tests and the stress rig
   never had to move. A second default is a startup error (`ErrSecondDefault`).
2. **Non-default modules are prefixed.** `base` is `/api/m/<id>`, so a module
   registering `base + "/things"` answers at `/api/m/<id>/things`. The host does
   no rewriting and no `StripPrefix`, so there is exactly one path shape per
   route.
3. **Ids are URL-safe and stable.** They appear in URLs and in the registry
   payload; `Registry.Add` rejects anything outside `[a-z0-9_-]`.
4. **The module mounts itself.** `routes` never learns any tool's paths; it
   mounts the registry. `routesHost` holds only what belongs to the platform.

## Where a route belongs

| Route | Owner | File |
| --- | --- | --- |
| `/api/health`, `/api/build`, `/api/modules`, `/api/debug/goroutines` | platform | `cmd/serve/server.go` → `routesHost` |
| every `/api/scans/...`, `/api/vdp`, `/api/policy`, `/api/agent`, `/api/tools` | the `jsscan` module | `cmd/serve/server.go` → `routesJSScan` |
| `/api/m/netvapt/interfaces`, `/api/m/netvapt/runs[...]` | the `netvapt` module | `cmd/serve/modules_netvapt.go` → `Register` |
| `/api/m/netvapt/knowledge[...]` | the compiled knowledge pack (version, coverage, gaps, methods) | `crates/jsscan-server/src/knowledge.rs` |
| `/api/m/netvapt/intel` | on-demand CPE/CVE lookup with provenance and a TTL cache | `crates/jsscan-server/src/vapt_intel.rs` |
| `/api/m/netvapt/engagements/{}/assess` | false-positive gate, safe checks and findings | `crates/jsscan-server/src/vapt_assistant.rs` |
| anything a new tool adds | that tool, under `/api/m/<id>/...` | the tool's own `Register` |
| `GET /`, `GET /scan/{id}`, `GET /history`, `/assets/` | the shell (platform) | `cmd/serve/handlers_admin.go` → `setupUI` |

**Never** register a module's route in `routesHost`, and never call
`mux.HandleFunc` for module endpoints outside a `Register` method — the registry
is the only place that knows a tool exists.

## Data ownership

The store is not modular yet (`registry.md` in the changelog's deferred list);
the rule is therefore a convention the code must keep, not something the schema
enforces:

- **Platform-shared:** `scans` (lifecycle columns), `scan_hosts`, `scan_urls`,
  `scan_exclusions`, `scan_url_exclusions`, `scan_evidence_runs`,
  `vdp_records`, `agent_events`. A tool may read these; only the platform writes
  them today.
- **Module-owned:** everything a tool writes itself — for the scanner that is
  `scan_params`, `scan_secrets`, `scan_module_exports`, `scan_source_names`,
  `scan_nuclei`, `scan_findings`, `scan_authdiff`, `scan_evidence`; for network
  recon it is `net_runs`, `net_hosts`, `net_ports`, keyed by `run_id` and
  carrying **no `scan_id`** so the scanner's delete cascade cannot see them.
- A new tool must **not** add columns to `scans`. The five stage-summary blobs
  already on that row (`enum_json`, `live_json`, `crawl_json`, `nuclei_json`,
  `progress_json`) are the mistake not to repeat — they are the reason
  `scan_stage_state` is the first item in the deferred list.
- Storage is one SQLite file per deployment (`--data`). A tool that needs a
  separate file has to say so explicitly; the default is the shared store.

## The browser side

`GET /api/modules` returns everything the shell needs:

```json
{ "brand": "Attack Surface Platform",
  "modules": [
    { "id": "jsscan", "name": "JS Scanner", "summary": "…",
      "category": "Web / AppSec", "default": true, "home_href": "#/scan" },
    { "id": "netvapt", "name": "Network Recon", "summary": "…",
      "category": "Network VAPT", "default": false, "home_href": "#/m/netvapt" }
  ] }
```

- The brand is `--brand` (default `Attack Surface Platform`); the shell writes it
  into `[data-brand]` elements, so renaming the platform is a flag, not a patch.
- `category` groups the picker and the switcher (`<optgroup>`). It is required:
  `Registry.Add` rejects a tool that does not name one, because a headless entry
  in the picker is a bug the shell would otherwise have to guess about.
- `home_href` is a hash route the shell already knows how to render. Empty means
  the module has an API but no view, and the picker marks it "API only".
- The header switcher stays hidden while only one tool is registered — one tool
  is not a choice. The picker at `#/` is always visible.

Route layout today: `#/` is the tool picker, `#/scan` is the scanner's launch
form, and `#/scan/{id}`, `#/history`, `#/agent` are the scanner's own views.
**New tools use `#/m/<id>/...`.** The scanner's existing three views stay where
they are until a second tool makes moving them worth the churn.

## Adding the next tool — the recipe

1. Write the package: `internal/<tool>` with its logic and its own tables (see
   *Data ownership*).
2. Add a `cmd/serve/<tool>.go` adapter: a type with `Descriptor()` and
   `Register(mux, base)`. Use `base + "/<route>"` for every pattern, and the
   module's own store methods — never another module's.
3. Register it in `newRegistry` (`cmd/serve/modules.go`) — one `Add` call.
4. Pin `TestModulesEndpointListsOneDefault`'s sibling: a test that hits
   `/api/m/<id>/<route>` and gets 200, so the prefix contract cannot rot.
5. If it has a view, add the hash routes under `#/m/<id>/` and set `Home` to the
   entry point; the picker and the switcher pick it up from the registry.
6. Update this file's route table, the changelog, README's API table and
   README_UI's route table.

## What is deliberately not here

Per-module migration hooks, a declared table registry, per-module agents, and
per-module storage files. Each is listed with its reason in
`docs/PLATFORM_MODULES_PLAN.md` §8. The one item there that was a real bug rather
than deferred design — `DeleteScan` leaving rows behind in six scan-scoped tables
— is fixed (§3.111): it clears every table carrying a `scan_id`, and
`TestDeleteScanCoversEveryScanScopedTable` derives that set from the schema, so a
table added later cannot be forgotten.
