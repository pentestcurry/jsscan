# Knowledge row contract

One schema for both packs. A row is a **hypothesis with provenance**, never a command.

## Required fields

| Field | Type | Rule |
| --- | --- | --- |
| `id` | string | `netvapt.<port>.<slug>`, `netvapt.lead.<slug>`, `jsdetect.<type>` |
| `legacy_id` | string | Old runtime id where one existed; empty otherwise |
| `pack` | enum | `netvapt`, `jsdetect` |
| `port` / `ports` | int / int[] | 1–65535; empty for leads and JS |
| `proto` | enum | `tcp`, `udp`, `tcp+udp`, `` for JS |
| `service` / `services` | string[] | nmap aliases |
| `claim` | string | One sentence, hypothesis voice |
| `check` | string | What to test |
| `signal` | string | What proves it |
| `severity` | enum | `info`, `low`, `medium`, `high`, `critical` |
| `confidence` | enum | `low`, `medium`, `high` |
| `source` | string | Canonical citation; non-empty |
| `source_url` | string | URL for leads/watched sources |
| `source_retrieved_at` | date | `YYYY-MM-DD`; required for leads |
| `safety` | enum | `passive`, `safe`, `state_changing` |
| `status` | enum | `implemented`, `queued`, `manual`, `out_of_scope`, `retired` |
| `reviewed_at` | date | Required when `status=implemented` |
| `gain` | enum | `high`, `medium`, `low` |
| `interpreter` | string | Runtime parser id; empty if none |
| `tools` | object[] | `{kind, script?, scheme?, path?, payload?}` |
| `rollback` | string | Required when `safety=state_changing` |

## Optional / conditional fields

| Field | Applies | Rule |
| --- | --- | --- |
| `products`, `versions`, `cpes`, `states` | netvapt | Narrowing, as the runtime already matches |
| `match` | leads | `{product_contains:[], version:{min,max,fixed}}` |
| `cve`, `affected`, `exploit`, `remediation` | leads | Required for lead rows |
| `pattern`, `flags`, `validator`, `verifier`, `bench_rows`, `public_by_design` | jsdetect | Pattern must compile under RE2 |
| `outcome`, `reason`, `superseded_by`, `retired_at` | retired | `outcome` ∈ `rejected`, `superseded`, `unsafe`, `duplicate` |

## Enums are closed

`validate.py` rejects any value outside these sets. There is no free-text status.

## The runnable predicate

```
runnable(row) =
      row.status == "implemented"
   && row.safety in {"passive", "safe"}
   && row.reviewed_at != ""
   && (row.safety == "passive"
       || (len(row.tools) > 0 && all(kind in IMPLEMENTED_TOOL_KINDS for tool.kind)))
   && (row.interpreter == "" || row.interpreter in IMPLEMENTED_INTERPRETERS)
```

- `state_changing` is never runnable, regardless of status. It is a manual task.
- `queued`, `manual`, `out_of_scope`, `retired` are never runnable.
- A non-runnable row is still counted in coverage; it is never silently dropped.

## Identity and history

- A row is never edited into a different meaning. A new revision gets a new `id` (or a
  `superseded_by` chain), and the old row is `status: retired`.
- `row_hash = sha256(canonical_json(row))`.
- A hypothesis/check/finding stores `scenario_id`, `row_hash`, `knowledge_version`.
- Retired rows stay in the catalog for lookup; runtime excludes them from new hypotheses.

## Version

`knowledge_version = "<pack>-<YYYY-MM-DD>-<sha256(canonical rows + schema + capabilities)[:12]>"`.
`built_at` is excluded from the hash so a rebuild at a different time is byte-identical.
