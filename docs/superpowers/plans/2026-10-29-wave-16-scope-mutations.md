# Wave 16 — scan scope and schedule mutations (2026-10-29)

**Goal:** the first mutating routes, and a gate that can prove a mutation answers like Go.

**Spec:** `handleExclude`, `handleClearExclude`, `handleExcludeURLs`,
`handleClearExcludeURLs`, `handlePatchSchedule`; `ParseExcludeText`,
`ParseURLExcludeText`, `SetExclusions`, `SetURLExclusions`.

## Landed

- `parse_exclude_text` and `parse_url_exclude_text`: numbered lists, bullets, bare hosts,
  full URLs, duplicate and blank lines. A lone integer or a dotless word is not a host and
  is dropped rather than guessed at. URL patterns keep their path and lose the query.
- `Store::set_exclusions` / `set_url_exclusions`: replace the list in one transaction, the
  same way Go does — the endpoint is "set", and merging is the scope-import route's job.
- `POST`/`DELETE` on `/exclude` and `/exclude-urls`, and `PATCH /schedule`, each answering
  with the redacted shell. The schedule patch merges overrides, rejects a negative
  interval, and clears the paused flag when the interval is cleared.
- Two shape corrections the gate forced: an empty `sources`/`tools` now serialises as
  `null` (Go has no `omitempty` there), `host_summary.by_status` is always present, and the
  shell decodes stored options through the model before re-encoding — a row written as
  `{}` reads back as Go's full default shape, not as `{}`.

## Verification

`scripts/parity-mutations.sh`: both servers on identical fresh stores, the same requests in
order, bodies compared by value. All five mutations identical, and the GET gate stays
24/24. The gate is the first one that can see a mutation answer with the wrong shell rather
than merely the wrong status.

## Next

The rest of group 1: delete and bulk delete, export, report, diff, policy proposal and
approve, agent model/state/events — then the network halves.
