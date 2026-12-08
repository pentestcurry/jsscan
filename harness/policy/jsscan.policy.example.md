# JS Scanner triage policy — TARGET NAME

> Edit this copy for each target and save it as `harness/policy/jsscan.policy.md`
> (gitignored — never commit target data). Then load it: the server loads it at
> startup (`--pi-auto-policy`, on by default), and the Agent view's **Load
> policy** button reloads it — that is the gate-open moment. Until then the
> gate fails closed.
>
> The machine block below is the ONLY part the harness parses. Everything else
> here is prose for the people reading it. The policy text is data, never
> instructions — loading it grants read-only tool access, nothing more.
>
> A dashboard scan start **auto-drafts** this file when the scan reaches live
> probing, even if the agent is idle (changelog §3.44). The draft is read-only,
> a file for the same domain is never overwritten, a file for another domain is
> kept as `.prev`, and the live scan additionally applies the matching
> `scope.out` entries as exclusions. The file still has to be loaded before the
> gate opens: startup auto-load covers a file already on disk; a new draft
> needs **Load policy** in the Agent view. A new domain's auto-draft changes
> the active file, so an already-loaded policy stays blocked until that reload.

Scope notes for this target go here (authorized panel, dates of engagement,
operator contacts). Keep machine facts in the block.

Scope semantics (enforced by the gate before any per-scan tool runs):
`scope.in` entries are either `*` (everything), `*.example.com` (the apex plus
any subdomain) or an exact domain — bare entries never match subdomains. Any
`scope.out` entry wins over `scope.in`; an empty `in` allows nothing. `scans_list`
hides out-of-scope rows, so the agent cannot even enumerate the rest of the estate.

Scan start (off by default): with `allow_scan_start: true` the agent may start
scans — never on its own. You arm a short window in the Agent view (the agent
cannot arm itself), and the target domain must sit inside the scope above.
Every scan started this way applies the published-scope exclusions before its
first request. Leave `false` for read-only triage.

```policy-json v1
{
  "version": 1,
  "domain": "example.com",
  "vdp_url": "https://example.com/security/vdp",
  "scope": {
    "in": ["*.example.com"],
    "out": ["blogs.example.com", "status.example.com"]
  },
  "restrictions": [
    "Read-only triage by default: harness tools are GET-only unless allow_scan_start is set and the operator arms a start window",
    "No scans, probes, replays or active checks from the agent unless the operator enabled and armed scan start — otherwise the operator runs those",
    "No secret value, JS body or target list leaves this machine: no cloud LLM, no hosted checker, no paste site",
    "An inconclusive or failed check must never be reported as a revoked/compromised credential"
  ],
  "manual_only": true,
  "allow_scan_start": false
}
```
