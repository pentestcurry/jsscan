# Report template

Keep the report evidence-led. Every finding carries a reproduction that another tester can run.

## Skeleton

```
1. Executive summary            (1 page: what matters, top risks, decision needed)
2. Scope and methodology        (assets, box type, window, exclusions, method IDs)
3. Risk overview                (counts by severity, thematic clusters)
4. Findings                     (ordered by risk, then by asset)
5. Attack narrative             (optional: shortest path to impact, with detection timeline)
6. Coverage and limitations     (tested / not tested / not testable, with reasons)
7. Remediation plan             (owner, priority, effort, verification)
8. Appendices                   (asset inventory, tool/config, evidence index, cleanup log)
```

## Per-finding record

| Field | Content |
| --- | --- |
| ID / title | `F-001 — Unauthenticated Redis exposes session data` |
| Asset | host:port, service, version, environment |
| Class | taxonomy row (e.g. Unauthenticated data access) |
| Severity | Critical/High/Medium/Low/Info + one-line rationale |
| CWE / ATT&CK | CWE-306, T1213 |
| Preconditions | network position, credentials, configuration state |
| Steps | numbered, exact commands/requests, timestamps |
| Observed | raw response / output excerpt |
| Expected | the control that should have applied |
| Impact | data, systems, business process, blast radius |
| Evidence | file names / hashes in the appendix |
| Remediation | specific change, not "harden the server" |
| Verification | how the retest proves the fix |
| Testing impact | state changes made and rollback result (`clean` / `residual: …`) |

## Evidence standard

- Raw output, not a screenshot alone. Screenshots carry URL, clock and identity.
- Hash every captured file; keep originals immutable.
- Redact third-party personal data at report time, not at capture time; keep the original in
  the restricted evidence store.
- A finding without a reproducible step is at most `Info/Unverified`.
- Record the **method ID** (`methodology.md`) used; it makes coverage auditable.

## Remediation wording

```
Bad:  "Patch the server and follow best practices."
Good: "Upgrade Redis 6.2.4 to ≥6.2.14, set `requirepass`/ACL, bind to the
       private interface, and remove the 0.0.0.0/0 security-group rule.
       Verify with an unauthenticated `PING` from outside the VPC (expect NOAUTH)."
```

## Coverage statement (mandatory)

For each in-scope asset: tested / partially tested / not tested, and why. Name the methods that
were not run (time, safety, access, scope). "No findings" on an untested asset is a false
statement; write "not tested".

## Cleanup annex

Attach the change records from `reversibility-and-cleanup.md`: change ID, target, pre-state,
action, rollback, rollback proof, residual risk, operator sign-off.

## Executive summary test

A reader who stops after page one should know: what is most exposed, what an attacker could
realistically do, which three fixes reduce the most risk, and what decision is being asked of
them. No tool names, no CVE lists without context, no severity inflation.
