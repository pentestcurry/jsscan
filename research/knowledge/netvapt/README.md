# netvapt pack — authoring

Network/VAPT knowledge for the Rust `jsscan-server`. 26 ports, 1,593 scenarios, 169 methods.

| Path | Contents |
| --- | --- |
| `ports/NN-service.md` | Scenario catalogue. Table columns: `# | Scenario | Check | Signal | Severity | Source | Safety | Status | Reviewed | Gain | Tools | Rollback | Interpreter` |
| `ports/reversible-state-changes.md` | Bounded state-change tests with rollback |
| `rules/implemented.md` | Rows the runtime can run (`status=implemented`), with tool chains, interpreters and `requires`/`produces`/`unlocks`/`reliability`/`cost` metadata |
| `leads/cve-leads.md` | Version→CVE leads (data-driven; no CVE ranges in Rust) |
| `profiles/scan-profiles.md` | Scan profiles and default ports (no port tables in Rust) |
| `methods.md` | 169 methodologies, read-only reference |
| `scenario-matrix.md` | Engagement scenario → methods → ports |
| `playbooks/` | Black-box and white-box procedures |
| `negative-results.md` | Rejected hypotheses, first-class |
| `sources.lock.json` | Pinned watched sources |
| `incoming/` | Unreviewed diffs; never compiled |

## Defaults for authored rows

`ports/*.md` rows carry the contract columns explicitly. For rows not yet reviewed, the safe
default is `status=manual` (never runnable), `reviewed` empty, `gain=medium`, `tools=-`.
A row may be promoted in place only when all four are present: `Status=implemented`,
`Reviewed`, `Tools`, and `Interpreter`; the build validates each. `rules/implemented.md`
remains the home for the legacy executable rules.

## Adding a scenario

1. Put the hypothesis and its citation in the matching `ports/NN-service.md`.
2. Choose `safety` (`passive`, `safe`, `state_changing`) and `gain`.
3. If `state_changing`, name the rollback row and test it against `reversibility-and-cleanup.md`.
4. Leave `status=manual` unless the runtime has an interpreter and implemented tool chain.
5. Run `validate.py` and `build.py`.
