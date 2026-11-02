# Reversible state-change testing

Destructive action is in scope **only to the extent it can be undone and proven undone**.
This document defines the line.

## The test

A state-changing check is allowed when **all six** are true:

1. **Authorised.** The RoE names the target, the object class and the change type. "Testing"
   is not blanket permission to mutate production.
2. **Reversible.** A rollback exists, is documented *before* execution, and has been proven
   on an equivalent non-production object when one exists.
3. **Bounded.** Blast radius is one object, one account, one directory, one test record — not
   a table, a share, an OU, a cluster or a tenant.
4. **Idempotent or restorable.** Re-running the rollback returns the pre-state; the change
   does not cascade into derived state you cannot restore (caches, indexes, replicas,
   downstream jobs, audit pipelines).
5. **Observable.** Pre-state, change and post-rollback state are captured as evidence with
   timestamps and hashes.
6. **Time-boxed with an owner.** A named person owns cleanup, and the window is bounded.

If any one fails, the test is **not** run — record it as a coverage gap, not a finding.

## Hard limits (never, regardless of authorisation)

- Deleting, truncating or dropping data that is not explicitly test data.
- `DROP DATABASE`/`DROP TABLE`, `FLUSHALL`, `FLUSHDB`, `db.dropDatabase()`, index deletion,
  snapshot-repository deletion.
- Writing to firmware, bootloaders, PLC logic, or OT setpoints.
- Denial of service, resource exhaustion, fork bombs, cache poisoning, ARP/DNS poisoning at
  scale.
- Persistence outside the agreed scope (scheduled tasks, cron, startup items, new admins,
  new keys) — even if reversible, these are out of bounds unless explicitly listed.
- Changing authentication or authorisation for **existing** users, groups or roles.
- Changing shared network infrastructure (firewall, router, DNS zone, load balancer) outside
  a lab segment and an agreed window.
- Anything that mutates or deletes logs/audit records, or that would destroy the evidence of
  the test itself.
- Ransomware-like encryption, credential dumping into a file, or exfiltration beyond the
  agreed proof quantity.

## Allowed classes, with their rollback

| Class | Example | Rollback | Residual risk |
| --- | --- | --- | --- |
| Create-then-delete | Add a test user/group, test share, test table row, test bucket object, test queue message, test DNS record in a lab zone | Delete the object; verify by read-back and by the pre-state query | Audit entries remain (expected, not a defect) |
| Write-then-remove | Upload a benign test file to a writable share or bucket; write a marker row | Remove the object; verify listing | Backup/versioning may retain a copy |
| Config toggle | Enable a legacy protocol, verbose logging, or anonymous read on a **test instance** | Restore the saved config and reload; diff against the saved file | Reload can drop sessions |
| Credential rotation on a test account | Set a known password on an account created for the test | Delete the account; if pre-existing, restore the prior credential from the sealed envelope | Password history may retain it |
| ACL change on a test object | Grant then revoke read on a test object | Restore the captured ACL (`getfacl`/`icacls` output) | Propagation delay |
| Mount/unmount | Mount a test export or share read-only, then unmount | Unmount; verify no open handles | Client-side caches |
| Service stop/start on a non-critical test service | Stop a test-only daemon to observe failover | Start it; verify health endpoint | Missed jobs during the window |
| Snapshot/restore drill | Take a VM/volume snapshot, make a change, restore, verify | Delete the snapshot after verification | Storage cost, snapshot sprawl |
| Temporary network rule in a lab segment | Add an allow rule for the test source, then remove | Remove the rule; verify with a probe from both sides | Rule-order drift |
| Package install/remove on a test host | Install a diagnostic agent | Uninstall and verify the package list matches pre-state | Leftover config files |

## Change record (mandatory)

Before execution, write one record per change:

```
change_id:        CHG-<engagement>-<nnn>
target:           host / port / service / object path
authorised_by:    RoE section + approver
pre_state:        command used + captured output + sha256
action:           exact command or UI action (no ambiguity)
expected:         observable result
rollback:         exact command(s)
rollback_proof:   what a successful restore looks like
verification:     command that proves pre-state == post-rollback state
blast_radius:     one object / one account / one test directory
owner:            named cleanup owner
window:           start–end, with hard stop
abort_criteria:   what makes us stop immediately
```

## Execution sequence

1. Capture pre-state (and hash it).
2. Prove the rollback path on a non-production equivalent where possible.
3. Execute the smallest change that answers the question.
4. Capture the signal (response, error, log line, access result).
5. Roll back immediately after the observation — do not batch cleanup to the end of the
   engagement for state changes.
6. Capture post-rollback state and diff it against pre-state.
7. Mark the change record `clean` or `residual` with a reason.

## Cleanup checklist (end of each test day)

- [ ] Every change record has a rollback result.
- [ ] Test accounts, keys, tokens and certificates removed and revocation confirmed.
- [ ] Test objects deleted; listing proves absence.
- [ ] Config files diff clean against the captured pre-state.
- [ ] ACLs, shares, exports and mounts restored.
- [ ] Services and packages back to the recorded baseline.
- [ ] Temporary network rules removed and probed from both directions.
- [ ] Snapshots deleted or handed to the operator.
- [ ] Residual risks written into the report (audit entries, backups, caches).
- [ ] Operator sign-off on the cleanup log.

## If rollback fails

Stop testing. Do not attempt a second destructive change to "fix" the first. Escalate to the
named operator contact with: change record, pre-state, action, current state, and the failed
rollback output. The incident is reported in the engagement debrief even if resolved.

## Severity interaction

A state-changing check does not raise a finding's severity by itself. Severity comes from the
weakness (e.g. writable share, missing authorisation) and the data/process exposed. The
reversible action is the *proof method*, and its residual risk belongs in the finding's
"testing impact" field, not in the CVSS vector.
