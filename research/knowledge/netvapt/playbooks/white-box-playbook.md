# White-box playbook

White box means the tester has **source, configuration, IaC, architecture, logs or
credentials** before testing starts. The advantage is precision and speed; the risk is
believing the model instead of the running system.

Rule: **white-box input generates hypotheses, not findings.** A finding still needs a request,
a state observation, or a reproducible configuration diff against the running target.

---

## Inputs checklist

| Input | What it buys | What it does not prove |
| --- | --- | --- |
| Source code | Real routes, auth checks, sinks, secrets | Deployed version, reachability, runtime config |
| IaC / Terraform / Helm | Intended network and IAM | Drift, manual changes, actual policy evaluation |
| Config files | Applied settings | Whether the process was restarted with them |
| Architecture diagram | Trust boundaries | Whether segmentation is enforced |
| Credentials (read-only) | Authenticated surface, role mapping | What other roles can do |
| Logs / SIEM | Detection coverage | That a rule actually fires |
| SBOM | Component inventory | Exploitability, patch state |
| Build pipeline | Supply-chain path | Deployment approvals, artifact signing |

Record the version/commit/build hash for every input. A review of `main` that does not match
the deployed build is an opinion.

---

## Sequence

| Phase | Goal | Methods | Exit criterion |
| --- | --- | --- | --- |
| 1. Reconcile | Match inputs to the running estate | A04, A11, F26 | Commit/build/config hash per target |
| 2. Map | Build the real trust-boundary model | A02, E11, G10/G11, J08 | Diagram with enforced vs intended edges |
| 3. Review | Find candidate weaknesses in the inputs | F05, F18–F25, G12 | Candidate list with source location |
| 4. Prove | Validate candidates on the live target | F28–F30, H01–H05 | Reproducible evidence per finding |
| 5. Differ | Compare intended vs actual | A11, F11, E11 | Drift findings |
| 6. Detect | Check whether the action was seen | I09–I11 | Detection verdict per technique |
| 7. Report | Evidence, severity, coverage, retest | K01–K10 | Report + cleanup log |

---

## Scenario 1 — Internal AD, domain credentials

**Trigger:** a domain user (or a set of tiered accounts) is provided.

**Map before attacking:**
- G10/G11: which groups grant which rights; which trusts exist (MS-ADTS).
- H06: attack-path graph from the provided identity to Tier 0 assets.
- G05: Kerberos exposure — SPNs, AS-REP-able accounts, delegation, password policy (T1201).
- G06: SMB/LDAP signing and channel-binding posture (precondition assessment).
- F14: shares readable by the provided identity.

**Validation discipline:**
- Kerberoasting/AS-REP roasting: request the ticket (reversible, read-only), crack offline
  only within the agreed rules, and report the exposure even if the password is not recovered.
- Password spraying: respect G02 lockout thresholds; use one password across many accounts,
  never many across one; stop on the first lockout.
- Relay/coercion: demonstrate the precondition (signing disabled, coercion vector reachable)
  and stop. Do not relay unless the RoE explicitly authorises it and a rollback exists.
- DCSync/ntdsutil: never run without explicit Tier-0 authorisation; a replicated secret is
  not reversible in the same sense as a test object.

**High-yield findings:** unconstrained delegation, ADCS misconfiguration (ESC classes),
excessive Tier-0 group membership, stale privileged accounts, GPO-deployed credentials,
SMB signing gaps, and over-permissive share ACLs.

---

## Scenario 2 — Source-assisted web/API

**Trigger:** repository access, with or without a running instance.

**Review order (highest yield first):**
1. **Route inventory vs deployed routes.** Framework route table, then compare with the live
   target (F15/F16). Undocumented debug/admin routes are the most common real finding.
2. **Authorisation checks.** For every route that takes an object id, find the ownership
   check. Missing or client-side-only checks are F18 candidates. Verify with two test accounts.
3. **Authentication.** Session issuance, rotation, revocation, remember-me, password reset,
   MFA bypass conditions (G07/G08).
4. **Sinks.** SQL/ORM raw queries, template rendering, `eval`, deserialisation, command
   execution, SSRF-capable HTTP clients, file paths (F19–F22). A sink is a hypothesis until
   input reaches it from an untrusted source.
5. **Secrets.** Hardcoded keys, `.env` in the image, CI variables exposed to forks, tokens in
   source maps (G12/F24).
6. **Dependencies.** SBOM plus lockfile; match to advisories and confirm the deployed version
   (F25/F26).
7. **Business logic.** State machines, price/quantity, approval flows, refunds, multi-tenancy
   boundaries (F23).

**White-box trap:** a code path that looks exploitable but is unreachable in the deployed
build. Prove reachability (route registered, feature flag on, upstream check absent) before
writing it up.

---

## Scenario 3 — Cloud IAM, read-only credentials

**Trigger:** read-only role in an account/subscription/project.

**Map:**
- J08: identities, roles, policies, trust relationships, service accounts.
- H09: role-assumption chains to data stores and control planes.
- J07: metadata service version and reachability from workloads.
- J09/J10: registries, images, Kubernetes RBAC and admission control.
- F18: object-level access on storage and APIs (cross-tenant/cross-account paths).

**Policy evaluation, not policy reading.** A policy document says what is allowed; the
effective permission is the union of identity policy, resource policy, SCP/org policy,
permission boundaries and session policy. Test the effective result with a read-only call,
and record the exact principal, resource and action.

**High-yield findings:** public storage/snapshots, over-broad `*:*` roles, cross-account
trust without external-id/condition, long-lived keys, missing MFA on privileged identities,
logging gaps in control-plane trails (I10), and workload identity able to reach metadata v1.

---

## Scenario 4 — Network device and firewall configuration review

**Trigger:** router/switch/firewall configs, or read-only management access.

**Review:**
- E11: intended vs enforced segmentation (ACL order, implicit deny, any-any rules).
- F06/G04: default and shared accounts, AAA posture, local fallback.
- F07/F10: management-plane protocols (Telnet, HTTP, SNMPv1/v2c, weak SSH/TLS).
- F12: management interface exposure to user/OT segments.
- I10: logging destination, NTP integrity, config-change audit.
- C10: SNMP ACLs and view scope.

**Prove drift, not intent.** Run a reachability probe from both sides of each boundary you
claim is broken. A rule that exists but is shadowed by an earlier permit is a finding; a rule
that looks permissive but is unreachable is not.

---

## Scenario 5 — Database configuration review

**Trigger:** database access, config files, or read-only credentials.

| Engine | Review focus | Methods |
| --- | --- | --- |
| PostgreSQL | `pg_hba.conf`, `listen_addresses`, roles/`SUPERUSER`, `COPY PROGRAM` posture, extensions, TLS, logging | F05, G10, F10, F13 |
| MySQL/MariaDB | auth plugins, anonymous accounts, `FILE`/`SUPER`, `secure_file_priv`, `LOCAL INFILE`, definers, TLS, audit plugin | F05, G04, F10 |
| MSSQL | mixed auth, `sa`, public role, linked servers, `xp_cmdshell` posture, CLR, audit/surface area | F05, G04, F11 |
| Oracle | listener aliases/version, valid-node checking, default accounts, verifier strength, TNS encryption, EXTPROC | F05, G04, F10 |
| MongoDB | auth mode, bind IP, SCRAM, role model, server-side JS, TLS, audit | F05, G04, F10 |
| Redis | ACL/requirepass, protected-mode, dangerous-command rename, TLS, persistence | F05, G04, F10 |

For each: capture the effective setting (`SHOW`, `pg_settings`, `sp_configure`, `db.adminCommand`),
not just the file. A config file that was never reloaded is not the running state.

---

## Scenario 6 — CI/CD and supply chain

**Trigger:** pipeline definitions, runner access, or repository permissions in scope.

**Review:** secret exposure to pull requests/forks, runner privilege and network reach,
artifact signing and provenance, dependency confusion, cache poisoning paths, deployment
credentials scope, and branch-protection effectiveness. Methods: F25, G12, J09, I10.
Prove with a read-only check (e.g. can a fork PR read the secret variable?) and never by
exfiltrating a real secret.

---

## Scenario 7 — Remediation verification (retest)

**Trigger:** a previous report is being retested.

**Sequence:** K09 → A11 → F26 → the original reproduction → F30.
- Re-run the original proof, not a new test that "looks related".
- Check the fix at the layer that owns it: code fix but old build deployed is not fixed;
  config fix but not reloaded is not fixed.
- Check for variants of the same class (the fix often closes one route and leaves a sibling).
- Record "fixed", "partially fixed", "not fixed", "not testable" with evidence. Never
  "assumed fixed".

---

## Differential testing discipline

White-box work is mostly **intended vs actual**:

| Compare | Evidence |
| --- | --- |
| IaC rule vs effective firewall state | Reachability probe from both sides |
| Source route table vs deployed routes | Live enumeration with the same auth |
| Policy document vs effective permission | Read-only API call as the principal |
| Config file vs running process | Engine-native settings query |
| SBOM vs deployed artifact | Build hash / image digest |
| Documented architecture vs observed path | Traceroute, segment reachability |
| Detection rule vs observed telemetry | Purple-team replay (I11) |

Every row produces either a drift finding or a confirmed control. Both are reportable.

---

## White-box traps

1. **Source ≠ deployed.** Confirm commit/build/image digest.
2. **Policy ≠ permission.** Evaluate the union of all policy layers.
3. **Config ≠ running state.** Query the process, not the file.
4. **Reachable ≠ exploitable.** Prove the data flow and the missing control.
5. **Scanner says so ≠ true.** F28/F29 before writing.
6. **A fixed line ≠ a fixed class.** Test sibling routes and the same sink elsewhere.
7. **Credentials widen the blast radius.** Use the least-privileged identity that answers the
   question; never use a Tier-0 credential for a Tier-1 test.
8. **Logs are evidence, not truth.** A missing log line can mean "not logged", not "not done".

## White-box evidence pack

Source location (file:line, commit), deployed artifact hash, effective-config capture,
request/response or API call with principal and timestamp, intended-vs-actual diff, and the
reachability proof. For credential-based tests: the identity used, its role, and why it was
the minimum needed.
