# Finding taxonomy

A finding is a **verified weakness with impact**, not a scanner row. Use this table to classify,
then calibrate severity to the target's context (data, exposure, blast radius, compensating
controls). Defaults below are starting points, not verdicts.

| Class | Typical example | CWE | ATT&CK | Default | Evidence bar |
| --- | --- | --- | --- | --- | --- |
| Exposed management plane | VPN/firewall/hypervisor/CI console reachable from untrusted zone | CWE-284 | T1133 | High | Reachability + auth prompt + product/version |
| Default / weak credentials | Vendor default on appliance, `sa` blank, Redis no auth | CWE-1392 / CWE-521 | T1078.001 | Critical | One successful read-only auth, account named |
| Unauthenticated data access | SMB share, NFS export, bucket, database readable with no creds | CWE-306 | T1530 / T1213 | High/Critical | Listing plus one object read (minimal) |
| Broken object-level authorisation | Identity A reads identity B's record | CWE-639 | — (map to collection technique) | High | Two test identities, exact request, distinct response |
| Authentication bypass | Path/verb/header skips auth; MFA not enforced on a flow | CWE-287 | T1556 | Critical | Pre/post comparison with same account state |
| Weak TLS / crypto | TLS 1.0, RC4, NULL cipher, MD5 verifier, cleartext auth | CWE-326 / CWE-327 | T1040 | Medium/High | Handshake transcript or config proof |
| Legacy protocol enabled | SMBv1, Telnet, SNMPv1/v2c, FTP, rsh | CWE-477 | T1210 | Medium/High | Enabled-state proof + reachability |
| Information disclosure | Verbose errors, stack traces, version banners, directory listing | CWE-200 | T1592 | Low/Info | Raw response |
| Missing security headers | No HSTS/CSP/frame-ancestors | CWE-693 | — | Low | Response headers |
| Segmentation failure | User VLAN reaches server/OT/management segment | CWE-923 | T1016 / T1210 | High | Bidirectional reachability proof |
| Dangerous feature enabled | `xp_cmdshell`, `COPY PROGRAM`, Redis MODULE, NFS `no_root_squash` | CWE-749 | T1059 | High/Critical | Effective setting, not file text |
| Trust-boundary precondition | SMB signing off, LDAP channel binding off, LLMNR on | CWE-345 | T1557.001 / T1187 | High | Configuration + a bounded observation |
| Credential material exposed | Key in repo, `.env` in image, token in source map | CWE-798 | T1552.001 | High/Critical | Location + read-only verification; never use beyond proof |
| Vulnerable component | Known-vulnerable library/service version | CWE-1104 | T1190 | Varies | Version + patch/build proof; KEV/EPSS context |
| Benchmark misconfiguration | CIS control violated | Varies | — | Low/Medium | Config diff against the benchmark |
| Logging / monitoring gap | No auth logs, no control-plane trail, no IDS on a segment | CWE-778 | T1562.008 | Medium | Absence proof + expected event |
| Session weakness | Token not rotated, no revocation, long-lived, weak binding | CWE-613 | T1550 | Medium/High | Issue/use/revoke sequence |
| Injection | SQLi, command injection, template injection | CWE-89 / CWE-78 / CWE-1336 | T1190 | Critical | Minimal proof, no data destruction |
| SSRF | Server fetches attacker-chosen URL | CWE-918 | T1090 | High | Canary callback, not internal infra |
| Deserialisation | Untrusted object accepted by server | CWE-502 | T1190 | Critical | Class/version proof, no gadget execution |
| Business logic | Price/quantity/approval/refund abuse | CWE-840 | — | High | Two-account state comparison |
| Cloud storage exposure | Public bucket/snapshot/container | CWE-284 | T1530 / T1619 | High | ACL/listing + one object metadata read |
| Excessive IAM permission | `*:*`, cross-account trust without condition | CWE-269 | T1078.004 | High | Effective-permission call as principal |
| Container / K8s misconfig | Privileged pod, anonymous API, weak RBAC | CWE-250 | T1610/T1611 | High | Live API or manifest + effective result |
| OT / ICS exposure | Engineering protocol on IT network, default HMI login | CWE-306 | T1190 | High/Critical | Passive capture or read-only protocol query |

## Severity calibration

| Severity | Test | Not this |
| --- | --- | --- |
| Critical | Unauthenticated path to code execution, full data access, or domain/cloud control | A critical CVSS score on an unreachable service |
| High | Authenticated privilege escalation, auth bypass, broad data access, segmentation break | A single low-value record exposed |
| Medium | Limited disclosure, weak crypto with a realistic path, missing defence in depth | A theoretical chain with no proof |
| Low | Hardening gap, best-practice deviation, narrow information leak | Anything requiring pre-existing admin |
| Info | Observation, expected behaviour, inventory fact | A finding with no impact |

Adjust for: internet exposure, data sensitivity, compensating controls, required preconditions,
and whether the issue is a **class** (all routes) or a **single instance**.

## Rules

- One finding = one weakness class at one fix location. Do not merge unrelated issues.
- A scanner hit that could not be reproduced is `Info/Unverified`, not a finding.
- A 401/403 is evidence of a control, not absence of a finding.
- A version banner is not a CVE. Confirm patch/build state.
- If testing required a reversible state change, record the rollback result and residual risk.
- If a class was only partially tested, say so in coverage — never present a sample as complete.
