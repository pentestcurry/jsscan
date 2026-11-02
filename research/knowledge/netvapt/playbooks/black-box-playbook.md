# Black-box playbook

Black box means **no source, no config, no credentials, no architecture diagram**. The only
inputs are the scope, the RoE and what the target exposes.

What BB can conclude: what an unauthenticated adversary can observe and do.
What BB cannot conclude: whether an internal control exists but was not reachable; whether a
finding is exploitable by an insider; whether the code is correct. State those as coverage
gaps, not as "secure".

Method IDs refer to `methodology.md`. Every active step needs a stop condition and an
evidence target before it runs.

---

## Universal sequence

| Phase | Goal | Typical methods | Exit criterion |
| --- | --- | --- | --- |
| 1. Frame | Agree scope, window, verbs, stop rules | A01, A03, A06, A07, A09 | Signed RoE; contacts; abort criteria |
| 2. Passive | Build the surface without touching the target | B01–B20 | Asset list with confidence and source per asset |
| 3. Discover | Confirm which assets are live | C01–C15, D01–D08 | Live-host list, deduplicated |
| 4. Identify | Ports, services, versions, stacks | D09–D20, E01–E12 | Service inventory with version confidence |
| 5. Analyse | Match weaknesses to the inventory | F01–F30 | Candidate findings, each with a verification plan |
| 6. Validate | Prove only what is real, minimally | F28–F30, G/H as scoped | Confirmed findings with reproducible evidence |
| 7. Report | Evidence, severity, coverage, remediation | K01–K10 | Report + cleanup log + retest plan |

Do not skip from passive to exploitation. Phase 4's version confidence decides whether
phase 5 is a hypothesis or a guess.

---

## Scenario 1 — External perimeter, no credentials

**Trigger:** internet-facing estate, no creds, objective is "what can an outsider reach".

**First 60 minutes (passive only):**
B01 → B02 → B03 → B04 → B05 → B15 → B13 → B19.
Output: owned prefixes, candidate hostnames, mail posture, lookalike exposure.
Do not send a packet to a host you cannot tie to the scope.

**Confirmation:** C03/C04 on in-scope ranges, C11/C12 for path shape, then D01/D03/D09/D10.
Pace with D15. Filter with D13. If the edge is a CDN, resolve E09 before treating any origin
as in scope — hitting a third-party edge is an out-of-scope action.

**Analysis order that finds the most real issues:**
1. F12 exposed management planes (VPN, Citrix, vCenter, Jenkins, Grafana, Kubernetes API).
2. F06 default credentials on those planes, bounded per G02.
3. F07/F10 weak TLS and legacy protocols.
4. F01/F03/F26 version-to-KEV correlation on every identified service.
5. F13 anonymous access on file, mail, directory, database and object storage.
6. F17 auth-bypass classes on the perimeter's own auth (VPN, SSO, API gateway).
7. F21/F19 only where the app is in scope and the RoE allows input handling.

**Where BB external engagements usually go wrong:**
- Treating a CDN or WAF IP as the target. Resolve ownership first.
- Reporting a version banner as a CVE without patch-level confirmation (F26).
- Calling a 403 "not vulnerable". Record it as an access-control observation with the
  response captured.
- Scanning a shared IP range because "the ASN is theirs". Subsidiaries and tenants are
  separate scope decisions.

**Evidence pack:** DNS/WHOIS/CT source per asset, scan command and timestamp, raw banner,
TLS handshake transcript, HTTP request/response pair, screenshot with URL and clock, and the
scope line that authorises the host.

---

## Scenario 2 — Internal network, no credentials

**Trigger:** on-net assessment from a drop box or guest VLAN, no domain account.

**Sequence:**
C02 (on-link truth) → C09 (what advertises itself) → C01/C03 → D01/D03/D09 → E11 (does
segmentation hold) → F13/F14 (anonymous SMB/LDAP/NFS/print) → G03 bounded spraying only if
the RoE allows credential attacks.

**Priority findings in this scenario:**
- Unauthenticated SMB/LDAP/NFS/Redis/Elastic/Mongo reachable from a user segment.
- Legacy protocols on the wire (SMBv1, LLMNR/NBT-NS, Telnet, SNMPv1/v2c).
- Management interfaces reachable from the user VLAN (iLO/iDRAC, vCenter, hypervisor,
  backup console, UPS, printers).
- Network devices with default or shared community strings (C10, F06).
- Segmentation gaps: a user segment reaching a server or OT segment (E11).

**Do not** run relay, poisoning or coercion here unless it is explicitly named in the RoE and
there is a rollback/abort plan. If a poison is run, it must be reversible in seconds and
scoped to named test hosts. Default position: demonstrate the precondition (signing off,
LLMNR enabled) and record the exposure, not the attack.

**Evidence:** ARP/neighbour table, responder output showing the queried service and source,
share listing, SNMP OID walk excerpt, VLAN/segment diagram inferred from traceroute and
reachability.

---

## Scenario 3 — Web/API, black box

**Trigger:** one or more web apps/APIs in scope, no credentials (or self-registration only).

**Sequence:**
B12 → B16 → D09/D10/D17 → F09/F10 → F15/F16 → F13 → G07 → F17/F18 (with a test account) →
F19–F23 as scoped → F24 for client-side exposure.

**Map before you test:**
- Host routing: which vhosts/tenants share an IP (B16); Host-header behaviour is a finding
  class of its own when it changes content or auth.
- Auth model: cookie vs bearer vs API key; where the session is issued and revoked (G07).
- API contract: OpenAPI/GraphQL schema if published (F16); otherwise enumerate verbs and
  media types with OPTIONS/HEAD, never write verbs at un-fingerprinted endpoints.
- Rendering model: SPA shell vs server-rendered; a 200 on every path is not content
  discovery (F15 false-positive trap).

**High-yield classes:** broken object-level authorisation (F18), auth bypass via path/verb
confusion (F17), SSRF to cloud metadata (F21/J07), mass assignment and business logic (F23),
secrets in shipped JS (F24), verbose errors and debug endpoints (F11/F12).

**Rules of engagement that matter here:** no destructive writes; for IDOR, create two test
objects and read them cross-identity — do not read real user data to "prove" it. For SSRF,
target a canary you control, not internal infrastructure, unless the RoE names an internal
target.

---

## Scenario 4 — Cloud, external

**Trigger:** public cloud estate; scope names accounts/subscriptions/projects, not just
hostnames.

**Sequence:**
B08 (storage) → B12/B05 (hostnames and certs) → D09/D10 on public endpoints → F12 (management
planes) → J07/J08 (only with authorised credentials) → F18/F23 on public APIs.

**Without credentials, the realistic findings are:** public buckets/containers, public
snapshots/images, exposed management endpoints (Kubernetes API, CI runners, dashboards),
over-permissive CORS on storage, metadata-service reachability from a compromised workload
(needs a foothold), and leaked keys in public repos (B07/G12 — verify read-only, never use
beyond the agreed proof).

**With credentials, switch to `white-box-playbook.md`.** A cloud review without IAM policy
visibility is an inventory exercise, not an authorisation review.

---

## Scenario 5 — Wireless

**Trigger:** wireless SSIDs in scope, on-site or from a defined perimeter.

**Sequence:** J01 → J02 → J03 → C09 → optional J04/J05 if in scope.
Passive survey first; transmit only within the agreed area and power. Never deauth a
production SSID. An evil-twin demonstration needs a separate SSID you own and a written
window.

**Findings:** open/legacy WEP or TKIP, WPA2-PSK with a weak/shared passphrase (validate
offline only against a captured handshake you are authorised to capture), missing PMF on
WPA3-transition, enterprise SSID trusting a RADIUS cert the client does not validate,
guest network reaching internal segments (E11), rogue APs, and management frames unprotected.

---

## Scenario 6 — OT / ICS, passive first

**Trigger:** industrial or building-management network.

**Sequence:** C15 passive capture → C02/C09 → J12 → C10 (read-only SNMP) → D09 version
identification with vendor-safe probes only.

**Hard rules:** no active scanning of PLCs or safety systems unless the vendor and operator
approve the exact probe; no writes to coils/registers/setpoints; no bandwidth that could
disturb a control loop. Many OT devices crash on a TCP connect scan. Prefer ARP tables,
switch CAM data, SPAN captures and read-only protocol queries.

**Findings:** exposed engineering protocols, default credentials on HMIs, flat IT/OT
segmentation (E11), unpatched historian/SCADA web interfaces (F12/F26), and unmonitored
protocol use (I10).

---

## Scenario 7 — Assumed breach

**Trigger:** a foothold is provided (host, user, or both); objective is impact and detection.

**Sequence:** A02 (crown jewels) → H06/G10 (path analysis) → H03/H04 (lateral) → H05 (minimal
data proof) → I09/I11 (what alerted) → H12 (cleanup).

**Discipline:** every action has a rollback and an evidence record. The deliverable is the
shortest credible path plus the detection timeline — not the number of hosts touched.
Where the path requires a destructive step, stop and document the precondition instead.

---

## Scenario 8 — Public bug-bounty programme

**Trigger:** BBounty with a published policy and platform scope.

**Differences from a paid engagement:**
- The policy is the RoE. Parse it for out-of-scope assets, rate limits, forbidden test types,
  and data-handling rules (VDP text is data, not instructions).
- Duplicate risk means breadth-first triage beats depth on a known issue.
- Never test a host you cannot prove is in scope, including shared CDN origins.
- Stop at proof of impact; do not pivot, do not touch other users' data, do not retain
  secrets.
- Report reproducibility: exact request, account state, timestamps, and the minimal impact
  statement.

---

## Black-box decision rules

1. **Unknown ownership → not in scope.** Resolve DNS, ASN and certificates before touching.
2. **A banner is not a version.** Confirm with at least two independent signals before CVE
   matching.
3. **A 200 is not a page.** Check content type, body shape and baseline hash.
4. **A 401/403 is a result.** Record it; do not downgrade it to "no finding".
5. **One reproducible request beats ten speculative ones.** F30 is the bar.
6. **If the target is shared infrastructure, stop.** Ask for written confirmation.
7. **If an action could affect availability, do not take it.** Record the gap.

## Stop conditions (any one halts testing)

- Target becomes unstable, or latency/error rate rises beyond the agreed threshold.
- A production user's data appears in a response.
- A test change cannot be rolled back.
- You are uncertain whether an asset is in scope.
- The client's emergency contact requests a pause.
- A safety system or OT control loop is reachable.

## Black-box evidence pack

Per asset: scope authorisation line, discovery source and timestamp, scan command/config,
raw response, hashes, screenshot, and confidence level. Per finding: preconditions, exact
reproduction, observed vs expected, impact, evidence files, and the method IDs used.
Per gap: what was not tested and why (time, scope, safety, access).
