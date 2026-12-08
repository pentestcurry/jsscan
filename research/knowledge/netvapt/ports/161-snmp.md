# 161/udp — SNMP (Simple Network Management Protocol)

## Scope and safety

Authorized testing only, with every community string and v3 credential used drawn from the engagement's approved list — guessing communities is credential brute force and must be explicitly in scope. All validation here is read-only: `GET`, `GETNEXT`, `GETBULK`, `WALK` and v3 discovery. Never issue `SET` against production, not even on a "harmless" OID; never upload a configuration via SNMP/TFTP chaining; never enable a trap sink you do not own; and never replay a captured trap or spoof a trap source. `GETBULK` with large `max-repetitions` is an amplification primitive — keep one reply per request, cap at 10 repetitions, ≤ 1 req/s per host, and never test reflection with spoofed sources. Community-string searches must be limited to a short, written candidate list rather than dictionary attack, and `snmp-brute` must never be run without the ROE naming it.

## Fingerprint signals

- 161/udp is silent unless you speak SNMP: the existence of a listener is proven only by an answered `GET`/`GETNEXT` (v1/v2c community or v3 USM), so `open|filtered` means nothing on its own.
- v1 vs v2c vs v3 is derived from the message structure: v1 has no `errorStatus` for `tooBig` handling differences (RFC 1157), v2c uses `GetBulkRequest`/`GetNextRequest` PDU types 0xA5/0xA1 (RFC 3416), v3 adds the USM/VACM header with `msgAuthoritativeEngineID` (RFC 3412/3414).
- `sysObjectID` (1.3.6.1.2.1.1.2.0) is the vendor's authoritative pointer into the registration tree and is far more reliable than `sysDescr`; `sysDescr` (…1.1.0) carries the firmware/OS string; `sysServices` (…1.7.0) encodes the OSI layer bitmask and infers device role; `sysORTable` (1.3.6.1.2.1.1.9) lists the MIB modules the agent supports, which identifies the vendor implementation.
- `snmpEngineID` (1.3.6.1.6.3.10.2.1.1.0) reveals the engine's architecture byte and often the vendor/MAC/host component — it is also the pivot for v3 user enumeration.
- v3 capability matrix: `noAuthNoPriv`, `authNoPriv`, `authPriv` acceptance, plus the auth protocol (MD5/SHA-1/SHA-2 family) and priv protocol (DES/3DES/AES-128/192/256 per RFC 3826, or TLS/DTLS per RFC 6353) offered in the `usmStats`/report PDUs.
- False-fingerprint traps: NAT/proxy SNMP forwarders answering on behalf of many devices with one `sysObjectID`; management platforms (Cisco Prime, SolarWinds, Zabbix) proxying and rewriting `sysName`; honeypots emulating a device with a static MIB-II subset and no vendor extensions; IPS devices returning a canned response or dropping only `GETBULK`; SNMPv3 agents that answer discovery but never authenticate, looking "open"; IPv6-only agents; TCP/161 listeners (RFC 3430) missed by a UDP-only scan.

## Scenario catalogue (50+)

| # | Scenario | Check | Signal | Severity | Source | Safety | Status | Reviewed | Gain | Tools | Rollback |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | UDP 161 reachability | Send one `GET sysDescr.0` with an approved credential and confirm a response | Valid SNMP response PDU with a non-null value | Info | RFC 1157 | safe | manual |  | medium | - | - |
| 2 | Version support matrix | Determine which of v1, v2c and v3 the agent accepts | Independent success per version using the same approved credential material | Low | RFC 3584 | passive | manual |  | medium | - | - |
| 3 | Default community strings | Test only the site's approved candidate list (e.g. `public`, `private`) — no dictionary attack | Successful `GET` with a candidate community | Critical | RFC 1157 | safe | manual |  | medium | - | - |
| 4 | Community reuse across the fleet | Compare which communities work on multiple hosts of the same role | One community name accepted by many devices | High | CIS Cisco IOS Benchmark | passive | manual |  | medium | - | - |
| 5 | Read-write community identification | Classify (do not exercise) whether a community has write authority by checking the VACM view it maps to | Write-capable view visible in `vacmAccessTable`/`vacmViewTreeFamilyTable` | Critical | RFC 3415 | state_changing | manual |  | medium | - | reversibility-and-cleanup.md |
| 6 | Community string in transit | Capture one exchange and confirm the community travels in cleartext | Community bytes visible in the datagram payload | High | RFC 1157 | passive | manual |  | medium | - | - |
| 7 | Community brute-force resistance | Verify the agent rate-limits or logs repeated failures rather than answering indefinitely (bounded test only) | Failure responses logged; source blocked after N attempts | Medium | CIS Cisco IOS Benchmark | passive | manual |  | medium | - | - |
| 8 | v3 discovery | Send a discovery probe and read `msgAuthoritativeEngineID` and engine boots/time | Engine ID and boot counter returned pre-authentication | Info | RFC 3414 | safe | manual |  | medium | - | - |
| 9 | v3 user enumeration oracle | Compare agent responses to unknown-user versus wrong-key attempts to see whether a username oracle exists | Distinguishable `usmStatsUnknownUserNames` vs `usmStatsWrongDigests` reports | Medium | RFC 3414 | passive | manual |  | medium | - | - |
| 10 | v3 auth protocol strength | Determine whether MD5/SHA-1 are still accepted versus SHA-2 only | Accepted auth protocol from the successful session | High | RFC 3414 | passive | manual |  | medium | - | - |
| 11 | v3 privacy protocol strength | Determine whether DES/3DES are accepted versus AES-128/192/256 | Accepted priv protocol from the successful session | High | RFC 3826 | passive | manual |  | medium | - | - |
| 12 | v3 noAuthNoPriv user | Identify users configured at `noAuthNoPriv` (unauthenticated) | Successful session with the security level reported as noAuthNoPriv | High | RFC 3414 | passive | manual |  | medium | - | - |
| 13 | v3 authNoPriv exposure | Identify users at `authNoPriv`, where OID values traverse the network unencrypted | Successful authenticated-but-unencrypted walk | High | RFC 3414 | passive | manual |  | medium | - | - |
| 14 | v3 authPriv enforcement | Confirm which sensitive views require `authPriv` | `authorizationError`/`accessDenied` on sensitive OIDs at lower levels | Medium | RFC 3415 | safe | manual |  | medium | - | - |
| 15 | Engine ID architecture leakage | Decode the engine ID's architecture byte and embedded component | Engine ID structure revealing vendor/host/MAC material | Low | RFC 3414 | passive | manual |  | medium | - | - |
| 16 | `sysDescr` disclosure | Read the full system description string | OS/firmware version and build in `sysDescr` | Low | RFC 3418 | passive | manual |  | medium | - | - |
| 17 | `sysObjectID` vendor mapping | Resolve the OID to a vendor and product family | `sysObjectID` under a known enterprise subtree | Info | RFC 3418 | safe | manual |  | medium | - | - |
| 18 | Firmware version → advisory mapping | Map the disclosed version to vendor security advisories (no exploitation) | Version string plus the vendor's published fixed-release list | High | CIS Cisco IOS Benchmark | passive | manual |  | medium | - | - |
| 19 | Device identity and serials | Read `sysName`, `sysLocation`, `sysContact` and vendor serial OIDs | Hostname, site location, named contact, serial number | Medium | RFC 3418 | passive | manual |  | medium | - | - |
| 20 | `sysServices` role inference | Decode the layer bitmask to infer router/switch/server roles | Bitmask value in `sysServices.0` | Info | RFC 3418 | passive | manual |  | medium | - | - |
| 21 | Full MIB-II walk | Walk `1.3.6.1.2.1` and record the returned subtree size and content | Subtree inventory; count of reachable OIDs | Medium | RFC 3418 | safe | manual |  | medium | - | - |
| 22 | Interface inventory | Walk `ifDescr`/`ifPhysAddress`/`ifOperStatus` (1.3.6.1.2.1.2.2) | Interface names, MACs and link state | Medium | RFC 3418 | safe | manual |  | medium | - | - |
| 23 | IP address disclosure | Walk `ipAdEntAddr` (1.3.6.1.2.1.4.20.1.1) | All configured IPv4 addresses | Medium | RFC 3418 | safe | manual |  | medium | - | - |
| 24 | Routing table disclosure | Walk `ipRouteTable` (1.3.6.1.2.1.4.21) | Full routing table including internal prefixes | High | RFC 3418 | safe | manual |  | medium | - | - |
| 25 | ARP / neighbour table disclosure | Walk `ipNetToMediaTable` (1.3.6.1.2.1.4.22) | IP-to-MAC mappings for the segment | Medium | RFC 3418 | safe | manual |  | medium | - | - |
| 26 | Connection table disclosure | Walk `tcpConnTable` (1.3.6.1.2.1.6.13) / `udpTable` (1.3.6.1.2.1.7.5) | Established sessions and listening ports, a remote netstat | High | RFC 3418 | safe | manual |  | medium | - | - |
| 27 | Process list disclosure | Walk `hrSWRunTable` (1.3.6.1.2.1.25.4.2) on host agents | Running process names and paths | High | RFC 2790 | safe | manual |  | medium | - | - |
| 28 | Installed software disclosure | Walk `hrSWInstalledTable` (1.3.6.1.2.1.25.6.3) | Installed package list with versions | High | RFC 2790 | safe | manual |  | medium | - | - |
| 29 | Storage / filesystem disclosure | Walk `hrStorageTable` (1.3.6.1.2.1.25.2.3) | Mounted filesystems, sizes, usage | Medium | RFC 2790 | safe | manual |  | medium | - | - |
| 30 | Windows service disclosure | Enumerate services and software via the Windows agent MIBs | Service names and software inventory (`snmp-win32-services`) | High | nmap.org/nsedoc/scripts/snmp-win32-services.html | passive | manual |  | medium | - | - |
| 31 | VACM configuration read | Walk `vacmAccessTable` (1.3.6.1.6.3.16.1.4) and `vacmViewTreeFamilyTable` (…16.1.5) | Group/view mappings revealing over-broad read or write views | High | RFC 3415 | safe | manual |  | medium | - | - |
| 32 | USM user table read | Walk `usmUserTable` (1.3.6.1.6.3.15.1.2.2) where permitted | User names (never key material) and their auth/priv requirements | High | RFC 3414 | safe | manual |  | medium | - | - |
| 33 | Community-to-group mapping | Determine which VACM group each community is mapped to | Group grant consistent with `vacmSecurityToGroupTable` | Medium | RFC 3415 | passive | manual |  | medium | - | - |
| 34 | Trap destination disclosure | Walk `snmpTargetAddrTable` (1.3.6.1.6.3.12.1.2) and `snmpTargetParamsTable` (…12.1.3) | Trap/inform receiver IPs reveal the management platform | Medium | RFC 3413 | safe | manual |  | medium | - | - |
| 35 | Trap community strength | Review whether traps use a default/shared community | Trap community configured equal to the read community | High | RFC 3413 | passive | manual |  | medium | - | - |
| 36 | Trap receiver spoofing exposure | Assess whether the receiver accepts traps from non-allow-listed sources (config review; no spoofed traps sent) | Receiver ACL review; `snmpTargetAddrTable` source restrictions | Medium | RFC 3413 | safe | manual |  | medium | - | - |
| 37 | Inform vs trap usage | Determine whether informs (acknowledged) or unacknowledged traps are configured | `snmpTargetParamsTable` row type and retry/timeout columns | Low | RFC 3413 | passive | manual |  | medium | - | - |
| 38 | SNMP proxy / forwarding chains | Read the SNMP-PROXY-MIB `snmpProxyTable` to find agents relaying to other agents | Proxy rows mapping a community to a target device | High | RFC 3413 | passive | manual |  | medium | - | - |
| 39 | v1→v2c proxy translation | Check whether a v1 request is proxied to a v2c-only agent (or the reverse) | Successful v1 read against a device advertising v2c-only MIBs | Medium | RFC 3584 | passive | manual |  | medium | - | - |
| 40 | Vendor extension MIBs | Walk the vendor enterprise subtree (e.g. CISCO-*, HPE-*, JUNIPER-*) | Vendor OIDs returned beyond MIB-II | Low | RFC 2578 | safe | manual |  | medium | - | - |
| 41 | Sensitive vendor OIDs (scoped) | Only where the ROE permits, read configuration-oriented OIDs without writing (e.g. running-config OID) | OID returns configuration text | Critical | CIS Cisco IOS Benchmark | safe | manual |  | medium | - | - |
| 42 | Write access classification | Determine whether *any* view grants write to a writable OID — classify only, never `SET` | Write grant in `vacmViewTreeFamilyTable` with `exact`/`included` write view | Critical | RFC 3415 | state_changing | manual |  | medium | - | reversibility-and-cleanup.md |
| 43 | `GETBULK` availability and cost | Confirm `GetBulkRequest` works and record the response size for a fixed `max-repetitions` | Multi-varbind response per single request | Medium | RFC 3416 | safe | manual |  | medium | - | - |
| 44 | `GETBULK` amplification factor | Compute response bytes ÷ request bytes for one bounded bulk request (no spoofing) | Byte ratio per request at a documented repetition count | High | MITRE ATT&CK T1498.002 | safe | manual |  | medium | - | - |
| 45 | `tooBig` handling | Send one request that must exceed the agent's max message size and observe the error | Proper `tooBig` error rather than a fragmented or dropped reply | Low | RFC 1157 | safe | manual |  | medium | - | - |
| 46 | Source-ACL enforcement | Test whether the agent restricts by source address (from an in-scope but non-management source) | Response from a source outside the documented management subnet | High | CIS Cisco IOS Benchmark | safe | manual |  | medium | - | - |
| 47 | SNMP over TCP 161 | Check whether the agent also listens on TCP 161 (RFC 3430) | TCP connect + framed SNMP response | Low | RFC 3430 | passive | manual |  | medium | - | - |
| 48 | SNMP over IPv6 | Probe the IPv6 address when IPv4 is ACL-restricted | v3/v2c response over IPv6 only | Medium | RFC 3417 | safe | manual |  | medium | - | - |
| 49 | SNMP on non-standard port | Look for agents on alternate UDP ports (containers, appliances, test rigs) | Valid SNMP PDU on a non-161 port | Low | NIST SP 800-115 | safe | manual |  | medium | - | - |
| 50 | DTLS/TLS transport model | Check for SNMP over TLS/DTLS (RFC 6353) as the modern alternative | TLS/DTLS handshake on the configured port with an SNMP PDU inside | Info | RFC 6353 | passive | manual |  | medium | - | - |
| 51 | Default-community appliances | Test printers, UPS, PDUs and BMC-style devices for known vendor default communities (approved short list) | Successful read on a device with a documented default community | Critical | CIS Benchmark (device platform) | safe | manual |  | medium | - | - |
| 52 | Unauthenticated device inventory | Enumerate what an unauthenticated read discloses across the fleet (network topology mapping) | Hostnames, addresses and routing data from many devices | High | MITRE ATT&CK T1602.001 | passive | manual |  | medium | - | - |
| 53 | Management-plane exposure boundary | Confirm SNMP is reachable only from the management VLAN | Success from a user or server segment source | High | CIS Cisco IOS Benchmark | safe | manual |  | medium | - | - |
| 54 | Rate limiting / CoPP | Determine whether SNMP request throttling or control-plane policing is configured (bounded probe) | Requests answered continuously with no drop or backoff | Medium | CIS Cisco IOS Benchmark | passive | manual |  | medium | - | - |
| 55 | Detection: walk / bulk pattern | Validate the alert for many sequential `GETNEXT`/`GETBULK` from one source | Sustained one-directional burst of SNMP requests with large responses | Medium | MITRE ATT&CK T1602.001 | safe | manual |  | medium | - | - |
| 56 | Detection: community brute force | Confirm alerting on repeated failed community authentications | `snmpInvalidMsgs`/authentication-failure traps rising per source | High | MITRE ATT&CK T1110 | safe | manual |  | medium | - | - |
| 57 | Detection: v3 authentication failures | Confirm logs for `usmStatsUnknownUserNames` / `usmStatsWrongDigests` reports | Agent-side USM statistics and trap events per source | Medium | RFC 3414 | safe | manual |  | medium | - | - |
| 58 | Detection: SNMP `SET` audit | Verify that any write attempt (including authorized lab tests) is logged and alerted | Configuration-change log entry with OID, old/new value and source | High | CIS Cisco IOS Benchmark | state_changing | manual |  | medium | - | reversibility-and-cleanup.md |
| 59 | Detection: trap-source anomaly | Confirm alerts on traps arriving from unexpected sources or with unexpected community | Trap records failing the expected-source baseline | Medium | RFC 3413 | safe | manual |  | medium | - | - |
| 60 | Detection: UDP 161/162 flow coverage | Determine whether sensors capture UDP 161/162 at all | Confirmed request/response with no corresponding flow record | Medium | NIST SP 800-115 | passive | manual |  | medium | - | - |
| 61 | Detection: canary OID / honeypot agent | Validate a decoy SNMP agent that alerts on any `GET` beyond `sysDescr` | Canary alert on the first OID outside the allow-list | Info | MITRE ATT&CK T1046 | safe | manual |  | medium | - | - |

## Tool map

- `snmpget -v2c -c <community> -On <host> 1.3.6.1.2.1.1.1.0` — single read. Always use `-On` so evidence is numeric OIDs, not MIB names that vary by local MIB files.
- `snmpwalk -v2c -c <community> -On -Cc <host> 1.3.6.1.2.1` — MIB-II walk; `-Cc` tolerates non-increasing OIDs instead of aborting. Cap with `-t 2 -r 1`.
- `snmpbulkget -v2c -c <community> -Cn0 -Cr<small> <host> <OID...>` — bounded bulk read; keep `-Cr` ≤ 10 so the amplification test stays honest and non-abusive.
- `snmpwalk -v3 -l authPriv -u <user> -a SHA-256 -x AES-128 ...` — v3 at each security level to build the acceptance matrix; `-l noAuthNoPriv` / `authNoPriv` / `authPriv` are the three probes.
- `snmpget -v3 -l noAuthNoPriv -u <user> ... 1.3.6.1.6.3.10.2.1.1.0` — engine ID discovery without credentials.
- `nmap -sU -p161 --script snmp-info,snmp-sysdescr <host>` — `snmp-info` and `snmp-sysdescr` are `safe` and give the vendor/version triple without touching sensitive subtrees.
- `nmap -sU -p161 --script snmp-interfaces,snmp-netstat,snmp-processes <host>` — `safe`-category enumerators; `snmp-processes` is a real process list, so scope it.
- `nmap -sU -p161 --script snmp-brute <host>` — brute-force category; only with a written candidate list and explicit ROE approval.
- `nmap -sU -p161 --script snmp-win32-services,snmp-win32-software <host>` — Windows agent inventory; `safe` category but reveals a lot, so treat output as sensitive.
- `onesixtyone -c <approved-community-file> <host>` — paced community validation against an approved list only.
- Avoid entirely: `snmpset`, `snmptrap` with a spoofed source, `snmpwalk` against write views, `snmpwalk -v1` loops against rate-limited devices, and any SNMP→TFTP config pull.

## False-positive traps

- Management-platform proxies and NAT forwarders answer for many devices behind one IP: `sysObjectID` is the proxy's, not the device's, so every reading must be attributed by `sysName` and confirmed by a directly reachable probe.
- Honeypots emulate a plausible device with a canned MIB-II subset; absence of any vendor enterprise OIDs on a device that claims to be a Cisco/HPE box is the giveaway.
- `sysDescr` is frequently a free-text field the operator can set — never derive firmware version from it alone; corroborate with `sysObjectID`, `sysORTable` and a vendor OID.
- An `authorizationError`/`noSuchObject` on a sensitive OID is often correct VACM behaviour rather than a broken agent, and does not mean the credential is invalid.
- Default-community success on a printer or UPS can be a vendor-mandated read-only view with no sensitive content — rate it on what was actually readable, not on the community name alone.
- `snmpwalk` aborting mid-tree looks like "restricted view" but is usually the walk tool's strict ordering check; re-run with `-Cc` before drawing conclusions.
- A filtered 161 from one segment and open from another is normal management-plane segmentation; record the source address with every result.
- v3 discovery replies are not authenticated — an attacker-controlled or honeypot agent can return any engine ID, so an engine ID alone is not proof of identity.

## Reporting notes

Evidence to capture: the exact credential material used (by reference to the ROE, never the secret itself in the report body), the per-version and per-security-level acceptance matrix, numeric OIDs with returned values for the sensitive findings (routing table, ARP, connections, processes, VACM), `sysObjectID` plus `sysORTable` for device attribution, byte counts for the `GETBULK` amplification ratio, and source addresses/timestamps for every request.

Severity rationale: a working default community or any read-write community is Critical, because it converts directly into device reconfiguration. Rate on the data actually disclosed: routing/ARP/connection tables from a network device, or process/software lists from a host, are High; identity and firmware strings are Low/Medium; v3 with SHA-1/DES is High for crypto weakness even though the credential is strong. Amplification findings are rated on the measured `GETBULK` ratio combined with the absence of source ACLs.

Remediation framing: migrate to SNMPv3 `authPriv` with SHA-2 and AES, and delete v1/v2c communities entirely; bind views to the minimum subtree each consumer needs and make every write view explicit and audited; enforce management-plane source ACLs (and CoPP) on 161/162; set `sysLocation`/`sysContact` only with non-sensitive text; restrict trap receivers to the management platform and prefer informs with `authPriv`; disable SNMP on devices that have no consumer; and enable authentication-failure traps plus flow capture on 161/162 so enumeration and brute force are observable.
