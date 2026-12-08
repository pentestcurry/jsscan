# 139/tcp — NetBIOS Session Service (NBT over TCP/IP)

## Scope and safety

Authorized testing only, on named hosts, with the ROE stating whether anonymous/null sessions and share listing are permitted — on modern Windows these are the same mechanisms used by real attackers, and clicking through them in production can trigger account lockout or SOC escalation. Validation here is read-only: NBSTAT wildcard name queries, one NBSS session request to negotiate a dialect, and authenticated (or explicitly approved anonymous) list operations. Never force a browser election, never register or de-register a NetBIOS name on a production network, never send broadcast storms, never poison a name cache, and never use NetBIOS as a reflection source with spoofed sources. UDP 137 (name service) and UDP 138 (datagram service) probes must be paced to ≤ 1 req/s and never broadcast to a production subnet — unicast only, to named hosts. Do not run credential-spray or NTLM-relay tests; assess relay exposure by configuration review only.

## Fingerprint signals

- TCP/139 carries NBSS: a 4-byte session header where message type 0x00 is a session message and 0x81/0x82/0x83/0x84/0x85 are session request / positive response / negative response / retarget response / keepalive (RFC 1002). A `0x82` reply to a session request for `*SMBSERVER<00>` proves the file-server service is listening.
- UDP/137 carries NBNS: name query, registration, de-registration and WACK opcodes (RFC 1002); the R (response) bit in the flags field distinguishes answers from queries, and the name is first-level encoded (each nibble becomes `A`+nibble, 32 characters), so the wildcard `*` appears as `CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA`.
- NBSTAT with the wildcard name returns the node's **name table**: 16-byte names with suffix bytes — `<00>` workstation, `<20>` file server, `<03>` messenger, `<06>` RAS server, `<1B>` domain master browser, `<1C>` domain controllers group, `<1D>` local master browser, `<1E>` browser election, `<01>`? — plus the unit-ID field, which leaks the MAC address and, in older stacks, the group name in plain ASCII.
- UDP/138 carries NBDS: datagram distribution, broadcast/multicast-originated, and the second-level name-resolution semantics used by the browser (RFC 1001/1002).
- Browser role is inferred from presence of `<1D>` (local master) and `<1B>` (domain master); browse lists are the discovery artefact.
- SMB dialect over 139 identifies the era: `NT LM 0.12` is SMB1; modern Windows answers SMB2/3 on 445 but leaves 139 as SMB1/NBSS-only, so a 139 listener that negotiates SMB1 is an old or deliberately compatible stack.
- False-fingerprint traps: Samba on Linux/NAS mimicking a Windows name table exactly; printer/MFP devices and IPMI-style appliances exposing 139 by default; `nmbd` in a container answering for names it does not own; WINS servers relaying a name query so the answer comes from a different host; honeypots running `impacket`'s SMB server that answers NBSS but has no browse list; UTM/VPN concentrators terminating NBSS and re-originating it; IPv6-only hosts where NetBIOS is effectively dead and LLMNR/mDNS has taken over.

## Scenario catalogue (50+)

| # | Scenario | Check | Signal | Severity | Source | Safety | Status | Reviewed | Gain | Tools | Rollback |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | TCP/139 exposure baseline | Confirm NBSS reachability from the assessment source and classify the exposure tier | TCP connect accepted on 139 (no TLS, no auth yet) | Medium | NIST SP 800-115 | safe | manual |  | medium | - | - |
| 2 | UDP/137 exposure | Probe NBNS unicast to a named host and record whether name queries are answered | Name query response packet with R bit set | Medium | RFC 1002 | safe | manual |  | medium | - | - |
| 3 | UDP/138 exposure | Probe NBDS reachability with a single datagram to a named host | Datagram service response or ICMP port-unreachable | Low | RFC 1002 | safe | manual |  | medium | - | - |
| 4 | Transport split 139 vs 445 | Determine whether SMB is reachable on 139 only, 445 only, or both | `nmap -sT -p139,445` states recorded together | Medium | MS-SMB2 (Microsoft Learn) | passive | manual |  | medium | - | - |
| 5 | NBSTAT name-table query | Query the wildcard name and decode the full name table | 16-byte names with suffix bytes and flags per entry | Medium | nmap.org/nsedoc/scripts/nbstat.html | passive | manual |  | medium | - | - |
| 6 | Name-type decoding | Map suffix bytes to roles (`<00>` workstation, `<20>` file server, `<1B>`/`<1D>`/`<1E>` browser, `<1C>` DC group, `<03>` messenger, `<06>` RAS) | Role map derived from the name table | Info | RFC 1002 | passive | manual |  | medium | - | - |
| 7 | Workgroup / domain identification | Extract the workgroup/domain name from `<00>` group or `<1C>` entries | Domain or workgroup string in the name table | Low | RFC 1002 | safe | manual |  | medium | - | - |
| 8 | Browser role identification | Identify local master browser (`<1D>`) and domain master browser (`<1B>`) holders | Name table shows the browser role as registered/unique vs group | Low | RFC 1002 | passive | manual |  | medium | - | - |
| 9 | MAC / unit-ID disclosure | Determine whether NBSTAT leaks the adapter MAC or a serial-like unit ID | Unit-ID field in the NBSTAT response | Info | nmap.org/nsedoc/scripts/nbstat.html | passive | manual |  | medium | - | - |
| 10 | File-server service confirmation | Confirm `<20>` is registered and that a session request for `*SMBSERVER<00>` succeeds | NBSS positive session response (0x82) | Low | RFC 1002 | safe | manual |  | medium | - | - |
| 11 | NBSS session negotiation | Send one session request and record the response type (0x82 positive / 0x83 negative / 0x84 retarget) | Response message type byte in the 4-byte NBSS header | Low | RFC 1002 | safe | manual |  | medium | - | - |
| 12 | NBSS retarget behaviour | Note a retarget (0x84) response, which discloses an alternate name/IP for the service | Retarget response containing the called name | Info | RFC 1002 | safe | manual |  | medium | - | - |
| 13 | Session-message length handling | Observe whether the length field is honoured and bounded (single legitimate message only) | No truncation/oversize acceptance within a single exchange | Low | RFC 1002 | passive | manual |  | medium | - | - |
| 14 | SMB1 dialect negotiation | Negotiate once and record the returned dialect (`NT LM 0.12` = SMB1) | Dialect string in the negotiate response | High | MS-CIFS (Microsoft Learn) | safe | manual |  | medium | - | - |
| 15 | SMB2/3 on 139 | Determine whether SMB2+ is accepted on 139 (usually not by default on Windows) | SMB2 negotiate succeeds on 139 | Medium | MS-SMB2 (Microsoft Learn) | passive | manual |  | medium | - | - |
| 16 | SMB signing requirement | Check whether signing is required on the 139 session | `smb-security-mode` output: `message_signing: disabled` | High | nmap.org/nsedoc/scripts/smb-security-mode.html | passive | manual |  | medium | - | - |
| 17 | SMB1 availability on the host | Confirm whether SMB1 is enabled at all (deprecated, relay-prone) | SMB1 negotiate accepted where SMB2 is also available | High | MS-SMB2 (Microsoft Learn) | safe | manual |  | medium | - | - |
| 18 | Null session to `IPC$` | With written approval, attempt an anonymous `IPC$` connection | Anonymous session established without credentials | High | CIS Microsoft Windows Server Benchmark | safe | manual |  | medium | - | - |
| 19 | Anonymous share enumeration | List shares over the anonymous or authenticated session (read-only) | Share list including administrative and hidden shares | High | nmap.org/nsedoc/scripts/smb-enum-shares.html | passive | manual |  | medium | - | - |
| 20 | Anonymous user enumeration via SAMR over 139 | Test whether user/group enumeration succeeds anonymously through the same NBSS session | SAMR response containing account names | High | CIS Microsoft Windows Server Benchmark | safe | manual |  | medium | - | - |
| 21 | Domain / machine SID disclosure | Retrieve the domain SID over the 139 session | `S-1-5-21-...` SID in LSARPC/SAMR response | Medium | MS-LSAD (Microsoft Learn) | safe | manual |  | medium | - | - |
| 22 | `RestrictAnonymous` posture | Determine whether anonymous enumeration is blocked by policy or merely by luck | Successful anonymous enumeration vs `access_denied` with policy review | High | CIS Microsoft Windows Server Benchmark | passive | manual |  | medium | - | - |
| 23 | Guest account network logon | Check whether guest network logons are permitted (policy review plus a single benign attempt if in scope) | Guest logon accepted / `SeDenyNetworkLogonRight` review | High | CIS Microsoft Windows Server Benchmark | passive | manual |  | medium | - | - |
| 24 | NTLMv1 acceptance | Determine via config review and negotiation whether NTLMv1 is accepted on the SMB session | `LmCompatibilityLevel` < 3; NTLMv1 response accepted | High | CIS Microsoft Windows Server Benchmark | passive | manual |  | medium | - | - |
| 25 | LM hash storage | Check whether LM hashes are stored/`NoLMHash` is set | Policy review of `NoLMHash` | Medium | CIS Microsoft Windows Server Benchmark | passive | manual |  | medium | - | - |
| 26 | NTLM relay exposure | Assess by review whether the 139 session can be relayed (no signing, NTLM permitted) — no relay performed | Signing not required + NTLM accepted | High | MITRE ATT&CK T1557.001 | safe | manual |  | medium | - | - |
| 27 | Browse-list disclosure | Enumerate the browser's server list for the domain/workgroup (read-only) | List of machine names and roles from the browse list | Medium | RFC 1001 | passive | manual |  | medium | - | - |
| 28 | Browser election exposure | Review whether this host can be forced into an election (assess config only — never force one in production) | Browser role registered + election criteria in config | Medium | RFC 1001 | passive | manual |  | medium | - | - |
| 29 | Messenger service `<03>` | Detect the legacy messenger name, a WinPopup/message-spam surface | `<03>` name registered in the name table | Low | RFC 1002 | passive | manual |  | medium | - | - |
| 30 | RAS server name `<06>` | Detect RAS/remote-access service registration | `<06>` name registered | Low | RFC 1002 | passive | manual |  | medium | - | - |
| 31 | NetBIOS name registration acceptance | Review whether the network accepts unsolicited registrations (assessed from design, not by registering) | No authoritative WINS/NBNS ownership control documented | Medium | RFC 1001 | passive | manual |  | medium | - | - |
| 32 | NBNS name-conflict handling | Observe duplicate-name detection behaviour with a query only | Conflict response or negative registration pattern | Low | RFC 1002 | passive | manual |  | medium | - | - |
| 33 | WINS dependency | Determine whether the host relies on WINS and what it registers | WINS server config review; names registered with the WINS server | Medium | CIS Microsoft Windows Server Benchmark | passive | manual |  | medium | - | - |
| 34 | NetBIOS scope ID | Check for a non-default NetBIOS scope, which segments name space but risks misrouting | Scope ID string in name queries | Low | RFC 1002 | passive | manual |  | medium | - | - |
| 35 | NBT disabled where possible | Verify whether NetBIOS over TCP/IP is disabled (`NetbiosOptions = 2`) on interfaces that do not need it | Registry/policy review of the interface NBT setting | Medium | CIS Microsoft Windows Server Benchmark | passive | manual |  | medium | - | - |
| 36 | OS / build disclosure over 139 | Read the native LAN manager and OS strings from the negotiate response | `Windows Server 2019 ... 17763` style strings | Low | nmap.org/nsedoc/scripts/smb-os-discovery.html | passive | manual |  | medium | - | - |
| 37 | Server time / uptime disclosure | Read the server time and boot time from the SMB negotiate response | System time field in negotiate response | Info | MS-CIFS (Microsoft Learn) | passive | manual |  | medium | - | - |
| 38 | Session-setup auth mechanism | Determine whether extended security (NTLMSSP) or raw share-level auth is negotiated | Extended-security flag in the negotiate response | Medium | MS-CIFS (Microsoft Learn) | passive | manual |  | medium | - | - |
| 39 | Anonymous vs null session distinction | Separate "anonymous token" from "null session" semantics in the observed behaviour | Different access results for anonymous vs truly unauthenticated binding | Medium | CIS Microsoft Windows Server Benchmark | safe | manual |  | medium | - | - |
| 40 | NBNS wildcard amplification | Measure the byte ratio of one wildcard name query response (arithmetic only, no spoofing) | Response bytes ÷ request bytes for a `*` query | Medium | MITRE ATT&CK T1498.002 | passive | manual |  | medium | - | - |
| 41 | NBDS broadcast amplification posture | Document the broadcast fan-out design of UDP 138 without generating broadcast traffic | Design review of browser/datagram broadcast domains | Medium | RFC 1001 | safe | manual |  | medium | - | - |
| 42 | Broadcast name-query reflection | Record that directed broadcast name queries produce one reply per host (reflection surface) — assessed from design, never spoofed | Segment design: broadcast forwarding enabled at the router | Medium | MITRE ATT&CK T1498.002 | passive | manual |  | medium | - | - |
| 43 | Name-resolution poisoning exposure | Review whether LLMNR/NBNS fallback is enabled on clients (the precondition for responder attacks) | LLMNR policy/mDNS/NBT settings on a sample of clients | High | MITRE ATT&CK T1557.001 | passive | manual |  | medium | - | - |
| 44 | Non-Windows NetBIOS devices | Identify Samba/NAS/printer appliances exposing 139 with vendor defaults | Name table and negotiate strings inconsistent with a Windows build | Medium | nmap.org/nsedoc/scripts/nbstat.html | passive | manual |  | medium | - | - |
| 45 | Appliance default credentials | Check whether a print/NAS appliance presents a default-credential login path (single attempt with the documented default only if in scope) | Vendor default banner/login acceptance | High | CIS Benchmark (device platform) | passive | manual |  | medium | - | - |
| 46 | 139 open on tier-0 hosts | Flag DCs, Exchange, backup and hypervisor hosts still listening on 139 | Host role from name table/SMB strings plus 139 open | High | NIST SP 800-115 | safe | manual |  | medium | - | - |
| 47 | 139 open over remote access | Determine whether VPN/VDI clients expose 139 directly onto user segments | 139 reachable from a user-segment source address | High | MITRE ATT&CK T1021.002 | passive | manual |  | medium | - | - |
| 48 | IPv6 implications | Confirm NetBIOS is IPv4-only and that LLMNR/mDNS substitutes exist on IPv6 segments | No NBNS over IPv6; LLMNR observed on the segment | Low | RFC 1001 | safe | manual |  | medium | - | - |
| 49 | Adjacent interface exposure over NBSS | Test whether spoolss/winreg-class interfaces are reachable through the same 139 session (read-only) | Interface reachable over `\pipe\` on 139 | High | MS-RPCE (Microsoft Learn) | safe | manual |  | medium | - | - |
| 50 | Cross-VLAN name resolution | Check whether NBNS queries cross VLAN boundaries into user segments | Queries answered across a routed boundary | Medium | NIST SP 800-115 | passive | manual |  | medium | - | - |
| 51 | Detection: NBSTAT wildcard sweep | Validate the alert for repeated wildcard name queries from one source | Burst of `*` queries against many hosts in a short window | Info | MITRE ATT&CK T1018 | safe | manual |  | medium | - | - |
| 52 | Detection: NBNS name-query burst | Confirm telemetry for high-rate name queries across many distinct names (recon pattern) | UDP 137 query/response ratio and distinct-name count | Medium | MITRE ATT&CK T1046 | safe | manual |  | medium | - | - |
| 53 | Detection: rogue responder | Verify alerting on unsolicited NBNS/LLMNR answers (poisoning attempt) | Response with R bit set from a host that owns no such name | High | MITRE ATT&CK T1557.001 | passive | manual |  | medium | - | - |
| 54 | Detection: null-session authentication | Confirm 4624 (type 3, anonymous) / 4625 correlation for anonymous sessions | Security events tied to the assessment source | Medium | MITRE ATT&CK T1135 | safe | manual |  | medium | - | - |
| 55 | Detection: SMB1 usage events | Check whether SMB1 negotiate attempts are logged and alerted | SMB1-specific event or Zeek `smb1` log entry | Medium | MS-SMB2 (Microsoft Learn) | passive | manual |  | medium | - | - |
| 56 | Detection: browse/election baseline | Verify that unexpected browser elections or new `<1D>` holders alert | Election packet from an unexpected host | Low | RFC 1001 | passive | manual |  | medium | - | - |
| 57 | Detection: UDP 137/138 flow coverage | Determine whether sensors capture UDP 137/138 at all (frequently excluded) | Confirmed query with no corresponding flow record | Medium | NIST SP 800-115 | passive | manual |  | medium | - | - |
| 58 | Detection: canary NetBIOS name | Validate a decoy hostname that fires on name query or share enumeration | Canary alert on query for the decoy name | Info | MITRE ATT&CK T1018 | safe | manual |  | medium | - | - |

## Tool map

- `nmap -sU -p137 --script nbstat <host>` — `nbstat` decodes the name table, group name and MAC; `safe` category. Unicast only.
- `nmap -sT -p139,445 --script smb-os-discovery,smb-security-mode,smb2-security-mode,smbv2-enabled <host>` — `smb-os-discovery` and `smb-security-mode` are `safe`-adjacent and give build/signing posture; `smb2-security-mode` confirms SMB2 signing requirements.
- `nmap -p139 --script smb-enum-shares,smb-enum-users <host>` — both authenticate (or attempt anonymous) and are **not** `safe`; require explicit authorization and a lockout-safe account.
- `nmap --script broadcast-netbios-master-browser` — broadcast-based; only on an authorized lab segment, never a production VLAN.
- `nmblookup -A <host>` and `nmblookup -S <name>` (Samba) — read-only NBSTAT and name-resolution queries with clean output for evidence.
- `nbtscan -r <cidr>` — sequential NBSTAT sweeps; this is a recon primitive, so bound the range and pace it.
- `smbclient -L //<host> -N` — anonymous share listing; `-N` means no password, which is exactly the null-session test, so ROE approval is mandatory.
- `rpcclient -U '' -N <host> -c "srvinfo; lsaquery"` — read-only over the same NBSS session; log the attempt in the ROE.
- `tcpdump -ni <iface> 'port 137 or port 138' -c 20` on an in-scope sensor — passive confirmation of browse/election traffic with zero generated packets.
- Avoid: `nbtscan` against full production ranges, browser elections (`nbtstat -R` style cache manipulation), name registration, and any NTLM relay or poisoning.

## False-positive traps

- Samba, NAS appliances and MFPs reproduce a Windows name table faithfully; the `<20>` and `<00>` entries look identical to a Windows server, so always confirm via the negotiate dialect and vendor strings.
- A WINS server or NBNS relay answers on behalf of another host, so the name table you receive may describe a machine that is not the one you connected to.
- `access_denied` on anonymous enumeration frequently reflects account-lockout protection or a hardened service account, not a control that is actually in place — check the policy value before concluding.
- `nbtstat`-style tools cache results; consecutive queries against different hosts can return stale name tables, producing "duplicate names" that do not exist.
- 139 open with 445 closed is common on legacy print/file appliances and is not automatically an SMB1-relay finding; the risk depends on signing and NTLM policy.
- Honeypots (including `impacket` SMB servers) answer NBSS and negotiate cleanly but have empty browse lists and no realistic name-table diversity — a single-name table on a host claiming to be a file server is suspicious.
- Browser/`<1D>` data is notoriously stale: the local master browser role may be advertised by a host that has been down for days.
- Blocking 139 while leaving 445 open is a legitimate posture, so "139 closed" is not evidence that SMB is contained; always report both ports together.

## Reporting notes

Evidence to capture: the decoded NBSTAT name table with suffix bytes, the NBSS session response type, the SMB negotiate dialect string, `smb-os-discovery` build string, `smb-security-mode` signing output, the share list (if authorized) and the exact account/attempt context, plus source addresses and timestamps.

Severity rationale: name-table disclosure alone is Info/Low. Escalate to High for anonymous/non-authenticated enumeration that returns users or shares, SMB signing disabled with NTLM permitted (relay path), SMB1 enabled on tier-0 hosts, and name-resolution poisoning preconditions on user segments. Amplification findings are rated on measured byte ratio and broadcast-domain design, not on theoretical maximums.

Remediation framing: disable NetBIOS over TCP/IP on interfaces that do not need it and block 137/138 at every boundary; converge on 445 with SMB signing and encryption required (`RequireSecuritySignature`, `EncryptData`); set `RestrictAnonymous`/`RestrictAnonymousSAM`, disable the guest network logon, and remove SMB1 (`mrxsmb10`/`SMB1` feature) except where a documented legacy need exists; disable LLMNR and NBT-NS fallback on clients; and enable 4624/4625/SMB1 auditing plus UDP 137/138 flow capture so name-service recon is observable.
