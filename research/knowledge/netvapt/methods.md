# Network scanning & testing methodology catalogue

**169 methodologies.** Each row states what the method answers, **where it mostly arises**
(engagement scenario), whether it needs black-box, white-box or either, and canonical sources.
A method is a hypothesis and a procedure — never a finding.

Legend — **Box:** `BB` black box (no creds/source), `WB` white box (source, config, architecture
or credentials supplied), `Grey` partial, `Both` applies in either.
**Scenario tags:** External = internet perimeter; Internal = internal network/AD; Web/API;
Cloud; DMZ; OT/ICS; Wireless; AssumedBreach = started with a foothold; Compliance/Audit;
RedTeam = objective-based adversary simulation; BBounty = public programme.

Primary sources are cited in short form; full titles are in `sources.md`.

---

## A. Engagement framing & test design (12)

| ID | Methodology | Question it answers | Mostly arises in | Box | Primary sources |
| --- | --- | --- | --- | --- | --- |
| A01 | Scope & rules-of-engagement matrix | What is in/out, which verbs are allowed, in which window? | Every engagement | Both | PTES Pre-engagement; NIST SP 800-115 §3 |
| A02 | Threat model / crown-jewel mapping | What matters, to whom, and which path reaches it? | Internal, AssumedBreach, RedTeam | WB/Grey | NIST SP 800-154; MITRE ATT&CK |
| A03 | Test-type selection (BB / grey / WB / assumed breach) | Which evidence may we use, and what can we conclude? | Every engagement | Both | PTES; OSSTMM §3 |
| A04 | Attack-surface inventory baseline | What existed before we touched anything? | External, Cloud, DMZ | Both | NIST SP 800-115 §4; OWASP ASVS |
| A05 | Compliance & control mapping | Which controls must be evidenced for the audit? | Compliance/Audit, regulated | WB | PCI DSS v4; ISO/IEC 27001; NIST SP 800-53 |
| A06 | Stop conditions & escalation design | What makes us halt immediately? | Every active test | Both | PTES Pre-engagement |
| A07 | Data-handling & evidence plan | Where do findings, creds and captured data live? | Every engagement | Both | PTES; ISO/IEC 27001 A.5 |
| A08 | Tooling authorisation & provenance | Which tools are contractually allowed? | Client-restricted, Compliance | Both | PTES; NIST SP 800-115 §3 |
| A09 | Production-safety / isolation model | How is collateral damage prevented? | Production, OT, Internal | Both | NIST SP 800-115 §3.2 |
| A10 | Coverage model & success criteria | What does "done" mean for this scope? | Every engagement | Both | PTES; OSSTMM |
| A11 | Baseline capture for differential testing | What is the pre-test state we diff against? | WB, state-changing | Both | NIST SP 800-115; CIS Benchmarks |
| A12 | Retest & regression design | How will a fix be proven later? | Post-remediation | Both | PTES Reporting; NIST SP 800-115 §9 |

## B. Passive external reconnaissance (20)

| ID | Methodology | Question it answers | Mostly arises in | Box | Primary sources |
| --- | --- | --- | --- | --- | --- |
| B01 | ASN & IP-range discovery | Which address space belongs to the org? | External, RedTeam | BB | MITRE T1590.005; RIR delegation files |
| B02 | RIR / WHOIS registry review | Who owns the block, and what contacts/abuse data exist? | External | BB | RFC 3912; MITRE T1596.002 |
| B03 | BGP / route-visibility analysis | Which prefixes are announced, and by which AS? | External, Cloud | BB | RIS/RouteViews; MITRE T1590.004 |
| B04 | Passive DNS | Which names resolved to which addresses, when? | External, RedTeam | BB | MITRE T1596.001; passive-DNS providers |
| B05 | Certificate-transparency harvest | Which hostnames appear in issued certificates? | External, Cloud | BB | RFC 6962; MITRE T1596.003 |
| B06 | Search-engine dorking | Which pages/files/hosts are indexed? | External, BBounty | BB | MITRE T1594; OWASP WSTG-INFO-01 |
| B07 | Code & repository leakage review | Which internal names, keys or endpoints leaked? | External, Cloud | BB | MITRE T1593; OWASP WSTG-INFO-05 |
| B08 | Cloud storage enumeration | Which buckets/containers are public or guessable? | Cloud, External | BB | MITRE T1619; vendor docs |
| B09 | Third-party scan-database review | What has already been observed exposed? | External, RedTeam | BB | MITRE T1596.005; Shodan/Censys docs |
| B10 | Breach & leak intelligence (authorised) | Which credentials/identifiers are already circulating? | External, AssumedBreach | BB | MITRE T1589.001; NIST SP 800-115 §4 |
| B11 | Organisational & social mapping | Who owns which system, and who is reachable? | RedTeam, External | BB | MITRE T1591; PTES Intel Gathering |
| B12 | Technology-stack inference | Which products/versions are in use? | External, DMZ, Web/API | BB | OWASP WSTG-INFO-02; MITRE T1592 |
| B13 | Email authentication posture (SPF/DKIM/DMARC) | Can the domain be spoofed, and how is mail routed? | External, RedTeam | BB | RFC 7208/6376/7489; NIST SP 800-177 |
| B14 | DNSSEC & NSEC zone walking | Which names exist in a signed zone? | External | BB | RFC 4033–4035, RFC 5155; MITRE T1590.002 |
| B15 | Subdomain enumeration (wordlist + permutation) | What hostnames are likely to exist? | External, RedTeam | BB | OWASP WSTG-INFO-04; MITRE T1595.001 |
| B16 | Passive virtual-host discovery | Which vhosts share an address? | External, DMZ | BB | OWASP WSTG-INFO-03 |
| B17 | Mobile-app / API endpoint extraction | Which backends does the client talk to? | Web/API, External | Grey | OWASP MASVS; MITRE T1592 |
| B18 | Supply-chain & dependency mapping | Which third parties can affect the target? | Cloud, RedTeam | Both | MITRE T1195; NIST SP 800-161 |
| B19 | Typosquat & brand monitoring | Which lookalike domains could be used? | External, RedTeam | BB | MITRE T1583.001 |
| B20 | Cloud/data-centre range attribution | Which ranges are cloud vs owned infrastructure? | External, Cloud | BB | AWS/Azure/GCP publish ranges; MITRE T1590.005 |

## C. Active host discovery (15)

| ID | Methodology | Question it answers | Mostly arises in | Box | Primary sources |
| --- | --- | --- | --- | --- | --- |
| C01 | ICMP echo sweep | Which addresses answer ICMP? | Internal, DMZ | Both | RFC 792; NIST SP 800-115 §4 |
| C02 | ARP sweep | Which hosts are on-link right now? | Internal, OT | Both | RFC 826; PTES Intel Gathering |
| C03 | TCP SYN sweep | Which hosts accept TCP on any probed port? | Internal, External | Both | RFC 793; nmap host-discovery docs |
| C04 | TCP connect sweep | Which hosts answer a full handshake? | Internal, External | Both | RFC 9293; nmap docs |
| C05 | UDP sweep | Which hosts respond to UDP probes? | Internal, DMZ | Both | RFC 768; nmap UDP docs |
| C06 | ICMP timestamp/netmask queries | What does the stack reveal about itself? | Internal, legacy | Both | RFC 792/950; nmap docs |
| C07 | IPv6 neighbour discovery | Which IPv6 hosts are live? | Internal, Cloud | Both | RFC 4861; NIST SP 800-119 |
| C08 | DNS reverse sweep | Which PTR records map back to hosts? | Internal, External | Both | RFC 1035; PTES |
| C09 | Multicast/local discovery (mDNS/LLMNR/NBNS/SSDP/WS-D) | What advertises itself on the segment? | Internal, OT, Wireless | Both | RFC 6762/6763; MS-LLMNR; MS-WS-D |
| C10 | SNMP-based topology discovery | What does the managed network say about itself? | Internal, OT | Grey | RFC 3411–3418; NIST SP 800-115 |
| C11 | ICMP traceroute | Which routers lie on the path? | External, Internal | Both | RFC 792; PTES |
| C12 | TCP/ICMP hybrid traceroute | Where is filtering happening? | External, DMZ | Both | RFC 793; nmap traceroute docs |
| C13 | Anycast / load-balancer detection | Is one name served by many nodes? | External, Cloud | BB | RFC 4786; vendor docs |
| C14 | Honeypot & decoy detection | Is this host real or a trap? | Internal, RedTeam | Both | MITRE T1497? see note; NIST SP 800-115 |
| C15 | Passive traffic analysis | What is observable without sending packets? | Internal, AssumedBreach | WB/Grey | NIST SP 800-115; PCAP analysis |

> C14 note: honeypot detection is an operator-safety method, not an evasion recipe; the useful
> signals are implausible service combinations, uniform latency, and inconsistent banners.

## D. Port, service & version scanning (20)

| ID | Methodology | Question it answers | Mostly arises in | Box | Primary sources |
| --- | --- | --- | --- | --- | --- |
| D01 | TCP SYN scan | Which TCP ports are open, without completing handshakes? | External, Internal | Both | RFC 793; nmap `-sS` docs |
| D02 | TCP connect scan | Which ports accept a full connection? | External, Internal | Both | RFC 9293; nmap `-sT` docs |
| D03 | UDP scan | Which UDP services answer, and how? | Internal, DMZ | Both | RFC 768; nmap `-sU` docs |
| D04 | SCTP scan | Which SCTP endpoints exist? | Telecom, Internal | Both | RFC 4960; nmap `-sY` docs |
| D05 | FIN/NULL/Xmas scan | How does the stack treat malformed flags? | Lab, Internal | Both | RFC 793; nmap `-sF/-sN/-sX` docs |
| D06 | ACK scan | Which ports are filtered vs unfiltered? | External, DMZ | Both | nmap `-sA` docs; PTES |
| D07 | Window scan | What can window size infer about filtering? | External, DMZ | Both | nmap `-sW` docs |
| D08 | Idle / IPID scan | Can a third-party host reveal the target's ports? | External, Internal | Both | nmap `-sI` docs; RFC 791 |
| D09 | Version detection (probe matching) | Which product/version is listening? | Everywhere | Both | nmap-service-probes; NIST SP 800-115 §5 |
| D10 | Banner grabbing | What does the service volunteer? | External, Internal | Both | NIST SP 800-115 §5; vendor docs |
| D11 | Protocol-specific handshake | Does the service behave as its protocol requires? | DMZ, Internal | Both | Per-protocol RFC/vendor spec |
| D12 | Safe-category NSE pass | Which non-intrusive script checks apply? | Everywhere | Both | nmap NSE docs; `script.db` categories |
| D13 | Firewall / IDS rule inference | What is allowed, dropped or rejected, and where? | External, DMZ | Both | NIST SP 800-115 §4; PTES |
| D14 | Port-knocking / service-hiding detection | Is there a hidden service behind a trigger? | External, RedTeam | BB | MITRE T1205.001; vendor docs |
| D15 | Rate/pacing & interleaved scan design | How do we scan without harming or alerting wrongly? | Everywhere | Both | NIST SP 800-115 §3.2; nmap timing docs |
| D16 | Protocol multiplexing detection | Do several services share one port? | DMZ, Cloud | Both | Vendor docs (e.g. TLS SNI, HTTP Host) |
| D17 | TCP/IP stack fingerprinting | Which OS family is behind the port? | Internal, External | Both | nmap OS detection docs; p0f |
| D18 | IPv6 port scanning | Which services are reachable over IPv6? | Internal, Cloud | Both | RFC 8200; NIST SP 800-119 |
| D19 | Internet-scale sweep (authorised) | What is exposed across a whole range? | RedTeam, research | BB | ZMap docs; MITRE T1595.001 |
| D20 | Result correlation & de-duplication | Which observations are the same asset? | Everywhere | Both | NIST SP 800-115 §5; PTES |

## E. Network stack, topology & path analysis (12)

| ID | Methodology | Question it answers | Mostly arises in | Box | Primary sources |
| --- | --- | --- | --- | --- | --- |
| E01 | Active OS fingerprinting | Which OS is running? | Internal, DMZ | Both | nmap OS DB docs |
| E02 | Passive OS fingerprinting (p0f-style) | Which OS, from traffic alone? | Internal, AssumedBreach | Grey | p0f docs; NIST SP 800-115 |
| E03 | TTL / hop analysis | How far away is the host, and through what? | External, Internal | Both | RFC 791; PTES |
| E04 | IPID analysis | Is the host idle, busy, or virtualised? | External, Internal | Both | RFC 791; nmap idle-scan docs |
| E05 | TCP window/options analysis | Which stack and middleboxes are present? | External, DMZ | Both | RFC 9293; p0f/nmap docs |
| E06 | MTU / PMTUD probing | Where do packets fragment or blackhole? | VPN, Cloud, OT | Both | RFC 1191/8201; NIST SP 800-115 |
| E07 | NAT / firewall topology inference | What sits between us and the target? | External, DMZ | Both | NIST SP 800-115 §4; PTES |
| E08 | Load-balancer behaviour | Is the target one node or many? | External, Cloud | Both | Vendor docs; PTES |
| E09 | CDN / origin discovery | Where is the real origin behind the edge? | External, Cloud | BB | Vendor docs; MITRE T1590.005 |
| E10 | Proxy detection | Which requests are proxied or intercepted? | External, Internal | Both | Vendor docs; PTES |
| E11 | Segmentation / ACL validation | Do the intended network boundaries hold? | Internal, OT, Compliance | WB/Grey | NIST SP 800-115; CIS Controls v8 |
| E12 | TLS fingerprinting (JA3/JA3S/JA4) | Which client/server stacks and middleboxes are in play? | External, Cloud | Both | FoxIO JA4 docs; Salesforce JA3 docs |

## F. Vulnerability identification & validation (30)

| ID | Methodology | Question it answers | Mostly arises in | Box | Primary sources |
| --- | --- | --- | --- | --- | --- |
| F01 | Version-to-CVE correlation | Which known vulnerabilities match the observed version? | Everywhere | Both | NVD; vendor advisories; MITRE T1595.002 |
| F02 | CPE mapping | Is the observed service correctly identified for matching? | Everywhere | Both | NIST IR 7695 (CPE); NVD |
| F03 | CISA KEV prioritisation | Which of these are known-exploited? | Everywhere | Both | CISA KEV catalogue |
| F04 | CVSS / EPSS / contextual risk scoring | How severe, how likely, how relevant here? | Reporting | Both | CVSS v4.0; EPSS docs; NIST SP 800-30 |
| F05 | Configuration benchmark review | Which hardening baselines are violated? | Internal, Cloud, DB | WB | CIS Benchmarks; NIST SP 800-123 |
| F06 | Default-credential check (bounded) | Are vendor defaults still in place? | External, Internal, OT | Both | Vendor docs; CIS Benchmarks; MITRE T1078.001 |
| F07 | Weak protocol / cipher detection | Which legacy or broken crypto is accepted? | External, Internal, DB | Both | NIST SP 800-52r2; RFC 8996 |
| F08 | Certificate validation | Is the certificate valid, trusted, and correctly scoped? | External, Cloud | Both | RFC 5280; CA/Browser Forum BRs |
| F09 | HTTP security-header review | Which browser protections are missing? | Web/API | Both | OWASP Secure Headers; RFC 9110 |
| F10 | TLS configuration audit | Which versions, suites, curves and features are enabled? | External, Web/API | Both | NIST SP 800-52r2; RFC 8446 |
| F11 | Misconfiguration detection | Which settings deviate from safe defaults? | Everywhere | Both | CIS Benchmarks; NIST SP 800-123 |
| F12 | Exposed management-interface discovery | Which admin planes are reachable? | External, Cloud, Internal | BB | MITRE T1133; vendor docs |
| F13 | Anonymous / guest access check | What can be read or done without credentials? | Everywhere | BB | OWASP WSTG-ATHN-01; vendor docs |
| F14 | Directory / share enumeration | Which shares, exports or listings are visible? | Internal, DMZ | Grey | MITRE T1135; MS-SMB2 |
| F15 | Content discovery | Which unlinked paths and files exist? | Web/API | Both | OWASP WSTG-INFO-04; PTES |
| F16 | API schema discovery | What is the real API contract? | Web/API, Cloud | Grey | OWASP WSTG-APIT-01; OpenAPI spec |
| F17 | Authentication-bypass class checks | Can auth be skipped, downgraded or replayed? | Web/API, VPN, DB | Both | OWASP WSTG-ATHN; MITRE T1556 |
| F18 | Authorisation / IDOR validation | Can identity A reach identity B's object? | Web/API, Cloud | Grey | OWASP WSTG-AUTHZ-01/02; MITRE T1567? see note |
| F19 | Injection-class validation (safe) | Does input reach an interpreter? | Web/API, DB | Both | OWASP WSTG-INPV; CWE Top 25 |
| F20 | Deserialisation posture | Are untrusted serialised objects accepted? | Web/API, Java, .NET | Both | OWASP Deserialization Cheat Sheet |
| F21 | SSRF posture | Can the app be made to fetch an attacker-chosen URL? | Web/API, Cloud | Both | OWASP WSTG-INPV-19; MITRE T1090 |
| F22 | File-upload posture | What can be stored and later executed/served? | Web/API | Both | OWASP File Upload Cheat Sheet |
| F23 | Business-logic validation | Can intended workflow rules be subverted? | Web/API, BBounty | Grey | OWASP WSTG-BUSL; PTES |
| F24 | Client-side / JavaScript analysis | What secrets, routes and sinks ship to the browser? | Web/API | Both | OWASP WSTG-CLNT; MITRE T1059.007 |
| F25 | Component / supply-chain analysis | Which vulnerable dependencies are present? | Web/API, Cloud | WB | OWASP Dependency-Check; MITRE T1195.002 |
| F26 | Patch-level verification | Is the observed build actually patched? | Everywhere | Both | Vendor advisories; NVD |
| F27 | Scanner correlation | Do independent scanners agree? | Everywhere | Both | NIST SP 800-115 §6; vendor docs |
| F28 | Manual verification of scanner output | Is the scanner finding real? | Everywhere | Both | NIST SP 800-115 §6.3 |
| F29 | False-positive triage | Which results cannot be reproduced? | Reporting | Both | NIST SP 800-115 §6; scanner docs |
| F30 | Non-destructive exploitability proof | What is the smallest proof the weakness is real? | Everywhere | Both | PTES Exploitation; NIST SP 800-115 §7 |

> F18 note: ATT&CK does not have a dedicated IDOR technique; map to the applicable
> collection/exfiltration technique and CWE-639 in the report rather than inventing one.

## G. Credential, authentication & authorisation testing (12)

| ID | Methodology | Question it answers | Mostly arises in | Box | Primary sources |
| --- | --- | --- | --- | --- | --- |
| G01 | Password-policy assessment | What does the domain/service actually enforce? | Internal, Web/API | Both | NIST SP 800-63B; MITRE T1201 |
| G02 | Lockout & throttling behaviour | How many attempts before lockout, and for how long? | Internal, Web/API | Both | NIST SP 800-63B; vendor docs |
| G03 | Bounded credential spraying | Do a few common passwords work against many accounts? | Internal, External | Grey | MITRE T1110.003; NIST SP 800-115 |
| G04 | Default / stale account discovery | Which accounts exist and are still usable? | Internal, DB, OT | Grey | MITRE T1078.001; vendor docs |
| G05 | Kerberos enumeration | Which SPNs, users and policy facts are exposed? | Internal AD | Grey | MITRE T1558; MS-ADTS |
| G06 | NTLM relay precondition assessment | Is signing/channel binding enforced? | Internal AD | Grey | MS-SMB2; MITRE T1557.001 |
| G07 | Session-management review | How are sessions issued, bound, rotated and revoked? | Web/API | Both | OWASP WSTG-SESS; RFC 6265 |
| G08 | MFA posture | Which flows are protected, and where can MFA be skipped? | External, Web/API | Both | NIST SP 800-63B; vendor docs |
| G09 | Token / session replay (authorised) | Does a captured token still work, and for how long? | Web/API, Cloud | Grey | OWASP WSTG-SESS-04; RFC 6750 |
| G10 | Privilege & role mapping | Which role actually grants which action? | Internal, Cloud, DB | WB | MITRE T1069; vendor docs |
| G11 | Trust-relationship mapping | Which domains/forests/tenants trust each other? | Internal AD, Cloud | Grey | MS-ADTS; vendor docs |
| G12 | Credential exposure in configs/artefacts | Are secrets stored where they should not be? | WB, Cloud, Web/API | WB | MITRE T1552.001; OWASP WSTG-CONF |

## H. Controlled exploitation & lateral validation (12)

| ID | Methodology | Question it answers | Mostly arises in | Box | Primary sources |
| --- | --- | --- | --- | --- | --- |
| H01 | Safe vulnerability confirmation | Is the weakness real, with minimal proof? | Everywhere | Both | PTES Exploitation; NIST SP 800-115 §7 |
| H02 | Privilege-escalation validation | Can a lower role reach a higher one? | Internal, Linux/Windows, Cloud | Grey | MITRE T1068/T1548; CIS Benchmarks |
| H03 | Lateral-movement path validation | Which remote-service path is actually usable? | Internal AD | Grey | MITRE T1021; MITRE T1210 |
| H04 | Pivot / reachability validation | Can this host reach a network we cannot? | Internal, Cloud | Grey | MITRE T1090; PTES Post-Exploitation |
| H05 | Minimal data-access proof | What is the smallest evidence of access? | Internal, DB, Cloud | Grey | PTES Post-Exploitation; NIST SP 800-115 §8 |
| H06 | AD attack-path analysis | Which edges lead from here to Tier 0? | Internal AD | WB/Grey | BloodHound docs; MITRE T1558/T1550 |
| H07 | Share / permission abuse validation | Can a share be written or traversed unexpectedly? | Internal | Grey | MITRE T1135/T1080; MS-SMB2 |
| H08 | Service-account abuse validation | Does a service identity grant more than it needs? | Internal, DB | WB | MITRE T1078.002; CIS Benchmarks |
| H09 | Cloud IAM path analysis | Which role assumption chain reaches the data? | Cloud | WB/Grey | MITRE T1078.004; vendor IAM docs |
| H10 | Container-escape posture | Which runtime privileges would allow escape? | Cloud, Internal | WB | MITRE T1611; CIS Docker Benchmark |
| H11 | Persistence-mechanism detection | Which persistence paths exist and are they monitored? | Internal, Cloud | WB | MITRE T1543/T1547/T1505 |
| H12 | Cleanup & rollback verification | Is every change reversed and proven? | State-changing tests | Both | `reversibility-and-cleanup.md` |

## I. Evasion, OPSEC & detection validation (12)

| ID | Methodology | Question it answers | Mostly arises in | Box | Primary sources |
| --- | --- | --- | --- | --- | --- |
| I01 | Timing & throttling design | Can we stay under operational and detection thresholds? | RedTeam, External | Both | NIST SP 800-115 §3.2; PTES |
| I02 | Source-address allowlisting | Which sources does the target expect? | RedTeam, Cloud | Grey | PTES; vendor docs |
| I03 | Fragmentation probing (authorised) | How do middleboxes handle fragmented traffic? | RedTeam, DMZ | Both | RFC 791/8200; NIST SP 800-115 |
| I04 | Decoy scanning (authorised) | Does the target's telemetry distinguish decoys? | RedTeam | Both | nmap decoy docs |
| I05 | Protocol-tunnelling posture | Which tunnels would egress undetected? | RedTeam, AssumedBreach | Both | MITRE T1572/T1071 |
| I06 | DoH / DoT resolution | Is DNS inspection bypassable? | RedTeam, Internal | Both | RFC 8484/7858; MITRE T1071.004 |
| I07 | Egress-path testing | Which outbound paths are actually allowed? | AssumedBreach, Cloud | Grey | MITRE T1048; NIST SP 800-115 |
| I08 | WAF / IPS behaviour mapping | What is blocked, challenged or silently dropped? | External, Web/API | BB | OWASP WAF docs; vendor docs |
| I09 | Telemetry coverage validation | Which of our actions produced an alert? | RedTeam, Compliance | Both | MITRE ATT&CK Detection; NIST SP 800-115 |
| I10 | Log-source coverage assessment | Which hosts/planes log at all? | Internal, Cloud | WB | NIST SP 800-92; CIS Controls v8 |
| I11 | Purple-team detection validation | Does the rule fire on the real technique? | Compliance, RedTeam | Both | MITRE ATT&CK; Atomic Red Team |
| I12 | Blue-team debrief & attribution | What did the defenders see, and when? | Every engagement | Both | PTES Reporting; NIST SP 800-115 §9 |

## J. Wireless, edge, cloud, container & OT (14)

| ID | Methodology | Question it answers | Mostly arises in | Box | Primary sources |
| --- | --- | --- | --- | --- | --- |
| J01 | Wi-Fi discovery & survey | Which SSIDs/BSSIDs and security modes exist? | Wireless | Both | IEEE 802.11; NIST SP 800-153 |
| J02 | WPA2/WPA3 posture | Which handshake/PMF/enterprise options are in use? | Wireless | Both | IEEE 802.11i; WPA3 spec |
| J03 | Rogue AP / evil-twin detection | Is there an unauthorised access point? | Wireless, Internal | Both | NIST SP 800-153; MITRE T1557 |
| J04 | Bluetooth/BLE discovery (authorised) | Which devices advertise, and with what services? | Wireless, OT, IoT | Both | Bluetooth Core spec; NIST SP 800-121 |
| J05 | RFID/NFC posture | Which tags/readers are present and protected? | Physical, OT | Both | ISO/IEC 14443; NIST SP 800-98 |
| J06 | Private LTE / 5G posture | Which network slices and management planes exist? | Telecom, OT | Both | 3GPP TS 33.501; NIST SP 800-187 |
| J07 | Cloud metadata-service exposure | Can an instance reach metadata, and is it v2-only? | Cloud | Both | AWS/Azure/GCP metadata docs; MITRE T1552.005 |
| J08 | Cloud IAM enumeration (authorised) | Which identities, roles and policies exist? | Cloud | Grey | MITRE T1087.004/T1526; vendor docs |
| J09 | Container registry & image scanning | Which images and layers carry known issues? | Cloud | WB | CIS Docker Benchmark; OWASP Docker Top 10 |
| J10 | Kubernetes API posture | Which endpoints are anonymous, and what RBAC allows? | Cloud | Both | CIS Kubernetes Benchmark; K8s docs |
| J11 | Serverless endpoint review | Which functions are exposed, and with what role? | Cloud | WB | Vendor docs; OWASP Serverless Top 10 |
| J12 | OT/ICS protocol discovery | Which industrial protocols and devices are exposed? | OT/ICS | Both | IEC 62443; NIST SP 800-82r3 |
| J13 | IoT firmware & update posture | Is firmware verifiable, signed and updatable? | IoT, OT | WB/Grey | NIST IR 8259; OWASP IoT Top 10 |
| J14 | Physical/edge device posture | Which edge devices are default-configured or exposed? | OT, IoT, Retail | Both | NIST SP 800-82r3; vendor docs |

## K. Evidence, reporting & retest (10)

| ID | Methodology | Question it answers | Mostly arises in | Box | Primary sources |
| --- | --- | --- | --- | --- | --- |
| K01 | Evidence capture standard | What proves the observation? | Every engagement | Both | NIST SP 800-115 §9; PTES Reporting |
| K02 | Reproducibility | Can another tester repeat it? | Every engagement | Both | PTES Reporting |
| K03 | Severity & risk calibration | How bad is it here, not in general? | Reporting | Both | CVSS v4.0; NIST SP 800-30 |
| K04 | Finding de-duplication & correlation | Which rows are one issue? | Reporting | Both | NIST SP 800-115 §6 |
| K05 | Attack narrative | What is the shortest path from start to impact? | RedTeam, AssumedBreach | Both | PTES Reporting; MITRE ATT&CK |
| K06 | Coverage reporting | What was tested, what was not, and why? | Every engagement | Both | PTES Reporting; OSSTMM |
| K07 | Remediation guidance | What specific change fixes it? | Reporting | Both | CIS Benchmarks; vendor docs |
| K08 | Executive summary | What does leadership need to decide? | Reporting | Both | PTES Reporting; NIST SP 800-115 §9 |
| K09 | Retest verification | Is the fix real and complete? | Post-remediation | Both | PTES Reporting; NIST SP 800-115 §9 |
| K10 | Metrics & trend | Is the programme improving? | Compliance, programme | Both | NIST SP 800-115; CIS Controls v8 |

---

## Counts

| Category | Methods |
| --- | --- |
| A. Engagement framing & test design | 12 |
| B. Passive external reconnaissance | 20 |
| C. Active host discovery | 15 |
| D. Port, service & version scanning | 20 |
| E. Network stack, topology & path | 12 |
| F. Vulnerability identification & validation | 30 |
| G. Credential, authentication & authorisation | 12 |
| H. Controlled exploitation & lateral validation | 12 |
| I. Evasion, OPSEC & detection validation | 12 |
| J. Wireless, edge, cloud, container & OT | 14 |
| K. Evidence, reporting & retest | 10 |
| **Total** | **169** |

## Choosing a method

1. Fix the **scenario** (external/internal/cloud/OT/wireless/assumed breach) and the **box**
   type. That alone removes most of the catalogue.
2. Pick the **minimum set** that answers the engagement question. More methods is not more
   coverage; unreconciled results are noise.
3. For every active method, write the **stop condition** and the **evidence** before running.
4. Anything that changes state goes through `reversibility-and-cleanup.md`.
5. Close with K01–K06: an untested area stated as untested is a result; a silent gap is not.
