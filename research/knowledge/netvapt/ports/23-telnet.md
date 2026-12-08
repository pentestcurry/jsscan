# 23/tcp — Telnet

*Authorized-testing reference. Telnet is a cleartext, session-oriented protocol:
every command below is issued from an agreed source host against an in-scope
device, and no session is left logged in at the end of the test.*

## Scope and safety

- Authorized scope only: named devices, agreed source addresses, agreed window.
  Console servers and OT/ICS telnet endpoints require an explicit separate
  sign-off and a maintenance window.
- Non-destructive validation: read-only commands only (`show version`, `who`,
  `id`, `echo`). Never change configuration, never run `reload`, `write erase`,
  `copy run start`, or any debug that alters state.
- Pacing: one session at a time, 1 connection/sec, at most 3 logon attempts per
  account per engagement; never open sessions in parallel to the same vty pool.
- Absolute prohibitions: no vty/session exhaustion, no credential stuffing or
  spraying, no exploitation of CVE-2020-10188 or CVE-2011-4862, no telnet
  port-hopping to a third host, no leaving an authenticated session idle.
- Credentials observed in the clear are recorded as presence and format, never
  as a value; banner text quoting internal hostnames is redacted in the report.

## Fingerprint signals

Strong signals: the login banner ("Ubuntu 22.04 LTS", "User Access Verification",
"Welcome to Microsoft Telnet Service"), the exact `IAC` option negotiation
sequence sent in the first few bytes, which options are `WILL`/`DO`'d (ECHO,
SGA, NAWS, TTYPE, LINEMODE, NEW-ENVIRON, AUTH), and how the daemon responds to a
refused option; the prompt shape (`login:`, `Username:`, `User Name:`); the
terminal-type response when TTYPE is offered; the Telnet Authentication or
Encryption options offered (RFC 2941 / RFC 2946), which separate modern
enterprise stacks from bare `telnetd`.

False fingerprints: a broker or reverse-telnet concentrator puts every port 23
connection behind one menu, hiding the real device; Windows Telnet, Cisco IOS
and Linux `telnetd` all reuse similar `IAC` preambles; a honeypot that never
negotiates options but always accepts credentials; an SSH or TLS service
listening on 23 (first byte is not `0xff`); a web login page served on 23 by a
misconfigured port forward.

## Scenario catalogue (50+)

| # | Scenario | Check | Signal | Severity | Source | Safety | Status | Reviewed | Gain | Tools | Rollback |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | Greeting banner fingerprint | One connect, read the pre-login banner, disconnect before sending credentials | Version build string, hostname, legal notice | Info | MITRE ATT&CK T1592.002 | safe | manual |  | medium | - | - |
| 2 | `IAC` option-negotiation inventory | Record the `WILL`/`DO`/`WONT`/`DONT` preamble byte-for-byte | `ff fb 01` (IAC WILL ECHO), `ff fd 03` (DO SGA) | Info | RFC 854 §4 | passive | manual |  | medium | - | - |
| 3 | Option-set fingerprint by platform | Compare the option set against known Windows, IOS and Linux telnetd profiles | NAWS+TTYPE+ENVIRON on Linux vs NTLM-centric Windows | Info | IANA Telnet Options registry | passive | manual |  | medium | - | - |
| 4 | Terminal-type probe | Accept a TTYPE `SB` request once and answer `VT100` | `IAC SB 18 ...` subnegotiation exchange | Info | RFC 1091 | safe | manual |  | medium | - | - |
| 5 | Charset option negotiation | Offer the charset option and observe the daemon's preferred encoding | `IAC SB 42` with a character set name | Info | RFC 2066 | safe | manual |  | medium | - | - |
| 6 | TN3270E negotiation (mainframe path) | Connect and answer the TN3270E negotiation; read the application ID | `IAC SB 40` TN3270E subnegotiation, LU name | Info | RFC 2355 | safe | manual |  | medium | - | - |
| 7 | IBM i / TN5250 sign-on identification | Identify a 5250 sign-on screen and its device-name field | Sign-on screen with subsystem and device name | Info | RFC 4777 | passive | manual |  | medium | - | - |
| 8 | `IAC` escaping and binary-mode robustness | Inject a single escaped `0xff 0xff` in one benign field | Echo fidelity vs session desync or fatal error | Low | RFC 854 | safe | manual |  | medium | - | - |
| 9 | Telnet on non-standard ports | Identify 2323/2001/6001/7001 listeners that are telnet, not TLS | `ff fb` preamble on a non-23 port | Info | MITRE ATT&CK T1571 | passive | manual |  | medium | - | - |
| 10 | Protocol confusion on 23 | Confirm the listener is telnet and not TLS/SSH/HTTP | First byte is `0xff`, `SSH-`, or `HTTP/` | Info | NIST SP 800-115 §5.2 | safe | manual |  | medium | - | - |
| 11 | UDP service absence | Confirm nothing answers on UDP/23 (telnet has no UDP service) | Any UDP reply — misconfiguration or spoof | Info | IANA Service Name and Transport Protocol Port Number Registry | safe | manual |  | medium | - | - |
| 12 | Cleartext credential path confirmation | Determine at protocol level whether credentials cross the wire unencrypted | `login:` prompt with no AUTH/ENCRYPT option accepted | Critical | OWASP WSTG-ATHN-01 | passive | manual |  | medium | - | - |
| 13 | Cleartext credential decoding by NDR | From an approved SPAN, confirm whether the sensor decodes telnet credentials | Sensor record with decoded username (value redacted) | Critical | MITRE ATT&CK T1040 | safe | manual |  | medium | - | - |
| 14 | Documented default accounts | Try only vendor-documented defaults for the identified platform | Documented default login accepted | Critical | OWASP WSTG-ATHN-02 | safe | manual |  | medium | - | - |
| 15 | Blank or trivially empty password | One attempt against a designated test account with an empty password | Successful shell prompt | High | NIST SP 800-123 | safe | manual |  | medium | - | - |
| 16 | Windows Telnet Server NTLM authentication mode | Read `tlntadmn` configuration with the owner; note NTLM setting | `NTLM=2` accepting domain credentials over telnet | High | Microsoft Learn — Telnet Server (tlntadmn) | passive | manual |  | medium | - | - |
| 17 | Windows Telnet Server session restrictions | Determine whether all authenticated users get an unrestricted `cmd.exe` | Any domain user reaching a shell with no policy | Medium | Microsoft Learn — Telnet Server (tlntadmn) | passive | manual |  | medium | - | - |
| 18 | Cisco vty authentication mode | Review `line vty` config: `no login`, `login`, or `login local` | `no login` (unauthenticated CLI) or bare `login` with line password | Critical | Cisco — Configuring Security with Passwords, Privilege Levels, and Login Usernames for CLI Sessions | passive | manual |  | medium | - | - |
| 19 | AAA fallback fail-open | Review whether `login authentication` falls back when the AAA server is unreachable | `none` fallback configured on the vty lines | High | Cisco — AAA Authentication Fallback | passive | manual |  | medium | - | - |
| 20 | Brute-force resistance on the vty | Check for `login block-for` and per-source throttling | No `login block-for` configured | Low | Cisco — login block-for command reference | passive | manual |  | medium | - | - |
| 21 | Post-login privilege level | Review `privilege level` on the line and whether `enable` uses a type-7 secret | `privilege level 15`, or type-7 `enable password` | High | Cisco — privilege level (line configuration) command reference | state_changing | manual |  | medium | - | reversibility-and-cleanup.md |
| 22 | Telnet still permitted beside SSH | Review `transport input` on every vty line | `transport input all` or `telnet` present | Medium | Cisco — transport input command reference | passive | manual |  | medium | - | - |
| 23 | Missing source ACL on vty lines | Check `access-class in` on the vty range | No `access-class` applied | Medium | Cisco — access-class command reference | passive | manual |  | medium | - | - |
| 24 | Non-expiring idle sessions | Check `exec-timeout` on the vty lines | `exec-timeout 0 0` | Medium | Cisco — exec-timeout command reference | passive | manual |  | medium | - | - |
| 25 | Reverse-telnet serial console control | Identify a COM-port control server and whether it authenticates | Access to a device console via the control option | High | RFC 2217 | passive | manual |  | medium | - | - |
| 26 | Console-server break-glass bypass | Check whether telnet to a console port bypasses device AAA and logging | Console prompt with no AAA challenge | High | MITRE ATT&CK T1133 | passive | manual |  | medium | - | - |
| 27 | Telnet gateway port-hopping | Check whether a telnet gateway lets the session hop to another host | Menu or `telnet>` escape reaching a second system | High | MITRE ATT&CK T1090 | passive | manual |  | medium | - | - |
| 28 | OT/IoT endpoint exposure | On a signed-off OT endpoint only: check for telnet with default creds and no ACL | Telnet login on a PLC/HMI/serial bridge | High | MITRE ATT&CK T1021 | safe | manual |  | medium | - | - |
| 29 | `NEW-ENVIRON` variable leakage | Offer the environment option and read what the server is willing to send | `USER`, `DISPLAY`, `PRINTER` subnegotiation values | Low | RFC 1572 | safe | manual |  | medium | - | - |
| 30 | Client-side environment disclosure | Review what the client sends when ENVIRON is negotiated | Client-side variables transmitted before login | Low | RFC 1572 | passive | manual |  | medium | - | - |
| 31 | `STATUS` option information disclosure | Send the STATUS option request once | `IAC SB 5` status payload describing peer state | Low | RFC 859 | safe | manual |  | medium | - | - |
| 32 | Banner hostname and model leakage | Read the pre-auth banner for hostname, platform, serial or contact | `Cisco IOS Software, C2960 ...` style text | Low | MITRE ATT&CK T1592.002 | passive | manual |  | medium | - | - |
| 33 | Login-shell environment inheritance | After an approved test login, inspect `$PATH`, umask and profile sourcing | World-writable directory ahead of `/usr/bin` | Low | NIST SP 800-123 | safe | manual |  | medium | - | - |
| 34 | Root login permitted over telnet | Check `/etc/securetty` and PAM configuration with the owner | `pts/N` entries or `pam_securetty` absent | Medium | NIST SP 800-123 | passive | manual |  | medium | - | - |
| 35 | Authentication-option fallback | Offer the AUTH option; observe fallback to cleartext on refusal | `WONT AUTH` followed by a plaintext `login:` prompt | Medium | RFC 2941 | safe | manual |  | medium | - | - |
| 36 | Encryption-option availability | Check whether the daemon offers the data-encryption option at all | No `ENCRYPT` offer, so the session stays cleartext | Medium | RFC 2946 | passive | manual |  | medium | - | - |
| 37 | Kerberos telnet authentication | Offer Kerberos V5 auth and record whether it is used or ignored | `WILL AUTH(KERBEROS_V5)` then a cleartext fallback | Low | RFC 2942 | safe | manual |  | medium | - | - |
| 38 | SYNCH / urgent-data handling | Send a single `IAC DM` with one TCP urgent byte | Session recovers cleanly vs drops or errors | Low | RFC 854 | safe | manual |  | medium | - | - |
| 39 | NOP keepalive and half-open behaviour | One `IAC NOP` and one abandoned half-open connection | Timeout behaviour and log entries | Low | RFC 854 | safe | manual |  | medium | - | - |
| 40 | Session-limit documentation review | Read the configured vty/session limits; no connections are used to exhaust them | Pool size and `session-limit` values | Low | NIST SP 800-123 | passive | manual |  | medium | - | - |
| 41 | Honeypot behaviour detection | Compare banner against negotiation behaviour and credential handling | No option negotiation, accept-anything login | Info | NIST SP 800-115 §5.2 | passive | manual |  | medium | - | - |
| 42 | Telnet enabled alongside SSH | Configuration review of the service inventory on the same device | `telnet` running while SSH is available | Medium | CIS Benchmark — Ensure telnet server is not enabled | safe | manual |  | medium | - | - |
| 43 | DMZ-to-core telnet trust boundary | From the DMZ vantage point, test whether 23 reaches core devices | Successful session across the segmentation boundary | Medium | PTES Intelligence Gathering | safe | manual |  | medium | - | - |
| 44 | Credential reuse across planes | Compare account names used for telnet with SNMP/HTTP/SSH on the same device | Same local account across multiple planes | Medium | MITRE ATT&CK T1078 | passive | manual |  | medium | - | - |
| 45 | Telnet as a lateral-movement path | Validate whether an in-scope host can telnet onward to another in-scope host | Interactive session initiated from the first host | Medium | MITRE ATT&CK T1021 | safe | manual |  | medium | - | - |
| 46 | Post-authentication command surface | One benign read-only command (`show version`, `id`, `who`) | Command output captured as proof of shell access | Medium | MITRE ATT&CK T1059.004 | safe | manual |  | medium | - | - |
| 47 | netkit telnetd overflow class (CVE-2020-10188) | Version/identity check of the daemon only; no crafted input | `netkit-telnet` version in banner or package inventory | Critical | NIST SP 800-115 §5.3 | safe | manual |  | medium | - | - |
| 48 | FreeBSD telnetd encryption-key class (CVE-2011-4862) | Version/identity check only | FreeBSD telnetd before the fixed revision | Critical | NIST SP 800-115 §5.3 | safe | manual |  | medium | - | - |
| 49 | Legacy commercial telnetd identification | Identify Solaris/IRIX/HP-UX telnetd and flag unsupported status | Legacy banner and vendor OS string | Medium | NIST SP 800-123 | passive | manual |  | medium | - | - |
| 50 | Windows Telnet Server deprecation status | Confirm the feature is installed on a supported OS where it is deprecated | Deprecated feature still enabled | Medium | Microsoft Learn — Telnet Server (deprecated feature) | safe | manual |  | medium | - | - |
| 51 | Failed-login telemetry | Run the approved 3-attempt probe and confirm alerting | SIEM event citing the test source IP | Low | MITRE ATT&CK T1110.001 | safe | manual |  | medium | - | - |
| 52 | Cleartext-credential alert coverage | Check whether the NDR raises an alert, not just a record | Alert rule firing on telnet auth traffic | Medium | MITRE ATT&CK T1040 | passive | manual |  | medium | - | - |
| 53 | Telnet egress from server segments | Verify monitoring of outbound 23 from server VLANs | Egress flow record and alert policy | Medium | MITRE ATT&CK T1090 | passive | manual |  | medium | - | - |
| 54 | Command accounting coverage | Check TACACS+/RADIUS command accounting for telnet sessions | Accounting records for `show` commands issued | Low | Cisco — Configuring Accounting | passive | manual |  | medium | - | - |
| 55 | Reverse-telnet console access logging | Confirm the console server logs which operator opened which serial port | Console-server access log entry | Medium | NIST SP 800-92 | safe | manual |  | medium | - | - |
| 56 | Privileged session recording | Confirm whether telnet sessions to critical devices are recorded | Session recording available for the device | Low | NIST SP 800-92 | safe | manual |  | medium | - | - |
| 57 | Perimeter telnet scan visibility | Check whether the perimeter detects telnet banner-grab scanning | IDS/IPS event for repeated 23 connects | Low | MITRE ATT&CK T1046 | passive | manual |  | medium | - | - |
| 58 | Rate-limit and lockout presence | Review configured connection-rate limits or account lockout on the endpoint | No lockout or throttle after N failures | Low | NIST SP 800-123 | passive | manual |  | medium | - | - |

## Tool map

- Discovery / version: `nmap -sV --version-intensity 5 -p23 <host>`;
  `nmap -p23 --script banner,telnet-encryption,telnet-ntlm-info <host>`.
- Safe-category NSE: `banner`, `telnet-encryption`, `telnet-ntlm-info`.
  `telnet-brute` is credential guessing — excluded unless the plan explicitly
  authorizes a credential-strength test against designated accounts.
- Clients: `telnet <host> 23` (interactive), `nc <host> 23` for a raw banner
  capture, `telnet -K`/`-e` options to avoid escape-character surprises,
  `putty -telnet -log <file>` when a byte-level session log is required.
- Read-only validation: `nmap --script banner`; a single `nc` connect with an
  immediate disconnect to capture the `IAC` preamble in hex (`nc | xxd`);
  device `show version`, `show users`, `show line vty 0 4` after an approved login.
- Windows: `tlntadmn config` (read-only query of the telnet server settings).
- UDP: telnet has no IANA-assigned UDP service and no UDP behaviour to test.
  One reply to a UDP/23 probe means misconfiguration or spoofing — record and stop.
- Note: telnet relies on the TCP urgent pointer for `SYNCH`; keep-alive and
  urgent-data probes are single-byte events, never loops.

## False-positive traps

- A console/terminal server aggregates many devices behind one port; the banner
  belongs to the concentrator, not the endpoint you think you reached.
- A refused option (`WONT`) is not a vulnerability — many daemons legitimately
  decline NAWS or LINEMODE.
- "Telnet is running" is not automatically Critical; the severity comes from
  what the session grants (privileged CLI, console, root shell) and where the
  path crosses a trust boundary.
- A `login:` prompt can belong to an application-level shell inside a custom
  service, not the OS; verify with one benign command before asserting OS-level
  access.
- Windows Telnet may require NTLM and refuse plaintext, which invalidates a
  "cleartext credential capture" finding for that specific device.
- Banners that look like IOS or Linux can be replayed by a lab emulator, a
  honeypot or a training VM; corroborate with option negotiation and prompt shape.
- Absence of `login block-for` on a device protected by an upstream ACL or a
  bastion should be reported as a defence-in-depth gap (Low), not as High.

## Reporting notes

Evidence to capture: hex dump of the `IAC` preamble, the pre-login banner with
timestamps, the exact authentication prompt, the single benign post-auth command
and its output, the `show line vty`/`tlntadmn config` excerpt, and the device or
console-server log covering the same source IP. Never store the password used,
even a test one, in the report; redact hostnames and serial numbers.

Severity rationale: cleartext credentials on a network path an attacker can
observe are Critical when the account is privileged and Medium when the session
is confinement-limited; unauthenticated vty (`no login`) and documented default
credentials are Critical; missing AAA fallback protection, teleporting console
access and OT exposure are High; missing `access-class`, non-expiring sessions
and telnet-alongside-SSH are Medium defence-in-depth items; missing logging or
lockout alone is Low.

Remediation framing: disable the telnet daemon everywhere SSH is available
(`transport input ssh`, remove `telnetd`, uninstall the Windows feature); where
a legacy device can only be reached by console, put the console server behind
MFA and a jump host, log every port-open, and keep the segment isolated; apply
`access-class`, `exec-timeout 10 0`, `login block-for`, AAA with no `none`
fallback, `privilege level 1` on the line and a type-9 `enable secret`; treat
telnet as an inventory item to be retired, not a service to be hardened in place.
