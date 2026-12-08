# 21/tcp — FTP

*Authorized-testing reference. Command sequences below are for a service that is
in scope, from an agreed source address, with the service owner's log retention
confirmed before the test window opens.*

## Scope and safety

- Authorized scope only: named hosts, agreed source IPs, agreed time window. No
  third-party destinations in `PORT`/`EPRT` experiments, ever.
- Non-destructive validation: never write outside a pre-agreed test directory,
  never delete or rename files you did not create, never touch `SITE EXEC`.
- Pacing: one control connection at a time, 1 connection/sec ceiling, 2 max
  concurrent sessions, 3 authentication attempts per account per test.
- Absolute prohibitions: no DoS or connection floods, no credential stuffing or
  dictionary attacks against real accounts, no `STOR` overwriting existing
  files, no `SITE CHMOD` on files you do not own, no bounce toward any host not
  in scope, no exploitation of the CVE classes below — version identification only.
- Credential material recovered in the clear (e.g. from an approved SPAN) is
  recorded as presence/format, never as a value.

## Fingerprint signals

Strong signals: `220` greeting text (vendor string, hostname, OS hint); `215`
reply to `SYST` (`UNIX Type: L8` vs `Windows_NT` vs appliance strings); the
`211-Features` list from `FEAT` (RFC 2389) which cleanly separates vsftpd,
ProFTPD, Pure-FTPd and IIS FTP; `214` help text from `HELP`; the exact wording of
`530`/`550` replies; presence of `MLST`/`MLSD` facts (RFC 3659) and of
`AUTH TLS`/`PBSZ`/`PROT` (RFC 4217).

False fingerprints: a static `vsFTPd 2.3.4` banner behind a reverse proxy or on a
honeypot; `AUTH TLS` advertised but the certificate served by an intervening
load balancer; FTP reached through a SOCKS/HTTP `CONNECT` proxy where the first
non-`220` line is HTTP; `MLST` claimed in `FEAT` but unimplemented (returns `500`);
TLS-only listeners on 21 that never emit a `220` at all. Confirm every version
claim with two independent behaviours (banner + `FEAT` + one reply phrasing).

## Scenario catalogue (50+)

| # | Scenario | Check | Signal | Severity | Source | Safety | Status | Reviewed | Gain | Tools | Rollback |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | Greeting banner fingerprint | One connect, read `220` text, send `NOOP`, record both replies | Vendor/hostname/OS string in `220` | Info | RFC 959 §4.2 | safe | manual |  | medium | - | - |
| 2 | `SYST` system-type probe | Send `SYST`, compare to advertised platform | `215 UNIX Type: L8` vs `215 Windows_NT` | Info | RFC 959 §4.1.1 | safe | manual |  | medium | - | - |
| 3 | `FEAT` capability map | RFC 2389 `FEAT`, record the `211-Features` list | Presence of `AUTH TLS`, `EPSV`, `UTF8`, `MDTM`, `SIZE`, `MLST` | Info | RFC 2389 §3.2 | safe | manual |  | medium | - | - |
| 4 | `MLST`/`MLSD` fact-profile fingerprint | `MLSD` a test directory, read the fact set | `type;size;modify;unique;perm` combination | Info | RFC 3659 §7.2 | safe | manual |  | medium | - | - |
| 5 | `HELP` command-set mining | `HELP` with and without an argument | `214` text revealing the supported verb list | Info | RFC 959 §4.1.3 | safe | manual |  | medium | - | - |
| 6 | Reply-phrase vendor fingerprint | Compare `530`/`550`/`500` wording across the product's known strings | `530 Login incorrect.` vs `530 Please login with USER and PASS` | Info | RFC 959 §4.2 | passive | manual |  | medium | - | - |
| 7 | Implicit FTPS vs explicit FTPS split | Compare TLS handshake on 990 with `AUTH TLS` support on 21 | TLS ServerHello vs `234 AUTH TLS successful` | Info | RFC 4217 §4 | passive | manual |  | medium | - | - |
| 8 | Protocol-confusion check on 21 | Verify the listener actually speaks FTP and not HTTP `CONNECT` or TLS-only | First line not starting with `220` | Info | NIST SP 800-115 §5.2 | passive | manual |  | medium | - | - |
| 9 | Adaptive or delayed banner detection | Three timed connects, compare greeting latency and text | Per-source banner variance, latency outliers | Info | nmap.org/nsedoc/scripts/banner.html | safe | manual |  | medium | - | - |
| 10 | IPv6 `EPSV`/`EPRT` parity | `EPSV` over an IPv6 control channel, then `EPRT` | `229 Entering Extended Passive Mode` reply with the advertised port | Medium | RFC 2428 §4 | safe | manual |  | medium | - | - |
| 11 | Anonymous login attempt | `USER anonymous` with a test address, record the code and the reachable tree | `230 Anonymous access granted` | Medium | RFC 1635 | safe | manual |  | medium | - | - |
| 12 | Anonymous write test with cleanup | `STOR` a uniquely named scratch file in the intended drop directory, verify, then `DELE` it | `226 Transfer complete` on `STOR` | High | RFC 959 §4.1.3 | state_changing | manual |  | medium | - | reversibility-and-cleanup.md |
| 13 | Anonymous read outside the public tree | `RETR` a single documentation file in a sibling directory | `226` where `550 Permission denied` is expected | Medium | RFC 959 §4.1.3 | safe | manual |  | medium | - | - |
| 14 | PASV data-channel peer validation | From a second in-scope address, connect to the advertised `PASV` port while the control session stays idle | Transfer succeeds for the wrong peer | High | RFC 959 §3.3 | safe | manual |  | medium | - | - |
| 15 | PASV port allocation predictability | Sample three `227` port numbers across sessions | Sequential or low-entropy ephemeral allocation | Medium | RFC 959 §3.2 | safe | manual |  | medium | - | - |
| 16 | FTP bounce refusal | `PORT` with an address the client does not own; confirm refusal | `500 Illegal PORT command` vs `200 PORT command successful` | High | nmap.org/nsedoc/scripts/ftp-bounce.html | safe | manual |  | medium | - | - |
| 17 | `PORT` to loopback or a privileged port | `EPRT`/`PORT` naming `127.0.0.1:80`-style targets in scope host only | `501`/`500` refusal code | High | nmap.org/nsedoc/scripts/ftp-bounce.html | safe | manual |  | medium | - | - |
| 18 | `EPSV ALL` conformance | Send `EPSV ALL`, then a `PORT`; a conforming server must refuse | `500`/`522` after `EPSV ALL` | Low | RFC 2428 §4 | safe | manual |  | medium | - | - |
| 19 | Active-mode egress trust boundary | Watch for the server's connect-back from source port 20 to the client | Outbound SYN from port 20, and whether it is ACL'd and logged | Low | RFC 959 §3.2 | safe | manual |  | medium | - | - |
| 20 | `SITE CHMOD` availability | `SITE HELP` first; if advertised, apply to a test-owned file and revert | `200 SITE CHMOD ok` | High | IANA FTP Commands and Extensions registry | state_changing | manual |  | medium | - | reversibility-and-cleanup.md |
| 21 | `SITE EXEC` surface | Passive `SITE HELP` inspection only — never execute | `SITE EXEC` listed in help output | Critical | IANA FTP Commands and Extensions registry | safe | manual |  | medium | - | - |
| 22 | Vendor `SITE` verb inventory | Enumerate `SITE` verbs for control-plane exposure (`SITE UTIME`, `SITE SYMLINK`) | Non-standard `SITE` verbs advertised | Medium | IANA FTP Commands and Extensions registry | passive | manual |  | medium | - | - |
| 23 | Path traversal in `CWD`/`RETR` | `CWD` with `../` sequences toward a harmless known file | `250` on traversal where `550` is expected | Medium | OWASP WSTG-ATHZ-01 | safe | manual |  | medium | - | - |
| 24 | Chroot boundary validation | `PWD` after `CWD ..` from the login directory, then `MLSD /` | `PWD` shows a host path above the home directory | Medium | RFC 3659 §7 | safe | manual |  | medium | - | - |
| 25 | Write-scope check with `APPE`/`STOU` | `APPE` only to an existing test file inside the agreed drop directory | `226` inside the drop dir vs `550` elsewhere | Low | RFC 959 §4.1.3 | state_changing | manual |  | medium | - | reversibility-and-cleanup.md |
| 26 | `REST` partial-transfer semantics | `REST 0` and `REST` beyond EOF on a test file | `350 Restarting at 0` vs `554` error | Low | RFC 3659 §4 | safe | manual |  | medium | - | - |
| 27 | `ALLO` storage disclosure | `ALLO` with a decimal argument; note allocation-relevant replies | `202`/`200` vs `452 Insufficient storage space` | Low | RFC 959 §4.1.3 | safe | manual |  | medium | - | - |
| 28 | Idle timeout and `421` handling | One session left idle past the documented timeout | `421 Service not available, closing control connection` | Low | RFC 959 §4.2 | safe | manual |  | medium | - | - |
| 29 | Listing consistency `LIST` vs `MLSD` | Compare inventories for hidden and dot files | Dotfiles present in one listing only | Low | RFC 3659 §8 | passive | manual |  | medium | - | - |
| 30 | UTF-8 pathname handling | `OPTS UTF8 ON`, then a single non-ASCII test filename | `200`/`501` and listing rendering | Info | RFC 2640 | safe | manual |  | medium | - | - |
| 31 | Cleartext credential acceptance | Protocol-level check: does `USER`/`PASS` succeed without a prior `AUTH TLS` | `230` with no TLS negotiated | High | RFC 4217 §4 | safe | manual |  | medium | - | - |
| 32 | `CCC` downgrade behaviour | After `AUTH TLS`, attempt `CCC` and see whether cleartext commands resume | `200 CCC ok` then accepted plaintext commands | Medium | RFC 2228 (CCC) | safe | manual |  | medium | - | - |
| 33 | `PROT C` data-channel downgrade | `AUTH TLS`, `PBSZ 0`, `PROT C`; check the data channel is cleartext | `200 PROT command successful` for `C` | High | RFC 4217 §6 | safe | manual |  | medium | - | - |
| 34 | FTPS certificate hygiene | `ssl-cert`: expiry, SAN vs used hostname, key size, self-signed chain | Mismatch or expired `notAfter` | Medium | NIST SP 800-52r2 | safe | manual |  | medium | - | - |
| 35 | TLS protocol floor on the control channel | Enumerate accepted protocol versions | TLS 1.0 or 1.1 handshake accepted | Medium | NIST SP 800-52r2 | passive | manual |  | medium | - | - |
| 36 | Weak bulk ciphers on control and data channels | Compare offered suites on both channels | RC4, 3DES or CBC-only suites offered | Medium | NIST SP 800-52r2 | passive | manual |  | medium | - | - |
| 37 | Weak DH/ECDH parameters | Export DH size and common-prime reuse | 1024-bit group or shared prime | Medium | NIST SP 800-52r2 | safe | manual |  | medium | - | - |
| 38 | Data-channel TLS session reuse requirement | Do a transfer and check whether a fresh (non-resumed) session is accepted | Data connection accepted without session reuse | Medium | NIST SP 800-52r2 | safe | manual |  | medium | - | - |
| 39 | Anonymous login without a password string | `USER anonymous` then empty `PASS` and `ACCT` variants | `230` on an empty or trivial `PASS` | Low | RFC 1635 | safe | manual |  | medium | - | - |
| 40 | User enumeration by reply timing | Time `530` responses for one known-bad and one known-good test user | Repeatable timing delta | Low | OWASP WSTG-IDNT-04 | safe | manual |  | medium | - | - |
| 41 | Lockout and backoff presence | Two failed logins on a test account, then observe delay or ban | Retry delay or `421` ban after N failures | Low | OWASP WSTG-ATHN-03 | safe | manual |  | medium | - | - |
| 42 | Documented default accounts | Only vendor-documented defaults for the product already identified | Documented default login accepted | High | OWASP WSTG-ATHN-02 | safe | manual |  | medium | - | - |
| 43 | `PASS` before `USER` state machine | Out-of-order command sequence | `503 Bad sequence of commands` | Low | RFC 959 §4.2 | safe | manual |  | medium | - | - |
| 44 | Re-`USER` identity switch mid-session | Send a second `USER` after login; check identity change and logging | `331`/`230` on re-`USER`, and the log lines produced | Low | RFC 959 §4.1.1 | state_changing | manual |  | medium | - | reversibility-and-cleanup.md |
| 45 | `ACCT` requirement handling | Drive the login flow until `332 Need account` appears | `332` vs silent `230` | Low | RFC 959 §4.1.1 | safe | manual |  | medium | - | - |
| 46 | Pre-auth banner information leakage | Read the `220` text for internal hostname, OS build or admin contact | Internal FQDN or build string in the greeting | Low | MITRE ATT&CK T1592.002 | passive | manual |  | medium | - | - |
| 47 | Upload directory to web-root correlation | Owner-confirmed mapping; request the uploaded marker over HTTP `HEAD` | Marker file reachable through the web tier | High | MITRE ATT&CK T1505.003 | state_changing | manual |  | medium | - | reversibility-and-cleanup.md |
| 48 | CRLF injection in command arguments | One `CWD`/`MKD` argument containing an embedded CRLF | Split replies or unexpected `5xx` sequence | Low | NIST SP 800-92 | safe | manual |  | medium | - | - |
| 49 | Audit-log content verification | After the test, confirm the server logged `USER`, failed `PASS`, `STOR`, `SITE` with source IP | Log lines matching the test session | Low | NIST SP 800-92 | safe | manual |  | medium | - | - |
| 50 | Brute-force detection validation | Run the 3-attempt credential probe and check whether the SIEM alert fires | Correlation event or ticket for the test IP | Low | MITRE ATT&CK T1110.001 | safe | manual |  | medium | - | - |
| 51 | Bounce-attempt detection | Check whether egress monitoring flags server-originated connections to unusual ports | Firewall or IDS event on server egress | Low | MITRE ATT&CK T1090 | passive | manual |  | medium | - | - |
| 52 | Cleartext credential capture by the NDR | From an approved SPAN, confirm the sensor decodes `PASS` | Sensor record with a decoded `PASS` field (value redacted) | Medium | MITRE ATT&CK T1040 | safe | manual |  | medium | - | - |
| 53 | Anonymous-write alert coverage | Produce one anonymous `STOR` and check alerting | Alert raised for anonymous upload | Medium | MITRE ATT&CK T1505.003 | state_changing | manual |  | medium | - | reversibility-and-cleanup.md |
| 54 | vsftpd 2.3.4 backdoor class (CVE-2011-2523) | Banner/version identification only; never send the trigger sequence | `220 (vsFTPd 2.3.4)` | Critical | nmap.org/nsedoc/scripts/ftp-vsftpd-backdoor.html | safe | manual |  | medium | - | - |
| 55 | ProFTPD mod_copy exposure (CVE-2015-3306, CVE-2019-12815) | Passive `FEAT`/`SITE HELP` check for `CPFR`/`CPTO`; no file copy is performed | `CPFR`/`CPTO` present in help output | Critical | NIST SP 800-123 | safe | manual |  | medium | - | - |
| 56 | ProFTPD 1.3.2c overflow class (CVE-2010-4221) | Version identity from banner and `FEAT` only | `ProFTPD 1.3.2c` version string | High | nmap.org/nsedoc/scripts/ftp-vuln-cve2010-4221.html | safe | manual |  | medium | - | - |
| 57 | End-of-life legacy daemon identification | Identify wu-ftpd or wu-ftpd-2.6.0 style banners and flag unsupported status | `220 wu-ftpd` greeting | Medium | NIST SP 800-123 | passive | manual |  | medium | - | - |
| 58 | IIS FTP per-path authorization model | Where identified as IIS, check anonymous access on paths outside the intended set | `230` and a listing on an unintended path | Medium | Microsoft Learn — IIS FTP authorization | safe | manual |  | medium | - | - |
| 59 | IIS FTP dynamic IP restriction absence | Configuration review of FTP Dynamic IP Restrictions for login throttling | No dynamic restriction configured | Medium | Microsoft Learn — FTP Dynamic IP Restrictions | safe | manual |  | medium | - | - |
| 60 | Passive port range exposure | Compare the advertised `PASV` range with the firewall openings (config review) | Wide range (e.g. 1024-65535) reachable from untrusted zone | Medium | NIST SP 800-123 | passive | manual |  | medium | - | - |
| 61 | FTP reachable from an untrusted zone | Document ingress ACLs for 21/990 against policy, one SYN each | Completed handshake from a non-permitted zone | Medium | NIST SP 800-123 | safe | manual |  | medium | - | - |
| 62 | Honeypot banner inconsistency | Cross-check claimed version against `FEAT`, `SYST` and quirks | Claimed version contradicted by capability set | Info | NIST SP 800-115 §5.2 | safe | manual |  | medium | - | - |
| 63 | Bulk-transfer anomaly detection coverage | One small test transfer; confirm whether volume/velocity alerting sees bulk `RETR` sessions | Flow-level volume record and the alert threshold it does or does not cross | Medium | MITRE ATT&CK T1048.003 | safe | manual |  | medium | - | - |

## Tool map

- Discovery / version: `nmap -sV --version-intensity 5 -p21,990 <host>`;
  `nmap -p21 --script banner,ftp-syst <host>`.
- Safe-category NSE: `ftp-anon`, `ftp-syst`, `ftp-bounce`, `ftp-libopie`,
  `ftp-vuln-cve2010-4221`, `ssl-cert`, `ssl-enum-ciphers`, `ssl-dh-params`.
  `ftp-vsftpd-backdoor` and `ftp-proftpd-backdoor` are intrusive — use only with
  written approval, and prefer banner comparison instead.
- Avoid by default: `ftp-brute` (credential guessing), any `--script-args` that
  writes to the server.
- Clients: `lftp -d` (debug trace of every command/reply), `curl --ftp-ssl -v`,
  `openssl s_client -starttls ftp -connect host:21`, `ftp(1)` in interactive mode
  for state-machine work.
- Read-only validation: `nmap --script ssl-cert -p21`; `openssl s_client` then
  `AUTH TLS`/`NOOP`/`QUIT`; `lftp -c "set ftp:ssl-allow yes; ls"` for a single
  authenticated listing.
- UDP: FTP has no IANA-assigned UDP service. Any UDP/21 traffic is a
  misconfiguration, a spoof, or a non-standard tunnel — record it and do not scan
  the UDP space broadly.

## False-positive traps

- `FEAT` lists `AUTH TLS` but the certificate is served by a middlebox, so TLS
  findings describe the load balancer, not the FTP daemon.
- A static banner behind a TCP proxy or honeypot reports a version the daemon
  does not run — always corroborate with `SYST`, `HELP` and reply phrasing.
- `230 Anonymous access granted` on a read-only anonymous account is by design in
  many distributions; severity depends on write permission and tree content.
- `550` on a traversal attempt may be a client-side path normalisation by the
  test tool rather than server enforcement — verify by hand with `lftp -d`.
- Passive-port "reachability" failures are usually firewall/NAT policy, not a
  daemon defect; confirm from the same vantage point the daemon sees.
- A blocked `PORT` can be an intermediary packet filter rather than a hardened
  daemon; capture both the refusal code and the path the SYN actually took.
- `ssl-enum-ciphers` over `AUTH TLS` reports the negotiated cipher of the control
  channel only — data-channel (`PROT P`) behaviour must be measured separately.

## Reporting notes

Evidence to capture: full `lftp -d` transcripts with timestamps, the raw `220`
greeting and `FEAT` block, TLS certificate and cipher output, `PWD`/`MLSD`
output proving any jail boundary, and the log excerpt from the server owner's
side matching the same session. Redact any credential value and any file content
belonging to the client.

Severity rationale: anonymous read is Info/Low unless the exposed tree holds
sensitive data (then High); anonymous write is High because it is a direct route
to the web root (T1505.003) and to lateral movement; cleartext or downgradable
FTPS is High when credentials cross an untrusted segment; bounce and `PORT`
proxy behaviour is High; `SITE EXEC` and the named backdoor/CVE classes are
Critical because they are pre-auth control of the daemon.

Remediation framing: disable anonymous access or scope it to a read-only,
non-web-served directory; enforce `AUTH TLS` plus `PROT P` for the data channel
and refuse cleartext `USER`/`PASS`; disable `SITE` verbs except the specific ones
needed; upgrade to a supported daemon version; restrict `PORT`/`EPRT` to the
control connection peer; move to SFTP/FTPS-on-990 where FTP is not a business
requirement, and remove 21 from the untrusted-zone ACL.
