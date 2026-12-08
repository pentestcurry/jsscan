# 22/tcp — SSH (Secure Shell)

*Authorized-testing reference. Every connection below is made from an agreed
source host against an in-scope asset; key material and passwords used are
test-only and issued by the asset owner.*

## Scope and safety

- Authorized scope only: named hosts, agreed source addresses, agreed window. No
  attempts against accounts not listed in the test plan.
- Non-destructive validation: configuration is read via `sshd -T` on an
  owner-provided copy or with the owner's read-only access — never by editing it.
- Pacing: single connection at a time, 1 connection/sec, at most 3 parallel
  sessions (to observe `MaxStartups` behaviour, not to exhaust it), at most 3
  authentication attempts per account for the whole engagement.
- Absolute prohibitions: no password spraying or credential stuffing, no
  `MaxStartups`/`LoginGraceTime` exhaustion, no exploitation of CVE-2024-6387,
  CVE-2023-38408 or CVE-2018-10933, no tunnelling to hosts outside scope, no
  leaving `-R`/`-L` listeners open after the test.
- Host keys, `authorized_keys` content and agent key listings are recorded as
  fingerprints/metadata only, never as key material.

## Fingerprint signals

Strong signals: the `SSH-2.0-<software>_<version> <comments>` version string
(RFC 4253 §4.2), which often carries the OS (`Ubuntu-3ubuntu0.10`, `Debian-2+deb12u1`,
`FreeBSD-20200214`); the algorithm name lists from `KEXINIT`; the
`server-sig-algs` extension content (RFC 8308); the host key types actually
offered; the wording of `SSH_DISCONNECT` reasons; and the presence of
`kex-strict-s-v00@openssh.com` in the strict-KEX offer.

False fingerprints: reverse proxies and honeypots replay a fixed
`SSH-2.0-OpenSSH_7.4` string; network devices and older appliances advertise
`OpenSSH_7.x` while running a vendor fork; a `4444`/`2222` listener may be TLS or
a telnet daemon; a hardened `sshd` behind `ProxyJump` reports the bastion's
version, not the target's. Cross-check the banner against offered algorithms:
an `OpenSSH_9.x` banner offering `ssh-dss` and `arcfour` is a lie.

## Scenario catalogue (50+)

| # | Scenario | Check | Signal | Severity | Source | Safety | Status | Reviewed | Gain | Tools | Rollback |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | Version-exchange banner capture | One TCP connect, read the identification string, close | `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5` | Info | RFC 4253 §4.2 | safe | manual |  | medium | - | - |
| 2 | SSHv1 / protocol 1.99 support | Check whether the daemon offers `SSH-1.99-` or accepts protocol 1 | `SSH-1.99-` banner, protocol-1 success | Medium | OpenSSH 7.0 release notes (SSHv1 disabled) | passive | manual |  | medium | - | - |
| 3 | Key-exchange algorithm inventory | Enumerate `kex_algorithms` from `KEXINIT` | `diffie-hellman-group1-sha1` still offered | Medium | IANA SSH Protocol Parameters (KEX method names) | passive | manual |  | medium | - | - |
| 4 | Cipher inventory | Enumerate `encryption_algorithms_c2s`/`s2c` | `arcfour`, `3des-cbc`, `blowfish-cbc` offered | Medium | RFC 4253 §7.1 | passive | manual |  | medium | - | - |
| 5 | MAC inventory | Enumerate `mac_algorithms_c2s`/`s2c` | `hmac-md5`, `hmac-sha1-96`, `umac-64` offered | Low | IANA SSH Protocol Parameters (MAC names) | passive | manual |  | medium | - | - |
| 6 | Host key algorithm inventory | Read `server_host_key_algorithms` | `ssh-dss`, or `ssh-rsa` as the only RSA option | Medium | RFC 8332 §3 | passive | manual |  | medium | - | - |
| 7 | Host key fingerprint and key reuse | `ssh-hostkey`; compare the fingerprint against other assets in scope | Identical host key on two hosts (cloned image) | Medium | nmap.org/nsedoc/scripts/ssh-hostkey.html | safe | manual |  | medium | - | - |
| 8 | `server-sig-algs` extension content | Read the ext-info list after `KEXINIT` | Missing `rsa-sha2-512`/`rsa-sha2-256` | Info | RFC 8308 | passive | manual |  | medium | - | - |
| 9 | Strict-KEX (Terrapin) offer | Look for `kex-strict-s-v00@openssh.com` in the KEXINIT | Absent strict-KEX marker | Medium | OpenSSH 9.6 release notes | safe | manual |  | medium | - | - |
| 10 | Pre-authentication compression offer | Check whether `zlib` (pre-auth) rather than only `zlib@openssh.com` is offered | `zlib` in the compression list | Low | OpenSSH sshd_config(5) `Compression` | passive | manual |  | medium | - | - |
| 11 | Non-standard-port SSH discovery | Identify SSH on 2222/443/2200 style ports and confirm it is not TLS | `SSH-` banner on a non-22 port | Info | MITRE ATT&CK T1571 | passive | manual |  | medium | - | - |
| 12 | Auth-method enumeration via the `none` request | Send `none`; read the `SSH_MSG_USERAUTH_FAILURE` method list | `publickey,password,keyboard-interactive` list | Low | RFC 4252 §5.2 | safe | manual |  | medium | - | - |
| 13 | Password authentication enabled | Confirm `password` appears as an acceptable method | `password` in the failure method list | Medium | RFC 4252 §8 | safe | manual |  | medium | - | - |
| 14 | Empty-password acceptance | One `password` attempt with an empty string on a designated test account | `SSH_MSG_USERAUTH_SUCCESS` | High | RFC 4252 §8 | safe | manual |  | medium | - | - |
| 15 | `keyboard-interactive` prompt disclosure | Start `keyboard-interactive`, record the prompt text for one round only | PAM prompt text revealing realm or factor | Low | RFC 4256 | safe | manual |  | medium | - | - |
| 16 | Public-key bypass class (CVE-2018-10933, libssh) | Version/identity check of a libssh-based service; no crafted packet is sent | libssh version in banner or error strings | Critical | NIST SP 800-115 §5.3 | safe | manual |  | medium | - | - |
| 17 | Account enumeration by authentication timing | Compare failure timing for one known-good and one known-bad test account | Repeatable delta on `publickey`/`password` attempts | Medium | PTES Intelligence Gathering | passive | manual |  | medium | - | - |
| 18 | Account enumeration class (CVE-2018-15473) | Version check only: OpenSSH before 7.7 has the observable discrepancy | Version in the range, no exploit packets | Medium | NIST SP 800-115 §5.3 | safe | manual |  | medium | - | - |
| 19 | `MaxAuthTries`, `MaxStartups`, `LoginGraceTime` posture | `sshd -T` on the owner-provided config snapshot | `maxauthtries 6`, `maxstartups 10:30:100` | Low | CIS Benchmark — Ensure SSH MaxAuthTries is set to 4 or less | safe | manual |  | medium | - | - |
| 20 | Root login policy | `sshd -T` `permitrootlogin`; one attempt only with an issued test key | `permitrootlogin yes` or `without-password` | Medium | CIS Benchmark — Ensure SSH root login is disabled | safe | manual |  | medium | - | - |
| 21 | `PermitEmptyPasswords` policy | `sshd -T` value plus the single empty-password probe from row 14 | `permitemptypasswords yes` | High | CIS Benchmark — Ensure SSH PermitEmptyPasswords is disabled | safe | manual |  | medium | - | - |
| 22 | Multi-factor enforcement (`AuthenticationMethods`) | `sshd -T` and one attempt showing whether a single factor suffices | `authenticationmethods` unset while MFA is claimed | Medium | OpenSSH sshd_config(5) `AuthenticationMethods` | safe | manual |  | medium | - | - |
| 23 | `authorized_keys` handling and permissions | With owner assistance, review mode/ownership and `Match`-block effects | Group/world-writable `~/.ssh`, wrong ownership | High | MITRE ATT&CK T1098.004 | safe | manual |  | medium | - | - |
| 24 | SSH certificate authority trust model | Check for `TrustedUserCAKeys`, `AuthorizedPrincipalsFile`, validity windows | CA-signed login with unconstrained principals | Medium | OpenSSH ssh-keygen(1) CERTIFICATES | passive | manual |  | medium | - | - |
| 25 | Local port forwarding (`direct-tcpip`) | With written approval, forward to one in-scope internal listener | `direct-tcpip` channel opened successfully | High | RFC 4254 §7 | safe | manual |  | medium | - | - |
| 26 | Remote forwarding (`tcpip-forward`) as reverse pivot | One `-R` session to a loopback-only in-scope listener; close immediately | `remote forward success for: listen ...` | High | RFC 4254 §7 | safe | manual |  | medium | - | - |
| 27 | `GatewayPorts` exposure | `sshd -T` `gatewayports`; check whether `-R` binds `0.0.0.0` | `gatewayports yes` and an externally reachable bind | High | OpenSSH sshd_config(5) `GatewayPorts` | safe | manual |  | medium | - | - |
| 28 | `PermitOpen`/`PermitListen` restrictions | Determine whether forwards are unrestricted | No `permitopen`/`permitlisten` set | Medium | OpenSSH sshd_config(5) `PermitOpen` | passive | manual |  | medium | - | - |
| 29 | `PermitTunnel` (tun/tap) | `sshd -T` `permittunnel` | `permittunnel yes` or `point-to-point` | High | OpenSSH sshd_config(5) `PermitTunnel` | safe | manual |  | medium | - | - |
| 30 | Agent forwarding trust | `sshd -T` `allowagentforwarding`; review whether admins forward to this host | `allowagentforwarding yes` to a shared host | High | MITRE ATT&CK T1552.004 | safe | manual |  | medium | - | - |
| 31 | X11 forwarding | `sshd -T` `x11forwarding` and `x11uselocalhost` | `x11forwarding yes` with `x11uselocalhost no` | Medium | CIS Benchmark — Ensure X11 forwarding is disabled | safe | manual |  | medium | - | - |
| 32 | Environment injection via `PermitUserEnvironment`/`AcceptEnv` | `sshd -T` plus a single `SendEnv` of a harmless variable | `permituserenvironment yes`, wide `acceptenv` | Medium | OpenSSH sshd_config(5) `PermitUserEnvironment` | safe | manual |  | medium | - | - |
| 33 | Subsystem surface enumeration | Request a subsystem name once; record accepted vs rejected names | `subsystem request for <name> accepted` | Low | RFC 4254 §6.5 | safe | manual |  | medium | - | - |
| 34 | `internal-sftp` chroot integrity | `PWD`, `realpath ..`, `stat /` inside the chroot | Path resolves above the intended root | Medium | OpenSSH sshd_config(5) `ChrootDirectory` | safe | manual |  | medium | - | - |
| 35 | SFTP symlink escape inside a chroot | With an owner-approved symlink in the jail, `readlink`/`stat` the target | Target resolves outside the jail | High | OpenSSH sftp-server(8) | safe | manual |  | medium | - | - |
| 36 | `scp` client overwrite class (CVE-2019-6111) | Assess whether admins use `scp -r` from untrusted hosts; check client version | Client version before the `-T`/filename fixes | Medium | NIST SP 800-115 §5.3 | safe | manual |  | medium | - | - |
| 37 | `ssh-agent` socket exposure | Enumerate `SSH_AUTH_SOCK` reachability on a shared host; `ssh-add -l` only | Agent socket readable by other users, keys listed | High | MITRE ATT&CK T1552.004 | passive | manual |  | medium | - | - |
| 38 | PAM and account-control integration | `sshd -T` `usepam`; review `pam_access`/`pam_time` coverage with the owner | `usepam yes` with no access restrictions | Low | OpenSSH sshd_config(5) `UsePAM` | safe | manual |  | medium | - | - |
| 39 | Weak finite-field KEX groups (Logjam class) | Check for `diffie-hellman-group1-sha1` and `group14-sha1` | 1024-bit MODP group offered | Medium | RFC 4419 | passive | manual |  | medium | - | - |
| 40 | CBC-mode ciphers without encrypt-then-MAC | Compare cipher and MAC lists for CBC + `hmac-sha1` combos | `aes128-cbc` with `hmac-sha1` negotiated | Medium | RFC 4344 | passive | manual |  | medium | - | - |
| 41 | Terrapin prefix truncation exposure (CVE-2023-48795) | Negotiation check: ChaCha20-Poly1305 or EtM MACs plus non-strict KEX | Vulnerable algorithm pair negotiated | Medium | OpenSSH 9.6 release notes | safe | manual |  | medium | - | - |
| 42 | Host key strength | Read key type and size from `ssh-hostkey` or the cert | DSA-1024, or RSA below 2048 bits | Medium | NIST SP 800-123 | passive | manual |  | medium | - | - |
| 43 | Debian OpenSSL weak-key class (CVE-2008-0166) | Match the host key fingerprint against the published weak-key blocklist | Fingerprint present in the blocklist | Critical | nmap.org/nsedoc/scripts/ssh-hostkey.html | safe | manual |  | medium | - | - |
| 44 | `ssh-rsa` (SHA-1) signature acceptance | Check whether the server still accepts `ssh-rsa` host key signatures | `ssh-rsa` offered and accepted | Medium | OpenSSH 8.8 release notes | passive | manual |  | medium | - | - |
| 45 | regreSSHion version range (CVE-2024-6387) | Version range identification only: 8.5p1–9.7p1 on glibc | Version string inside the affected range | High | OpenSSH 9.8 release notes | safe | manual |  | medium | - | - |
| 46 | `ssh-agent` PKCS#11 RCE class (CVE-2023-38408) | Check agent version and whether `-A` forwarding is in use; no payload | Agent version before 9.3p2 with forwarding enabled | High | OpenSSH 9.3p2 release notes | passive | manual |  | medium | - | - |
| 47 | Host-key algorithm discrepancy MITM class (CVE-2020-14145) | Assess whether clients pin host keys and whether servers offer a stable algorithm set | Divergent algorithm sets across repeated connects | Medium | NIST SP 800-115 §5.3 | safe | manual |  | medium | - | - |
| 48 | Client roaming info leak (CVE-2016-0777) | Identify client versions used by administrators from inventory | Client before 7.1p2 in the admin fleet | Medium | OpenSSH 7.1p2 release notes | passive | manual |  | medium | - | - |
| 49 | Keyboard-interactive enumeration class (CVE-2015-5600) | Check whether the daemon delays uniformly across unknown users | Non-uniform delay before the prompt | Low | NIST SP 800-115 §5.3 | passive | manual |  | medium | - | - |
| 50 | Windows OpenSSH Server administrator key path | Check for and review `C:\ProgramData\ssh\administrators_authorized_keys` semantics | Administrators' keys in the machine-wide file | Medium | Microsoft Learn — OpenSSH Server configuration for Windows | passive | manual |  | medium | - | - |
| 51 | Windows OpenSSH ACLs on key files | Review ACLs on `sshd_config` and `authorized_keys` (owner-assisted) | Write access for non-administrators | High | Microsoft Learn — OpenSSH key management | passive | manual |  | medium | - | - |
| 52 | Network-device SSH baseline (Cisco IOS) | Identify key modulus, SSH version support and vty `transport input` | `ip ssh version 1`, 1024-bit key, `transport input all` | Medium | Cisco — Configuring Secure Shell (SSH) | passive | manual |  | medium | - | - |
| 53 | Version currency and support status | Compare the running version against the vendor's supported releases | Version older than the current stable branch | Low | NIST SP 800-123 | passive | manual |  | medium | - | - |
| 54 | Honeypot / tarpit SSH detection | Compare banner against algorithm behaviour and host-key stability across days | Banner/version stable but KEX list inconsistent, any-password acceptance | Info | NIST SP 800-115 §5.2 | passive | manual |  | medium | - | - |
| 55 | Failed-authentication telemetry | Run the approved 3-attempt probe and confirm whether an alert fires | SIEM correlation event citing the test source IP | Low | MITRE ATT&CK T1110.001 | safe | manual |  | medium | - | - |
| 56 | Forwarding visibility for defenders | Check whether tunnel creation appears in logs at the configured `LogLevel` | `logLevel VERBOSE` records key fingerprints and channels | Medium | OpenSSH sshd_config(5) `LogLevel` | passive | manual |  | medium | - | - |
| 57 | Host key change alerting | Verify the monitoring detects a changed host key for the asset | Alert or `known_hosts` mismatch record | Low | MITRE ATT&CK T1557 | state_changing | manual |  | medium | - | reversibility-and-cleanup.md |
| 58 | Agent-forwarding abuse detection | Confirm auditd/EDR coverage on the agent socket on a shared host | Audit event for socket access by another UID | Medium | MITRE ATT&CK T1552.004 | safe | manual |  | medium | - | - |
| 59 | Enumeration attempt visibility | Check that `sshd` logs the source address, not only the username | Log lines with `from <ip> port <n>` for each attempt | Low | NIST SP 800-92 | passive | manual |  | medium | - | - |
| 60 | SSH egress from server segments | Verify whether outbound 22 from server VLANs is monitored | Egress flow record and alert policy | Medium | MITRE ATT&CK T1021.004 | passive | manual |  | medium | - | - |
| 61 | Bastion-bypass trust boundary | From the external vantage point, test whether 22 is reachable other than via the documented jumphost | Direct 22 completion bypassing the bastion | Medium | PTES Intelligence Gathering | safe | manual |  | medium | - | - |
| 62 | Brute-force resistance controls | Confirm `MaxStartups` backoff and a per-source blocker (fail2ban/sshguard) exist | Connection refused after the configured threshold | Low | OpenSSH sshd_config(5) `MaxStartups` | safe | manual |  | medium | - | - |
| 63 | Privileged-session recording | Confirm whether privileged sessions are recorded (`tlog`/`ForceCommand`) | Session recording available for the asset | Low | NIST SP 800-92 | safe | manual |  | medium | - | - |

## Tool map

- Discovery / version: `nmap -sV --version-intensity 5 -p22 <host>`;
  `nmap -p22 --script ssh2-enum-algos,ssh-hostkey,ssh-auth-methods <host>`.
- Safe-category NSE: `ssh2-enum-algos`, `ssh-auth-methods`, `ssh-hostkey`,
  `banner`, `ssl-cert` (only when TLS is suspected on 22). `ssh-brute`,
  `ssh-run` and `ssh-publickey-acceptance` are credential-guessing/intrusive —
  excluded from default runs.
- Clients: `ssh -vvv -o PreferredAuthentications=none user@host` (method list),
  `ssh -Q kex`, `ssh -Q cipher`, `ssh -Q mac`, `ssh -Q key` for the client-side
  view, `sftp -v`, `ssh-keygen -F host` for `known_hosts` state,
  `sshd -T -f <config snapshot>` for owner-provided configuration review.
- Read-only validation: `ssh -o BatchMode=yes` (single attempt, no password),
  `ssh-keyscan -T 5 -t rsa,ecdsa,ed25519 host` for host keys,
  `openssl` is not applicable unless TLS is actually found on the port.
- UDP: SSH has no IANA-assigned UDP service. UDP/22 responses indicate a
  non-standard service or spoofed traffic — note and stop.

## False-positive traps

- A fixed banner replayed by a proxy, load balancer or honeypot contradicts the
  real algorithm list — always compare banner against `KEXINIT`.
- `ssh-auth-methods` returns the method list for an *unknown* user too on most
  builds; a `password` entry is not evidence of a weak account.
- Configuration findings from `sshd -T` reflect the included config, not
  `Match`-block overrides that apply only to specific users or groups.
- A successful `direct-tcpip` channel to a service the user can already reach
  unprivileged is not a finding; severity depends on the segmentation that the
  forward crosses.
- Timing-based account enumeration disappears when the SSH banner is served by
  a caching front end or when the lab network has variable latency — repeat
  three times before reporting.
- `ssh-hostkey` fingerprints of a CDN/anycast front end legitimately differ per
  edge node; that is not key reuse or a MITM.
- An "SSHv1 supported" result can come from a device that merely echoes
  `SSH-1.99-` while refusing protocol 1 — test one protocol-1 exchange.

## Reporting notes

Evidence to capture: the raw identification string, full `KEXINIT` algorithm
lists, host key fingerprints with algorithms and sizes, the `none`-auth method
list, `sshd -T` excerpts (redacted of secrets), and the log lines from the
server owner covering the same session. Never include private key material or
passwords; client IPs of administrators are redacted in the deliverable.

Severity rationale: internet-exposed password auth with no lockout is Medium,
rising to High when the asset is privileged infrastructure; empty-password or
root-login-with-password is High; forwarding and agent-forwarding findings are
High only where they cross a documented segmentation boundary; the named CVE
classes are Critical for pre-auth RCE (CVE-2024-6387, CVE-2018-10933) and High
for agent-side RCE (CVE-2023-38408); Terrapin and CBC/EtM weaknesses are Medium
because a privileged network position is required.

Remediation framing: disable `password` and `keyboard-interactive` in favour of
keys or certificates from a managed CA; set `PermitRootLogin no`,
`AllowAgentForwarding no`, `AllowTcpForwarding no` (or `local` plus `PermitOpen`),
`PermitTunnel no`, `X11Forwarding no`; set `MaxAuthTries 3`, `MaxStartups`
backoff and a per-source blocker; restrict algorithms to the RFC 9142
recommended sets; upgrade past the fixed releases for CVE-2024-6387 and
CVE-2023-38408; put every administrative path behind the bastion with
`ProxyJump` and alert on direct 22.
