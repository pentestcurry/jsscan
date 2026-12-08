# 25/tcp — SMTP

*Authorized-testing reference. Message-submission tests send only messages whose
content and recipient are agreed in the test plan; relay and spoofing tests are
scoped by the mail team's written approval.*

## Scope and safety

- Authorized scope only: named MTAs, agreed source addresses, agreed window, and
  a designated test mailbox for any accepted message.
- Non-destructive validation: no mailbox flooding, no list expansion abuse, no
  message content that could trip DLP or quarantines without prior sign-off.
- Pacing: at most 2 messages per scenario to the test mailbox, one SMTP session
  at a time, 1 connection/sec, at most 3 AUTH attempts per account in the whole
  engagement.
- Absolute prohibitions: no open-relay abuse toward real third-party domains
  (use a documentation domain such as `example.com` in `RCPT TO`), no
  credential stuffing or spraying, no exploitation of CVE-2019-10149,
  CVE-2011-1764, CVE-2010-4344 or CVE-2011-1720, no mass `VRFY`/`EXPN` sweeps,
  no queue flooding or `BDAT` stress.
- Captured headers and addresses are reported with domains hashed where the
  client requires it; no message bodies are retained.

## Fingerprint signals

Strong signals: the `220` greeting text (hostname plus product), the `EHLO`
keyword *set and order* — Postfix, Exim, Exchange, Sendmail and Proofpoint each
emit characteristic lists (`250-X-EXPS`, `250-SIZE 36700160`, `250-CHUNKING`,
`250-SMTPUTF8`) — the wording of `5xx` replies, the presence of
`ENHANCEDSTATUSCODES`, the `AUTH` mechanism list, the TLS certificate presented
on `STARTTLS`, and whether port 465 answers with an immediate TLS handshake.

False fingerprints: an inbound security gateway rewrites or hides the true MTA
(so the banner describes the appliance, not the backend); a load-balanced pool
returns different banners per connection; `220` text is trivially spoofable by
the software itself; an SMTP proxy that advertises `STARTTLS` but terminates TLS
on the appliance's certificate. Confirm with two behaviours (banner + `EHLO`
keyword order + one reply phrasing) before naming a product or version.

## Scenario catalogue (50+)

| # | Scenario | Check | Signal | Severity | Source | Safety | Status | Reviewed | Gain | Tools | Rollback |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | Greeting banner fingerprint | One connect, read `220` text, `QUIT` | Hostname plus product string | Info | MITRE ATT&CK T1592.002 | safe | manual |  | medium | - | - |
| 2 | `EHLO` capability enumeration | `EHLO` with the tested domain, record the full keyword list | `SIZE`, `PIPELINING`, `STARTTLS`, `AUTH`, `CHUNKING`, `SMTPUTF8`, `DSN` | Info | RFC 5321 §4.1.1.1 | safe | manual |  | medium | - | - |
| 3 | `HELO`-only path and extension downgrade | Send `HELO` instead of `EHLO` and see whether extensions silently vanish | `250` with no keyword list | Low | RFC 5321 §4.1.1.1 | safe | manual |  | medium | - | - |
| 4 | EHLO keyword order fingerprint | Compare keyword catalogue across the MX pool | Divergent keyword sets per MX host | Info | MITRE ATT&CK T1592.002 | passive | manual |  | medium | - | - |
| 5 | SMTP on a non-standard port | Identify SMTP listeners on 26/2525/1025 that bypass the gateway | `220` greeting on a non-standard port | Info | nmap.org/nsedoc/scripts/smtp-strangeport.html | passive | manual |  | medium | - | - |
| 6 | Command-surface enumeration | `HELP` and unsupported verbs, one each | `214` help text, `500` responses | Info | nmap.org/nsedoc/scripts/smtp-commands.html | safe | manual |  | medium | - | - |
| 7 | Multiline reply parsing anomalies | Observe `250-` continuation framing on one command | Reply framing inconsistent with RFC 5321 §4.2 | Low | RFC 5321 §4.2 | passive | manual |  | medium | - | - |
| 8 | STARTTLS certificate hygiene | `openssl s_client -starttls smtp`; read chain, SAN, expiry | Mismatched SAN, expired cert, self-signed chain | Medium | NIST SP 800-52r2 | safe | manual |  | medium | - | - |
| 9 | TLS protocol and cipher floor on 25/465/587 | Enumerate accepted versions and suites per port | TLS 1.0/1.1 accepted, RC4 or 3DES offered | Medium | NIST SP 800-52r2 | passive | manual |  | medium | - | - |
| 10 | STARTTLS advertised but not functional | Issue `STARTTLS` once and check the handshake completes | `454 TLS not available` or handshake failure | Medium | RFC 3207 §4 | safe | manual |  | medium | - | - |
| 11 | AUTH mechanism inventory | Read the `250-AUTH` list after `EHLO` | `PLAIN LOGIN` only, or `NTLM` exposed | Medium | RFC 4954 §4 | passive | manual |  | medium | - | - |
| 12 | Port role classification | Establish whether 25 is MTA, 587 is submission, 465 is implicit TLS | `AUTH` on 25 unauthenticated, submission requiring AUTH | Info | RFC 6409 §4 | safe | manual |  | medium | - | - |
| 13 | Implicit TLS (465) versus STARTTLS (587) drift | Compare policy between the two listeners | 465 accepting cleartext first | Medium | RFC 8314 §3 | passive | manual |  | medium | - | - |
| 14 | Open relay probe | Single `RCPT TO:<user@example.com>` from an external vantage point | `250` acceptance where `550 relay denied` is expected | Critical | nmap.org/nsedoc/scripts/smtp-open-relay.html | safe | manual |  | medium | - | - |
| 15 | Relay-authorization matrix | Test four cells: unauth external, unauth internal, auth external, auth internal | Any unexpected `250` cell | High | Postfix docs — smtpd_relay_restrictions | safe | manual |  | medium | - | - |
| 16 | `VRFY` user enumeration | One `VRFY` for a known-good and one known-bad test address | `250 <user@domain>` versus `550` | Medium | RFC 5321 §4.5.1 | safe | manual |  | medium | - | - |
| 17 | `EXPN` list expansion | One `EXPN` against a list address named in the test plan | `250` with member addresses | Medium | RFC 5321 §4.5.1 | safe | manual |  | medium | - | - |
| 18 | `RCPT TO` enumeration and catch-all detection | Two `RCPT TO` probes: one valid test address, one random address in the same domain | `250` for the random address (catch-all) | Medium | nmap.org/nsedoc/scripts/smtp-enum-users.html | safe | manual |  | medium | - | - |
| 19 | AUTH accepted before TLS | Send `AUTH PLAIN` on a cleartext session and read the response | `334` challenge without `STARTTLS` | High | RFC 4954 §4 | safe | manual |  | medium | - | - |
| 20 | Submission port without enforced AUTH | `MAIL FROM` an external sender on 587 without authenticating | Accepted message, relayed onward | High | RFC 6409 §4 | safe | manual |  | medium | - | - |
| 21 | STARTTLS stripping and pre-TLS plaintext injection | Verify the client-side policy and whether commands issued before the handshake are buffered | Command executed after handshake that was sent before it | High | NIST SP 800-52r2 | passive | manual |  | medium | - | - |
| 22 | Weak AUTH mechanism downgrade | Determine whether the server forces `PLAIN`/`LOGIN` over stronger mechanisms | Only challenge-response-free mechanisms offered | Medium | RFC 4954 §4 | passive | manual |  | medium | - | - |
| 23 | NTLM authentication information leak | Read the NTLM challenge payload supplied by the server | OS version/build strings in the target-info block | Medium | nmap.org/nsedoc/scripts/smtp-ntlm-info.html | passive | manual |  | medium | - | - |
| 24 | Recipient verification and backscatter | Compare `RCPT TO` rejection with accept-then-bounce behaviour for one invalid address | `550` at `RCPT` versus a later non-delivery report | Medium | Postfix docs — smtpd_reject_unlisted_recipient | passive | manual |  | medium | - | - |
| 25 | Inbound SPF enforcement | Send one message with a forged envelope sender from a domain publishing `-all` | `Received-SPF: fail` yet still delivered | Medium | RFC 7208 | safe | manual |  | medium | - | - |
| 26 | DMARC evaluation and result headers | Check for `Authentication-Results` on the delivered test message | No `dmarc=pass/fail` recorded | Medium | RFC 7489 | passive | manual |  | medium | - | - |
| 27 | DKIM selector discovery and key strength | Read the published selector key size and rotation date | RSA-1024 selector, no rotation, permissive `v=DKIM1` | Low | RFC 6376 | passive | manual |  | medium | - | - |
| 28 | ARC sealing on forwarded mail | Inspect `ARC-Seal`/`ARC-Message-Signature` on a forwarded test message | No ARC chain where forwarding exists | Low | RFC 8617 | passive | manual |  | medium | - | - |
| 29 | MTA-STS policy posture | Fetch the `_mta-sts` TXT record and the policy file | `mode: none` or `testing`, or no record at all | Medium | RFC 8461 | safe | manual |  | medium | - | - |
| 30 | DANE/TLSA for MX hosts | Query `_25._tcp.<mx>` TLSA records | No TLSA record while DNSSEC is signed | Low | RFC 7672 | passive | manual |  | medium | - | - |
| 31 | Outbound TLS verification mode | Review the MTA's outbound TLS security level with the owner | Opportunistic TLS with certificate verification disabled | High | Postfix docs — smtp_tls_security_level | passive | manual |  | medium | - | - |
| 32 | Null MX and MX misconfiguration | Query the domain's MX set, including the `"."` null MX | Null MX on a domain that still accepts mail | Info | RFC 7504 | passive | manual |  | medium | - | - |
| 33 | HELO name and forward-confirmed reverse DNS | Compare the server's `HELO` name with PTR/A of the source | HELO name failing forward-confirmed lookup | Low | RFC 5321 §4.1.1.1 | passive | manual |  | medium | - | - |
| 34 | `PIPELINING` handling | Two pipelined commands only; check ordering and error attribution | Out-of-order responses to pipelined commands | Low | RFC 2920 | safe | manual |  | medium | - | - |
| 35 | `BDAT`/`CHUNKING` versus `DATA` interpretation conflict | Send a `BDAT`-declared message and compare with the `DATA` path | Different byte counts consumed by the two paths | Medium | RFC 3030 | safe | manual |  | medium | - | - |
| 36 | SMTP smuggling via bare-LF dot termination | One message to the test mailbox using bare-LF termination; inspect what the next-hop sees | Second message injected downstream (Sendmail CVE-2023-51765 class) | High | RFC 5321 §4.5.2 | safe | manual |  | medium | - | - |
| 37 | `SIZE` limit edge behaviour | One `MAIL FROM` declaring a size above the advertised limit | `552` versus silent acceptance | Low | RFC 1870 | safe | manual |  | medium | - | - |
| 38 | `8BITMIME`/`SMTPUTF8` downgrade handling | One message with a non-ASCII local part or header | Silent downgrade instead of `5xx` | Low | RFC 6152 | safe | manual |  | medium | - | - |
| 39 | CRLF injection in envelope arguments | One `MAIL FROM`/`RCPT TO` argument containing an embedded CRLF | Split responses or unexpected command execution | Medium | RFC 5321 §4.1.2 | safe | manual |  | medium | - | - |
| 40 | Command and idle timeouts | One session left idle at `RCPT` stage within the documented limit | `421` timeout reply timing | Low | RFC 5321 §4.5.3.2 | safe | manual |  | medium | - | - |
| 41 | Trace-header trust and spoofed `Received` | Send a test message pre-seeded with a forged `Received` and `X-Originating-IP` | Forged trace retained above the real hop | Medium | RFC 5321 §4.4 | safe | manual |  | medium | - | - |
| 42 | Missing loop detection depth | Review the configured hop count limit on the owner's config | No `Received` hop limit configured | Low | RFC 5321 §4.4 | passive | manual |  | medium | - | - |
| 43 | Internal-domain sender spoofing | Send one message claiming the organization's own domain from an external host | Delivered to the test mailbox without rewrite or reject | Medium | Postfix docs — smtpd_sender_restrictions | safe | manual |  | medium | - | - |
| 44 | Client rate limiting presence | Review `smtpd_client_*_rate_limit` style controls | No per-client message or connection rate limit | Low | Postfix docs — smtpd_client_message_rate_limit | passive | manual |  | medium | - | - |
| 45 | Duplicate or spoofed EHLO keywords | Compare advertised keyword values with observed behaviour | `SIZE 0`, duplicated keywords, contradictory limits | Low | RFC 5321 §4.1.1.1 | passive | manual |  | medium | - | - |
| 46 | Exim RCE class (CVE-2019-10149) | Version range identification only; no crafted recipient is sent | Exim 4.87–4.91 in the banner or headers | Critical | NIST SP 800-115 §5.3 | safe | manual |  | medium | - | - |
| 47 | Exim format-string / heap classes (CVE-2011-1764, CVE-2010-4344) | Version identification and advisory cross-check | Exim versions named in the advisories | High | nmap.org/nsedoc/scripts/smtp-vuln-cve2011-1764.html | safe | manual |  | medium | - | - |
| 48 | Postfix SASL memory-corruption class (CVE-2011-1720) | Version identification and advisory cross-check | Postfix 2.7/2.8 versions named in the advisory | High | NIST SP 800-115 §5.3 | safe | manual |  | medium | - | - |
| 49 | Sendmail legacy `WIZ`/debug command surface | Passive command-surface check via `HELP` only | Legacy verbs still accepted | Medium | RFC 5321 §4.5.1 | safe | manual |  | medium | - | - |
| 50 | Exchange receive-connector anonymous relay | Review connector scope and permission groups with the mail team | Anonymous connector permitting relay from the internet | Critical | Microsoft Learn — Receive connectors (anonymous relay) | passive | manual |  | medium | - | - |
| 51 | MTA end-of-life and version currency | Compare the identified version with the vendor's supported releases | Version outside the vendor's supported window | Medium | NIST SP 800-123 | passive | manual |  | medium | - | - |
| 52 | Legacy percent-hack source routing | Check whether `RCPT TO:<user%host@relay>` is expanded | Percent-hack expansion enabled | Medium | Postfix docs — allow_percent_hack | passive | manual |  | medium | - | - |
| 53 | IP-based internal relay trust | From a DMZ host, test whether internal IP trust grants relay without AUTH | `250` relay acceptance for an unauthenticated DMZ source | High | Postfix docs — mynetworks | safe | manual |  | medium | - | - |
| 54 | Rejected-relay telemetry | Run the approved relay and RCPT probes; confirm the mail team's alerting | Alert or ticket citing the test source IP | Low | NIST SP 800-92 | safe | manual |  | medium | - | - |
| 55 | AUTH brute-force and spraying visibility | Three AUTH attempts; confirm correlation rules fire | SIEM event for repeated `535` failures | Medium | MITRE ATT&CK T1110.003 | safe | manual |  | medium | - | - |
| 56 | Compromised-mailbox outbound abuse detection | Confirm monitoring for volume spikes and unusual external recipients | Volume/recipient anomaly alert | Medium | MITRE ATT&CK T1071.003 | safe | manual |  | medium | - | - |
| 57 | TLS-downgrade alerting | Confirm whether failed or downgraded outbound TLS raises an alert | Alert on `TLS not available` for a policy-required peer | Medium | MITRE ATT&CK T1557 | safe | manual |  | medium | - | - |
| 58 | SMTP exfiltration and DLP coverage | Confirm DLP/inspection on outbound 25/587/465 including attachments | Policy hit or inspection record for the test message | Medium | MITRE ATT&CK T1048.003 | safe | manual |  | medium | - | - |
| 59 | Authentication-results visibility | Verify `Authentication-Results` is present and consumed by downstream rules | Header absent, or present but unused in rule logic | Low | RFC 8601 | passive | manual |  | medium | - | - |
| 60 | Directory-harvest rate protection | Confirm throttling exists for repeated `RCPT` rejections from one source | No throttle after N rejections | Low | MITRE ATT&CK T1114.002 | safe | manual |  | medium | - | - |
| 61 | Backend MTA reachable directly, bypassing the gateway | From the DMZ vantage point, test whether 25 on the backend host answers | Direct `220` from a host that should only accept gateway traffic | High | PTES Intelligence Gathering | safe | manual |  | medium | - | - |
| 62 | Pipelined-command flood limits | Two pipelined commands only; read the configured limits from the owner's config | No `smtpd_*_limits` for command pipelining | Low | RFC 2920 | safe | manual |  | medium | - | - |

## Tool map

- Discovery / version: `nmap -sV --version-intensity 5 -p25,465,587 <host>`;
  `nmap -p25 --script smtp-commands,smtp-strangeport,smtp-ntlm-info <host>`.
- Safe-category NSE: `smtp-commands`, `smtp-strangeport`, `smtp-ntlm-info`,
  `ssl-cert`, `ssl-enum-ciphers`, `ssl-dh-params`. `smtp-open-relay` and
  `smtp-enum-users` are intrusive — they send or enumerate mail, so run them
  only under written approval and with the `example.com` documentation domain.
  `smtp-brute` and `smtp-vuln-cve2010-4344`/`smtp-vuln-cve2011-1764` are
  excluded from default runs; the vuln scripts are for advisory cross-check only.
- Clients: `openssl s_client -starttls smtp -connect host:25` (certificate and
  cipher view), `swaks --to test@example.com --server host --quit-after RCPT`
  (single-shot envelope test), `telnet host 25` or `nc host 25` for raw `EHLO`
  work, `postconf -n` on an owner-provided config snapshot,
  `postfix check`/`postconf -M` for read-only configuration review.
- Read-only validation: `nmap --script ssl-cert,ssl-enum-ciphers -p25,465,587`;
  `dig TXT <domain>` for SPF/DMARC/MTA-STS, `dig TXT <selector>._domainkey.<domain>`
  for DKIM, `dig TLSA _25._tcp.<mx>` for DANE; `swaks --quit-after RCPT` for the
  relay matrix.
- UDP: SMTP has no IANA-assigned UDP service; there is no UDP behaviour to test.
  Any UDP/25 reply indicates a misconfiguration or a spoofed packet — record and stop.

## False-positive traps

- The banner usually describes the inbound security gateway, not the mailbox
  server; version findings must name the device that actually answered.
- `250` on `VRFY` is often a policy stub returning a fixed string ("User unknown"
  style 252 responses); it is not proof of directory enumeration.
- A relay test that reaches a backend MTA directly proves the backend is exposed,
  not that the public gateway is an open relay — report the two separately.
- `STARTTLS` present but with an appliance certificate is normal for TLS
  inspection architectures; the finding is a trust/visibility gap, not a
  certificate defect in the MTA.
- Catch-all domains legitimately return `250` for random recipients; confirm the
  domain is not intentionally catch-all before reporting enumeration.
- `Authentication-Results` absence can be caused by our own test message being
  routed through an outbound path with different policy; verify direction first.
- A "missing" SPF or DMARC record may exist in a subdomain or organizational
  domain (`p=`/`sp=`) — check the full DNS tree before reporting absence.
- SMTP-smuggling conclusions require downstream evidence (a second message
  arriving); a bare-LF acceptance alone is insufficient proof.

## Reporting notes

Evidence to capture: full session transcripts from `swaks`/`nc` including every
server reply, the `EHLO` keyword block per MX host, TLS certificate details and
cipher list per port, DNS records used for the SPF/DKIM/DMARC/ MTA-STS/DANE
assessment, and the delivered test message headers proving what the downstream
hop recorded. Redact addresses and hashes per client instruction; retain no
message bodies.

Severity rationale: an open relay, an anonymously reachable receive connector,
or an exploited-by-design RCE class (CVE-2019-10149) is Critical; AUTH before
TLS, AUTH without TLS on submission, no outbound certificate verification, and
direct backend reachability are High; SPF/DMARC/DKIM gaps, catch-all exposure and
missing rate limits are Medium; missing `Authentication-Results`, absent ARC, and
DKIM key-size notes are Low.

Remediation framing: require AUTH and TLS on submission (587) and implicit TLS
(465), reject cleartext `AUTH`, publish and enforce SPF with `-all`, DMARC at
`p=reject` with reporting, rotate DKIM selectors to RSA-2048 or Ed25519, publish
MTA-STS in `enforce` mode and TLSA where DNSSEC is available, set outbound TLS to
`verify` with a pinned CA set, keep the backend MTA unreachable from untrusted
zones, disable `VRFY`/`EXPN`, and rate-limit per-client envelopes with alerting
on `535` bursts and outbound volume anomalies.
