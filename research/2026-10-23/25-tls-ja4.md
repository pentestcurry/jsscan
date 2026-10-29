# 25 — State of the art TLS inventory for `internal/tls`: JA4/JA4S/JA4H/X, passive certificate hygiene, TLS-1.3 residue

*Written 2026-10-23 for the live probe's TLS inspection (`internal/tls`, the dashboard TLS tab). Scope: what a 2025/2026 inventory upgrade looks like while staying passive — we are the TLS *client*, so we may fingerprint our own client-side choices and the server's answers, and parse the on-the-wire certificates it serves us. Nothing below adds a request class the TLS stage doesn't already make. Note 04 owns CT-as-enumeration-source and takeover; this note only owns CT *trust* semantics and fingerprints.*

## 1. What the TLS tab computes today — read of `internal/tls/tls.go`

First-party facts from the current code (all line numbers checked on 2026-10-23):

- `TLSInfo` carries JA3/JA3S, a single negotiated ALPN (`tls.go:145`), OCSP-staple and ticket flags, handshake time, and one `CertInfo` per chain member.
- **The stored "JA3" is not JA3.** `computeJA3` (`tls.go:260-308`) builds a hardcoded list-shaped string from our `tls.Config` and hashes it with **SHA-256** — JA3 is an **MD5** hash over the *wire* ClientHello ([the original JA3/JA3S write-up](https://medium.com/salesforce-engineering/tls-fingerprinting-with-ja3-and-ja3s-247362855967)). It is therefore a constant *self*-identifier of the scanner binary, not a wire fingerprint, and it would only vary per host if we varied our own config.
- Its extension table is also hand-labelled wrong: at `tls.go:279-289`, `0x0017`/`0x0018`/`0x0023`/`0x0016` are annotated `key_share`/`supported_versions`/`certificate_authorities`/`psk_key_exchange_modes`, but per the [IANA TLS extension registry](https://www.iana.org/assignments/tls-extensiontype-values/tls-extensiontype-values.xhtml) those codes are `extended_master_secret` / `signed_certificate_timestamp` / `session_ticket` / `encrypt_then_mac`; real key_share is `0x0033`, supported_versions `0x002b`, certificate_authorities `0x001f`. Four of nine labels don't match the codes.
- `computeJA3S` (`tls.go:310-327`) hashes **two fields only** (negotiated cipher + version). The real JA3S adds ServerHello extensions; the real JA4S adds extension-*count*, chosen ALPN and an extension-order hash — all of which are more informative per host than what we store today.
- `AnalyzeTLSWithCT` (`tls.go:399-414`) picks the CT query domain from `Certificates[0].DNSNames[0]` — a nil-index risk on a SAN-less cert and, worse, an arbitrary-SAN query (`www.` first) whose crt.sh result set describes a different identity than the connection we made.
- Hygiene already computed per host: expiry, days-to-expiry, `IsExpiringSoon ≤ 30 days` (`tls.go:255`), key algorithm + size, signature algorithm, SHA-256 cert fingerprint, full chain (`parseCert`, `tls.go:177-258`).

So the upgrade is less "add TLS" and more "replace two synthetic strings with wire-derived ones, add the certificate-side fingerprints the store already has the raw material for, and give the hygiene columns verdicts instead of raw fields."

## 2. JA4 and JA4S — what the strings actually contain

### 2.1 JA4 (client)

From the [FoxIO JA4 spec](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md) (spec file fetched and verified 2026-10-23; the GitHub spec lives at `FoxIO-LLC/ja4` — the `obsidianforensics/ja4` repo path named in the brief returns 404; FoxIO/Obsidian Forensics is the author's company, the repo is the authoritative home):

```
JA4 = t|q|d               TLS-over-TCP / QUIC / DTLS
     + version (2 chars: 10/11/12/13, highest offered in supported_versions)
     + d|i                SNI present (domain) or absent (IP)
     + cipher count (2)   GREASE excluded; SCSVs and 0xFE00-0xFEFF still counted
     + extension count(2) GREASE excluded
     + ALPN (2 chars)     first+last ASCII char of the first ALPN value; "00" if none
     _ sha256(ciphers sorted by hex value, comma-joined)[:12]
     _ sha256(extensions sorted by hex, minus 0000 & 0010, comma-joined
              + "_" + signature algorithms IN APPEARANCE ORDER)[:12]
```

Canonical current example: `t13d1516h2_8daaf6152771_e5627efa2ab1`. The design fixes exactly the client-side complaints about JA3: sorting normalises Chromium's [extension-order randomization](https://chromestatus.com/feature/5124606246518784) (added 2023 precisely to defeat JA3 — the JA4 README quotes this change and pins its own rationale), GREASE is ignored everywhere per the spec's [GREASE preview](https://datatracker.ietf.org/doc/html/draft-davidben-tls-grease-01), and the `a_b_c` layout is locality-preserving: an actor churning single ciphers only rotates the `b` segment while `a`+`c` stay attached (FoxIO's own GreyNoise example in the [repo README](https://github.com/FoxIO-LLC/ja4)).

**What the sweep gains vs JA3/JA3S:** where our current column is constant-per-binary jitter, a real JA4 is a *stable-prefix* identity (`a` segment) plus stack shape (`b`/`c`), and it is wire-truth in every DB that maps values to products ([ja4db.com](https://ja4db.com/)). For us the client side is honest self-description: since `crypto/tls` emits no GREASE and a fixed cipher list, our JA4 is constant and unmistakably non-browser — worth recording once as an integrity check of what we send, not as a per-host metric.

### 2.2 JA4S (server — the piece the tab is actually missing)

Per the official [JA4S spec sheet](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4S.png) (image read 2026-10-23; there is no markdown JA4S spec, the sheet is the spec):

```
JA4S = t|q + TLS version + 2-char COUNT of ServerHello extensions
       + 2-char chosen ALPN ("00" if none)
     _ cipher suite chosen (hex)
     _ sha256(ServerHello extensions IN ORDER OF APPEARANCE)[:12]
```

Examples from the README: IcedID's server `t120300_c030_5e2616a54c73`; Sliver's `t130200_1301_a56c5b993250` (note the `1301` = TLS 1.3 + cipher `1301` alone, extension-order hash stable).

This is the highest-value, lowest-cost addition: `ConnectionState` already hands us version, cipher and negotiated ALPN, so only the ServerHello **extension list and order** need a wire parse. Server-side value we lose today: extension *count and order* are pure server-config (not standardised order) — two hosts behind the same cipher answer often differ, which is the nginx-vs-Envoy-vs-F5 distinction a two-field JA3S can never make. Derived inventory extras that come free with the raw ServerHello: the chosen key-share group, and whether a **HelloRetryRequest** was needed (plaintext, same flight) — record HRR per host as its own column; it is a config fact of the server ("offers no X25519 key share / requires P-256 / forces FFDHE").

### 2.3 Licensing — what we may reuse (answer to the brief's question)

- **JA4 (TLS client) is BSD 3-Clause** — the README states it explicitly: "*JA4: TLS Client Fingerprinting* is open-source, [BSD 3-Clause](https://github.com/FoxIO-LLC/ja4/blob/main/LICENSE-JA4), same as JA3. FoxIO does not have patent claims and is not planning to pursue patent coverage for JA4 TLS Client Fingerprinting."
- **Everything else (JA4S, JA4H, JA4X, …) is patent-pending under [FoxIO License 1.1](https://github.com/FoxIO-LLC/ja4/blob/main/LICENSE)** — the spec sheets themselves carry the "Patent Pending / FoxIO License 1.1" stamp. The license summary: permitted "for academic and internal business purposes"; vendors *selling* JA4+ fingerprinting need an OEM license. The [License FAQ](https://github.com/FoxIO-LLC/ja4/blob/main/License%20FAQ.md) blesses open-source-tool implementations. **Verdict for this repo: implementing JA4/JA4S/JA4H/JA4X from the spec is permitted (internal business use), but it is NOT MIT and the JA4+ marks are trademarks — implement, don't fork branding, keep refreshable attribution strings.**
- **There is no official FoxIO Go implementation** — the repo ships Python, Rust, C/Wireshark and Zeek. The README's tool table lists two third-party Go projects: [exaring/ja4plus](https://github.com/exaring/ja4plus) (**MIT**, JA4-only) and [driftnet-io/go-ja4x](https://github.com/driftnet-io/go-ja4x) (JA4X; license unmeasured here).
- **The Go-stdlib path has a hard limit**: `tls.ClientHelloInfo` exposes ciphers, versions, curves, sig-schemes and ALPN — but not the raw extension list, so a ClientHelloInfo-based JA4 cannot produce a truthful `_c` segment without wire bytes. Our stack solves this cheaply: the ClientHello record is plaintext on the first flight, so a recording `net.Conn` wrapped around the dialer captures it with zero dependencies. JA4H has the same-ordering problem on the HTTP side and cannot be fixed from `net/http` at all (see §3).

### 2.4 JA4R (retries) — no

There is **no JA4R method in the JA4+ family** — the README's method table (verified 2026-10-23) lists JA4/S/H/L/LS/X/SSH/T/TS/TScan/D/D6/N/Scan-TLS/Scan-QUIC. Retransmission timings are the `e` segment of **JA4TScan** (the active TCP scanner) and **JA4TS** (SYN-ACK retransmit delays), i.e. TCP-layer, not TLS, and JA4TScan's method is deliberately an *unanswered* SYN the server retransmits. That is a new request pattern the TLS stage does not currently make (our dialer retries only on failure), it measures the server's TCP stack rather than its TLS config, and recording it per-endpoint would add cross-layer state the TLS tab has no use for. **Recommendation: skip JA4R entirely; if retransmission behaviour is ever wanted it belongs to a TCP-stage instrument, not to `internal/tls`.**

## 3. JA4H — the honest verdict for a client-side scanner

Per the official [JA4H sheet](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4H.png) (image read 2026-10-23):

```
JA4H = method(2: ge/po/pu/…) + version(20/11) + cookie c|n + referer r|n
       + header count ignoring Cookie & Referer + first 4 chars of primary Accept-Language
     _ sha256(headers IN ORDER)[:12]  _ sha256(cookie names, sorted)[:12]
     _ sha256(cookie names+values, sorted)[:12]
```

JA4H is a *client* fingerprint whose producers are WAF/CDN products — its documented examples are headless bots, malware droppers, Evilginx ([/AFPNIC JA4+ post](https://blog.apnic.net/2023/11/22/ja4-network-fingerprinting/)). We are the client, so a sweep gains almost nothing server-side — our request shape is ours and constant in `net/http` anyway. The two genuine uses here, neither of which needs JA4H-as-a-hash today:

1. **Self-documentation**: the TLS tab (or a probe-log position) should store the scanner's own UA/header/ALPn shape once, so SOC-side logs on the target can reconcile our traffic. That is a one-row `probe_profile` note, not a fingerprint engine.
2. If JA4H is ever wanted for real, the blocker is structural: `net/http` canonicalises and sorts headers, and request header order is not preserved by Go's transport ([go issue #24375](https://github.com/golang/go/issues/24375), cited by exaring as the reason their MIT lib implements no JA4H). A truthful JA4H requires writing the request frame by hand — defer until there is a consumer.

## 4. JA4X — the certificate fingerprint that matches the data we already hold

Per the official [JA4X sheet](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4X.png): JA4X fingerprints **how a certificate was created** — a 12-char hash of Issuer RDNs in encoding order (a), Subject RDNs in order (b), and the Extensions list in order, *without* values (c). FoxIO's own examples are malware/tooling signatures: SoftEther, Metasploit, Cobalt Strike, Sliver/Havoc C2, Qakbot, AsyncRAT/BitRAT — i.e. JA4X conveys "which tool-profile minted this cert", orthogonal to the issuer name.

This is the piece that fits the scanner's existing store with **zero new traffic**: we already parse and store every chain member's full raw certificate (`parseCert` builds the SHA-256 fingerprint over `cert.Raw`). Gaps before JA4X is computable: `crypto/x509` flattens RDN order and extension order (`x509.Certificate.DNSNames` is a set; `Extensions` retains order but RDNs need a small DER walker over `cert.Raw`), which is a contained parser task — or the [driftnet-io/go-ja4x](https://github.com/driftnet-io/go-ja4x) lib (license unmeasured). Sweep value: estate-side clustering of certificate provenance (same minting tool across N hosts = shared ops/template), plus incident-site signal (pentest-tooling/VPN certs on in-scope hosts) that no issuer-name rule catches. Caveat from the sheet itself: combine JA4X with issuer org / JA4 metadata to kill false positives.

## 5. Passive certificate hygiene — the check matrix, fact vs opinioned

Everything below is computable from data the TLS stage already touches in scope, mostly already stored but never *verdicted*:

| Check | Fact we can compute passively | The opinioned part to avoid |
| --- | --- | --- |
| Expiry / short validity | expired, `days_until_expiry` (already stored); **new: total validity duration** `NotAfter−NotBefore`, which records *which BR-era cert* this is | "short-lived = suspicious" — after §5.2/§5.4 short must be read as automation health |
| Weak key / hash | `PublicKeyAlgorithm`+size; `SignatureAlgorithm` — verdict thresholds: RSA < 2048 (BR §6.1.5), SHA-1 in the leaf's own signature (prohibited in the BRs, with all remaining SHA-1 in certs/CRLs sunset from **2026-09-15** per the [BR change table](https://cabforum.org/working-groups/server/baseline-requirements/requirements/)) | calling SHA-1 *anywhere in a chain* "broken" — root-program trust is program-specific; state the algorithm + the BR sunset date, not a trust verdict |
| Serial hygiene | serial byte-length (needs `big.Int` bit-length on `cert.SerialNumber`, already stored as a string): the BR requires ≥ 64 bits of entropy and ≤ 20 octets (BR §7.1; original entropy ballot [SC-02/Ballot 164](https://cabforum.org/working-groups/server/ballots/)); flag under-length serials | "this serial has low entropy" — one sample can't measure entropy; the fact is length/shape, the suspicion is opinioned |
| Mixed/wildcard SAN | wildcard SAN `*.example.com` matches *exactly one* left-most label ([RFC 6125 §6.4.3](https://www.rfc-editor.org/rfc/rfc6125)) — so the SAN list cannot reveal which estate hosts actually *ride* the wildcard | "wildcard hides unrelated hosts" as a flaw — deployment choice, not defect. The fix is informational: a **per-host cert provenance** table (this host ↔ this cert SHA-256/SAN match) we don't currently keep; a wildcard sells away the CT tab's per-host issuance history, and provenance restores it |
| SCT / CT presence | leaf `SignedCertificateTimestamps` — Go populates them from the TLS 1.3 certificate entry **and** the stapled OCSP response (`crypto/x509` [field doc](https://pkg.go.dev/crypto/x509/#Certificate)); plus [Chromium's CT policy](https://www.chromium.org/Home/chromium-security/education/tls/#certificate-transparency) making CT logging mandatory for publicly-trusted certs issued on/after 2018-04-30 | "no CT = misbehaviour" — crt.sh's index (our [crt.sh query](https://crt.sh)) is a *mirror over logs*, lagged and availability-prone, and pre-2018/private-CA certs owe no CT. Fact framing: `sct_count`, `sct_in_ocsp`, `issued_after_ct_requirement` (NotBefore vs 2018-04-30), and `crtsh_seen` as four separate columns |
| Chain shape | the full served chain is already parsed; new: flag chain members within 90 days of expiry and mixed generational hierarchies | "old root = bad" — a stale-but-still-valid second chain is common |
| OCSP / tickets / ALPN | staple presence, negotiated ALPN (stored) — new: OCSP *Must-Staple* on the leaf, and store the ALPN **offer** too, since the offer is our own config element to fingerprint | — |

### 5.1 Let's Encrypt "expiring-upgrade" paths to inventory

The LE-side transitions worth recording per host (all dates pinned on LE's own pages):

- **6-day certificates went generally available 2026-01-15** (160 hours, opt-in `shortlived` profile) — [LE announcement](https://letsencrypt.org/2026/01/15/6day-and-ip-general-availability). So `days_until_expiry ≤ 6` is a *positive automation signal*, and our current `IsExpiringSoon = days ≤ 30 (`tls.go:255`)` gate will live in permanent alarm on such hosts: **the threshold must become relative to the cert's lifetime** (e.g. < 10% of `NotAfter−NotBefore`).
- **Default lifetimes fall 90 → 64 (2027) → 45 (Feb 2028) days**, and the BR era lowers maxima to **200 days from 2026-03-15, 100 days from 2027-03-15, 47 days from 2029-03-15** — [LE lifetimes doc](https://letsencrypt.org/docs/cert-lifetimes/) + the [BR 6.3.2 table](https://cabforum.org/working-groups/server/baseline-requirements/requirements/). Certificates get classifiable by era; the TLS tab should name the era rather than just days-left.
- **Hierarchy/queue drift**: LE moved to its "Generation Y" cross-signed hierarchy, `tlsclient` profile ends Feb/May 2026, classic default switches **2026-05-13** — [LE community post](https://community.letsencrypt.org/t/upcoming-changes-to-let-s-encrypt-certificates/243873). Passive detection: a served chain still carrying an expired-after-sunset Gen-X intermediate after those dates is a *stale-chain* finding — visible to us in `PeerCertificates` with no extra requests. This is exactly the class of "expiring-upgrade path" the brief asked about (the DST-root class of wedges).

RPKI is deliberately out of scope here (network security, not TLS inventory) per the brief.

## 6. TLS 1.3 — what still leaks server-side, and what's worth putting in the tab

TLS 1.3 encrypts everything after the ServerHello — the certificate, EncryptedExtensions and supplements are hidden from a passive *observer* ([RFC 8446](https://www.rfc-editor.org/rfc/rfc8446)). **We are not an observer; we terminate the connection, so we still see the full chain and the extensions.** What remains genuinely observable in the handshake itself, hence inventory-grade per host:

- **JA4S fields**: version, chosen cipher, ServerHello extension count/order, chosen ALPN → the JA4S string itself.
- **ALPN preferences**: our *own* offer is under our control, so a bounded offer-matrix (h3-only, h2-only, `http/1.1`-only, none, junk protocol) per host maps server ALPN acceptance/error behaviour. This is "our client choice", in scope; cost is a handful of extra handshakes per host — keep it capped like the rest of the stage budget. This is exactly what reference tools do: [testssl.sh](https://github.com/drwetter/testssl.sh) sweeps protocol/cipher/keyshare matrices, [OWASP O-Saft](https://github.com/OWASP/O-Saft) does fine-grained parameter/cert checks — their check lists are a good behaviour oracle for the verdict columns.
- **Cipher selection data**: with the full TLS 1.3 set offered, the suite the server picks among our four discloses its preference (ChaCha vs AES ordering reflects hardware/software stacks); writable as `cipher_pref` next to JA4S.
- **HRR / key-share behaviour**: force-able by controlling our own key-share offer; the server's response group is a config fact.
- **GREASE corruption**: RFC 8701 defines GREASE ([RFC 8701](https://www.rfc-editor.org/rfc/rfc8701)); the JA4 spec mandates ignoring it anywhere it appears. Server-side "GREASE corruption" testing means sending GREASE values and watching acceptance — but `crypto/tls` emits no GREASE, and Go offers no knob for it, so this test requires a wire-level CH (out of a stdlib-only upgrade; note as a possible later add-on for the raw-path, not a 2026 requirement).
- **ECH boundary** (the "what does not leak" statement to put in the tab's docs): ECH, standardised as [RFC 9849](https://www.rfc-editor.org/rfc/rfc9849) (published March 2026; shipped in browsers via DoH-era defaults — Chrome support from 117, Firefox default-on from 119, per the [NGINX ECH writeup](https://blog.nginx.org/blog/encrypted-client-hello-comes-to-nginx)), hides SNI and the ServerHello from *observers*. It changes nothing for us as the client — our own ClientHello is fully visible to us — and the passive inventory item it creates is DNS-side, not TLS-side: **does the host publish an `ech=` key in its HTTPS RR** (one DNS query, zero new connections). Record `ech_adserved` per host; who-is-default-on-where rollout detail is secondary and unmeasured here.

## 7. Fingerprint stability in 2025-2026 — and whether per-vendor-version storage is a breaking change

Evidence measured on the two primary documents themselves (same tool family, three years apart):

| Date of doc | Example | a (version/counts/ALPN) | b (cipher hash) | c (extension hash) |
| --- | --- | --- | --- | --- |
| [APNIC 2023-11](https://blog.apnic.net/2023/11/22/ja4-network-fingerprinting/) | Chrome TCP | `t13d1516h2` | `8daaf6152771` | `e5627efa2ab1` |
| [JA4 spec worked example](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md) | Chrome-ish | `t13d1516h2` | `8daaf6152771` | `e5627efa2ab1` |
| [FoxIO README](https://github.com/FoxIO-LLC/ja4), fetched 2026-10-23 | Chrome TCP | `t13d1517h2` | `8daaf6152771` | `cb7bf5808d99` |

Chrome's **cipher hash segment stayed constant while the extension count/hash moved** — the drift lives in the extension side, and FoxIO states the cadence outright in their Q&A: *"JA4 fingerprints will change as application TLS libraries are updated, about once a year. Do not assume fingerprints will remain constant in an environment where applications are updated."*

The 2024→2026 driver is post-quantum key exchange: Chrome 124 turned on the Kyber hybrid by default (April 2024, [Chromium blog](https://blog.google/chromium/advancing-our-amazing-bet-on-asymmetric/)), and Chrome **131 switched codepoint `0x6399` → `0x11EC` (X25519MLKEM768)** in November 2024 ([Google security blog](https://security.googleblog.com/2024/09/a-new-path-for-kyber-on-web.html)) — a ClientHello ~1.2 KB larger than classic, now disclosed from multiple segments. Firefox followed (132, Nov 2024) and Safari late-2025 — secondary/aggregated sources, not pinned here. The ML-KEM group changes `supported_groups`/`key_share`, i.e. it moves the JA4 `_c` segment of every Google-family client that upgrades; also lots of deployed middleboxes broke on the oversized ClientHello ([tldr.fail's device list](https://tldr.fail/)) — server-side, that shows up in HRR behaviour and alerts, which is §6 inventory.

Two ECH wrinkles for stability: an ECH-offer Chrome connection changes only the `_c` segment (FoxIO's [ECH Chrome JA4 example](https://blog.apnic.net/2023/11/22/ja4-network-fingerprinting/): same `t13d1516h2_8daaf6152771_*`, different c), and Chrome's GREASE choice per connection is random — JA4 immune to both.

### The schema question

- **JA4S/JA4X per host are *server*-side facts.** A host's JA4S doesn't drift with the *scanning* tool at all — only with its own TLS configuration, which is exactly what an inventory sweep wants to measure. Per-host rows stay correct.
- **Nothing about JA4 forces per-vendor-version rows today.** We are not impersonating browsers, our ClientHello is constant per binary, and JA4's `_a` prefix already changes shape rather than silently shifting a stable value.
- The break shapes are two, and both are avoidable by design: (i) if we ever adopt per-connection *browser profiles* for the ClientHello (utls-style), a `client_profile` column must ride every fingerprint row or cross-scan joins mix sender identities — a schema change, not a per-row change; (ii) when JA4 strings are matched against [ja4db.com](https://ja4db.com/) for product naming, record the **DB revision used at match time** on the row (same revision-stamp discipline the round-1 build plan applies to fingerprint DBs generally).
- Because FoxIO says ~annually and the PQ transition changed the landscape, treat every stored JA4/JA4S/JA4X as a **point-in-time measurement with its own `checked_at`** (we already have that on `TLSInfo`), never as a durable server identity.

## 8. Upgrade order for `internal/tls`

1. **JA4S via a recording connection** — wrap the dialer's `net.Conn`, capture the first outbound flight (plaintext CH record), parse the inbound ServerHello (plaintext record) and compute the full JA4S; fall back to a state-derived `_a`/`_b` prefix if the ServerHello record was encrypted-in-place. No new dependency, and one `ja4s` string column.
2. **JA4 of our own client** from the same capture; store once per batch with our stack's identity (`go version` + config), an integrity column, not a claim.
3. **JA4X** — DER walker on stored `cert.Raw` (or go-ja4x if licensing checks out); three 12-char hashes per chain member.
4. **Hygiene verdicts** — key-size/hash/serial/wildcard/era columns + lifetime-relative `is_expiring_soon` (the `≤ 30 days` constant is wrong for the 6-day and 47-day eras); cert-provenance table keyed by host ↔ cert SHA-256.
5. **Fix the CT query basis** — use the SNI/leaf CN, guard nil SANs, add SCT-count columns, keep crt.sh as the `crtsh_seen` historical marker.
6. **Schema for drift** — `ja4db_rev` alongside any product-name joins; `client_profile` only if profiles ever arrive.
7. Optional, bounded, operator-flagged: ALPN offer-matrix and ECH-RR presence per host.

## Sources

1. [FoxIO-LLC/ja4 — repo README](https://github.com/FoxIO-LLC/ja4): family table, examples, Q&A (annual drift statement, Chromium extension-randomization rationale), licensing split, [LICENSE-JA4 BSD-3](https://github.com/FoxIO-LLC/ja4/blob/main/LICENSE-JA4) and [FoxIO License 1.1](https://github.com/FoxIO-LLC/ja4/blob/main/LICENSE) with [License FAQ](https://github.com/FoxIO-LLC/ja4/blob/main/License%20FAQ.md); [ja4db.com](https://ja4db.com/) product DB.
2. [JA4 spec](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md) + the spec sheets for [JA4S](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4S.png), [JA4H](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4H.png) and [JA4X](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4X.png) — exact string construction, read 2026-10-23 (the S/X/H specs are images, no markdown).
3. [APNIC: JA4+ network fingerprinting (2023-11)](https://blog.apnic.net/2023/11/22/ja4-network-fingerprinting/) — Chrome 2023 JA4 baseline and Chrome-with-ECH variant.
4. [exaring/ja4plus (MIT, Go)](https://github.com/exaring/ja4plus) — ClientHelloInfo-based JA4; the [go issue #24375](https://github.com/golang/go/issues/24375) header-order blocker; [driftnet-io/go-ja4x](https://github.com/driftnet-io/go-ja4x) as the JA4X reference lib (license unmeasured).
5. [CA/Browser Forum Baseline Requirements change table](https://cabforum.org/working-groups/server/baseline-requirements/requirements/) (+ [ballots index](https://cabforum.org/working-groups/server/ballots/)): 200-day max from 2026-03-15, 100 from 2027-03-15, 47 from 2029-03-15, DCV-reuse 10 days 2029; SHA-1 sunset in certs/CRLs 2026-09-15; serial-entropy ballot lineage; §6.1.5 key sizes.
6. [Let's Encrypt: 6-day + IP certs generally available (2026-01-15)](https://letsencrypt.org/2026/01/15/6day-and-ip-general-availability); [LE certificate lifetime rationale and plans](https://letsencrypt.org/docs/cert-lifetimes/) (90→64→45 days); [Generation Y hierarchy switch post](https://community.letsencrypt.org/t/upcoming-changes-to-let-s-encrypt-certificates/243873).
7. [Google security blog: A new path for Kyber on the web (2024-09)](https://security.googleblog.com/2024/09/a-new-path-for-kyber-on-web.html) — Chrome 131 codepoint swap `0x6399`→`0x11EC`; [Chromium: advancing our bet on asymmetric cryptography](https://blog.google/chromium/advancing-our-amazing-bet-on-asymmetric/) — Chrome 124 default-on April 2024; [tldr.fail](https://tldr.fail/) device-failure list for oversized ClientHellos.
8. [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446) (TLS 1.3 handshake encryption), [RFC 8701](https://www.rfc-editor.org/rfc/rfc8701) (GREASE), [RFC 6125](https://www.rfc-editor.org/rfc/rfc6125) (wildcard SAN matching, §6.4.3), [RFC 9849](https://www.rfc-editor.org/rfc/rfc9849) (ECH), [IANA TLS extension registry](https://www.iana.org/assignments/tls-extensiontype-values/tls-extensiontype-values.xhtml) (code-name cross-check), [tech shim the JA4 spec defers to](https://datatracker.ietf.org/doc/html/draft-davidben-tls-grease-01).
9. [Chromium CT policy](https://www.chromium.org/Home/chromium-security/education/tls/#certificate-transparency) — CT mandatory for certs issued 2018-04-30 onward; [crypto/x509 SignedCertificateTimestamps doc](https://pkg.go.dev/crypto/x509/#Certificate) — SCTs from TLS-1.3 entry and OCSP staple.
10. Reference-behaviour tools: [testssl.sh](https://github.com/drwetter/testssl.sh) and [OWASP O-Saft](https://github.com/OWASP/O-Saft).

## Gaps this opens

- **Go-native wire capture has no precedent in our code yet** — the recording-`net.Conn` ClientHello capture is the load-bearing new mechanism; it needs its own pinned test (feed a captured record back through JA4S parsing against a known value before rollout to any host).
- **JA4H and Chrome* impersonation remain deliberately unbuilt**; if a future round creates a browser-profile probe (utls), that round owns the `client_profile` schema from day one.
- No pinned JA4/JA4S/JA4X value exists for *our own Go stack* in this repo — compute one offline (loopback TLS server + our capture path) before trusting the parser's first real target row.
- ja4db's product mapping freshness/coverage is unmeasured here — for the JA4S round to name stacks (nginx vs Envoy vs F5), confirm its DB revision and its per-product row shape before binding names into findings.
- Firefox/Safari PQ-default dates and the ECH default-on dates are only secondary-sourced in this note; if the TLS tab ever surfaces them, pin against vendor changelogs first.
- Whether `crypto/tls`' first flight can be captured on **QUIC/HTTP-3** paths too (our QUIC inventory, if any) is unexplored — JA4S over `q…` sessions may need `quic-go`-side hooks instead.
- The offer-matrix (ALPN/cipher/key-share variants) interacts with the stage's politeness caps (per-host delay/rate limit) — it needs an explicit handshake-count budget before it ships.

## Pinned truths

- JA4 (client) is BSD-3-Clause licensed; JA4S/JA4H/JA4X et al. are patent-pending under FoxIO License 1.1, permitting internal-business use — [README §Licensing](https://github.com/FoxIO-LLC/ja4#licensing). FoxIO ships no Go implementation; the only official languages are Python/Rust/C-Wireshark/Zeek.
- There is **no JA4R** family member; retransmission timings belong to [JA4TScan](https://github.com/FoxIO-LLC/ja4tscan) and JA4TS (`e` segment), an active TCP-layer probe.
- JA4 spec structure: `t|q|d + version + d|i + cipher-count + ext-count + ALPN₂_sha256(sorted ciphers)[:12]_sha256(sorted extensions minus SNI/ALPN + ordered sig-algs)[:12]`, GREASE ignored everywhere — [spec](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md).
- JA4S = `t|q + version + ext-count + ALPN₂_cipher_sha256(ServerHello extensions in order)[:12]` — [spec sheet](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4S.png).
- FoxIO Q&A quote: fingerprints change "about once a year"; Chrome's published JA4 drift shows the cipher hash stable (`8daaf6152771`) and the `_a`/`_c` segments moving 2023→2026 (§7 table) — [APNIC](https://blog.apnic.net/2023/11/22/ja4-network-fingerprinting/) vs [README](https://github.com/FoxIO-LLC/ja4).
- Chrome 124 default-on Kyber (Apr 2024) and Chrome 131's `0x6399`→`0x11EC` swap (Nov 2024) are pinned at the two Google posts; Firefox 132 and Safari's rollout are secondary-only.
- BR-era cert lifetimes: 200/100/47-day maxima from 2026-03-15 / 2027-03-15 / 2029-03-15, DCV reuse 10 days from 2029, and every remaining SHA-1 in certs/CRLs sunsets 2026-09-15 — [CA/B table](https://cabforum.org/working-groups/server/baseline-requirements/requirements/).
- LE 6-day certs GA from 2026-01-15 with `shortlived` profile; defaults 90→64→45 days; Generation-Y switch 2026-05-13 for the classic profile — [LE](https://letsencrypt.org/2026/01/15/6day-and-ip-general-availability), [lifetimes](https://letsencrypt.org/docs/cert-lifetimes/), [community post](https://community.letsencrypt.org/t/upcoming-changes-to-let-s-encrypt-certificates/243873).
- RSA < 2048-bit moduli violate BR §6.1.5; Go's `crypto/x509` fills `SignedCertificateTimestamps` from both the TLS 1.3 certificate entry and the OCSP staple; Chromium requires CT for certs issued on/after 2018-04-30 — [Go doc](https://pkg.go.dev/crypto/x509/#Certificate) / [Chromium CT policy](https://www.chromium.org/Home/chromium-security/education/tls/#certificate-transparency).
- crt.sh is a lagged index over CT logs, not a trust oracle — treat `crtsh_seen` as a metadata column, not a status; note 04 (round 1) owns its use as an enumeration source.
