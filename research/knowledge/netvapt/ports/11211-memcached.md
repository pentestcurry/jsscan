# 11211/tcp+udp — Memcached

## Scope and safety

- Memcached has no authentication by default, so any reachable instance is a data-exposure finding the moment it is confirmed. Testing is limited to instances named in scope, and the asset owner confirms whether the cache holds session tokens, credentials, or personal data before any value is read.
- All interaction is read-only: `version`, `stats`, `stats settings`, `stats slabs`, `stats items`, and a **bounded** `lru_crawler metadump`/`stats cachedump` sample. No `set`, `add`, `replace`, `append`, `prepend`, `cas`, `delete`, `incr`, or `decr` is issued.
- `flush_all` (including the delayed variant), `shutdown`, `verbosity`, `stats reset`, `lru_crawler enable/disable`, and `slabs reassign` are **configuration and posture checks only** — documented from settings, never sent. Issuing `flush_all` on a production cache is a denial-of-service event.
- No cache poisoning and no cache-warming: nothing is written under any key, including test keys prefixed with `__pen_test__`. Key evidence is limited to key *names* in a small sample, not values.
- UDP testing is a single, correctly-formed, near-zero-length datagram from an authorised source to confirm whether UDP is open. No spoofed source addresses, no repeated large requests, and no amplification measurement is performed against third parties.
- Pacing: ≤1 request/second, ≤200 keys sampled per instance, and the whole enumeration window capped at 60 seconds.

## Fingerprint signals

- **`version` command**: returns `VERSION <x.y.z>` (e.g. `VERSION 1.6.21`). This is the single most reliable marker and works over both text and binary protocol.
- **`stats` output**: `STAT version`, `STAT pid`, `STAT uptime`, `STAT time`, `STAT pointer_size`, `STAT rusage_user`, `STAT curr_connections`, `STAT total_connections`, `STAT cmd_get`, `STAT cmd_set`, `STAT get_hits`, `STAT get_misses`, `STAT evictions`, `STAT bytes`, `STAT curr_items`, `STAT total_items`, `STAT limit_maxbytes`, and `STAT threads`. The key set is distinctive to Memcached.
- **`stats settings`**: `maxbytes`, `maxconns`, `tcpport`, `udpport`, `inter`, `verbosity`, `num_threads`, `evictions`, `domain_socket`, `umask`, `growth_factor`, `chunk_size`, `item_size_max`, `maxconns_fast`, `lru_crawler`, `lru_maintainer_thread`, `hot_lru_pct`, `slab_reassign`, `slab_automove`, `auth_enabled_sasl`, `auth_enabled_ascii`, `ext_path`, `proxy_enabled`. `auth_enabled_sasl` and `auth_enabled_ascii` are the two direct authentication-posture flags.
- **`stats slabs`**: slab class layout (`chunk_size`, `chunks_per_page`, `total_pages`, `used_chunks`) reveals value-size distribution and therefore what kind of data is cached.
- **Protocol dialect**: the ASCII protocol responds with `ERROR` for unknown verbs; the binary protocol (magic byte `0x80` request / `0x81` response) is required for SASL. A server that answers ASCII `version` but rejects `stats` is usually fronted by a proxy.
- **False-fingerprint traps**: Twemproxy/nutcracker, mcrouter, Envoy's memcached filter, and cloud caches (ElastiCache Memcached, Azure Cache, GCP Memorystore) answer `version`/`get` but restrict or rewrite `stats`, and their version strings are vendor-patched. Some hosts run a *second* service on 11211 (common in misconfigured container images). TCP and UDP are configured independently (`-p` vs `-U`), so a TCP-only result does not describe UDP posture; and `-U 0` disables UDP entirely, making a UDP scan result a false negative rather than "filtered".

## Scenario catalogue (50+)

| # | Scenario | Check | Signal | Severity | Source | Safety | Status | Reviewed | Gain | Tools | Rollback |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | Service confirmation on TCP 11211 | Send the single-line `version` command and confirm a `VERSION` reply | `VERSION x.y.z` line | Info | memcached protocol.txt | safe | manual |  | medium | - | - |
| 2 | Version fingerprint | Record the exact version for lifecycle and CVE-applicability mapping | Version string | Info | memcached protocol.txt | passive | manual |  | medium | - | - |
| 3 | UDP 11211 reachability | Send one minimal datagram to 11211 and record whether a reply is returned | Reply present/absent | Medium | memcached protocol.txt | safe | manual |  | medium | - | - |
| 4 | TCP versus UDP configuration split | Determine whether `-U` is enabled independently of `-p` from `stats settings` (`udpport`, `inter`) | `udpport` value | Medium | memcached protocol.txt | passive | manual |  | medium | - | - |
| 5 | Binary protocol support | Send a single binary `version` (magic `0x80`) request and record whether the binary protocol is enabled | Binary response magic `0x81` | Info | memcached protocol.txt | safe | manual |  | medium | - | - |
| 6 | Proxy detection | Compare the response to `version`, `stats`, and `stats settings` to identify an mcrouter/Twemproxy/Envoy front end masking the backend | Response divergence per command | Info | memcached protocol.txt | passive | manual |  | medium | - | - |
| 7 | Unauthenticated access | Confirm whether `version`, `get`, and `stats` all succeed with no SASL exchange or ASCII auth token | Successful replies without credentials | Critical | memcached protocol.txt | safe | manual |  | medium | - | - |
| 8 | SASL enablement state | Read `auth_enabled_sasl` from `stats settings` and confirm whether SASL was compiled in and switched on | Flag value `yes`/`no` | Critical | memcached SASL wiki | passive | manual |  | medium | - | - |
| 9 | SASL mechanism list | Over the binary protocol, issue `SASL_LIST_MECHS` once and record the offered mechanisms without authenticating | Mechanism list (e.g. `PLAIN`) | Medium | memcached SASL wiki | safe | manual |  | medium | - | - |
| 10 | ASCII authentication token | Read `auth_enabled_ascii` to determine whether the newer ASCII auth token protects the ASCII protocol | Flag value | High | memcached protocol.txt | passive | manual |  | medium | - | - |
| 11 | `-l` bind address scope | Read `inter` (listen interface) from `stats settings` to establish whether it is `0.0.0.0`, `::`, or a specific address | Interface string | High | memcached protocol.txt | passive | manual |  | medium | - | - |
| 12 | Per-source ACL posture | Confirm whether the deployment uses a SASL/network ACL layer (VPC security group, `iptables`, unix socket) as the only access control | Architecture evidence | High | CIS Controls v8 Control 12 | safe | manual |  | medium | - | - |
| 13 | Cloud security-group exposure | Review ingress rules for 11211/tcp and 11211/udp against 0.0.0.0/0 or broad CIDRs | Rule list | Critical | CIS Controls v8 Control 12 | passive | manual |  | medium | - | - |
| 14 | Plaintext-only transport | Confirm whether traffic to 11211 is cleartext on the wire (no TLS unless `-Z` is configured) | Absence of TLS in `stats settings` | High | memcached TLS wiki | safe | manual |  | medium | - | - |
| 15 | TLS enablement | Determine whether the instance was started with `-Z` and has `ssl_chain_cert`/`ssl_key` configured | Config/startup evidence | Medium | memcached TLS wiki | passive | manual |  | medium | - | - |
| 16 | TLS client verification posture | Confirm whether `-o ssl_verify_mode` requires client certificates or accepts any client | Startup argument evidence | High | memcached TLS wiki | safe | manual |  | medium | - | - |
| 17 | Certificate validity | On TLS-enabled instances, capture the certificate and check expiry and CN/SAN | Certificate fields | Medium | NIST SP 800-52 Rev. 2 | safe | manual |  | medium | - | - |
| 18 | `stats` information disclosure | Issue `stats` once and record which host-identifying fields are exposed (`pid`, `uptime`, `pointer_size`, `rusage`) | Stats fields | Low | memcached protocol.txt | safe | manual |  | medium | - | - |
| 19 | Host correlation via `pid` and `uptime` | Use exposed `pid`/`uptime` to correlate the cache process with a specific host build and restart history | Values matched to inventory | Low | MITRE ATT&CK T1082 | safe | manual |  | medium | - | - |
| 20 | Key-space size disclosure | Read `curr_items`, `total_items`, and `bytes` to size the cache and infer data volume | Counters | Low | memcached protocol.txt | passive | manual |  | medium | - | - |
| 21 | Command-mix disclosure | Read `cmd_get`, `cmd_set`, `get_hits`, `get_misses` to establish read/write ratio and cache purpose | Counters | Info | memcached protocol.txt | state_changing | manual |  | medium | - | reversibility-and-cleanup.md |
| 22 | Bounded key enumeration | Issue `stats cachedump <slab> <limit>` for one slab with a small limit (≤50) and record key *names* only | Key name list | High | memcached protocol.txt | safe | manual |  | medium | - | - |
| 23 | LRU metadump sampling | If enabled, issue `lru_crawler metadump 20` once and record the sampled key names and expiry flags | Sampled key names | High | memcached protocol.txt | safe | manual |  | medium | - | - |
| 24 | Sensitive data in key names | Classify sampled keys for session IDs, user IDs, email addresses, OAuth tokens, or tenant prefixes | Pattern classification | Critical | OWASP WSTG-INFO-05 | safe | manual |  | medium | - | - |
| 25 | Value readability proof | With written owner approval, `get` exactly one pre-agreed canary key and record only that a value was returned | Canary key plus value length | High | memcached protocol.txt | safe | manual |  | medium | - | - |
| 26 | Session-store identification | Correlate key prefixes against the application's documented session-key namespace to confirm the cache holds session state | Prefix-to-application mapping | High | MITRE ATT&CK T1539 | safe | manual |  | medium | - | - |
| 27 | `stats items` exposure | Read `stats items` for per-slab item counts, age, and eviction counters | Per-slab rows | Low | memcached protocol.txt | passive | manual |  | medium | - | - |
| 28 | `stats slabs` layout disclosure | Read `stats slabs` to derive value-size distribution and infer data types cached | Slab rows | Low | memcached protocol.txt | passive | manual |  | medium | - | - |
| 29 | `flush_all` posture (config check only) | Establish from `stats settings` and the startup command line whether `flush_all` is left available; **never issued** | Startup/settings evidence | Critical | memcached protocol.txt | safe | manual |  | medium | - | - |
| 30 | Delayed `flush_all` posture (config check only) | Document that `flush_all <delay>` exists and cannot be undone; assess whether any network ACL prevents it | Documentation plus ACL evidence | High | memcached protocol.txt | safe | manual |  | medium | - | - |
| 31 | `shutdown` command availability (never issued) | Confirm whether `-A` (disable shutdown) is set or whether the command remains reachable | Startup argument evidence | High | memcached protocol.txt | state_changing | manual |  | medium | - | reversibility-and-cleanup.md |
| 32 | `verbosity` availability (never issued) | Assess whether `-o modern`/logging settings leave `verbosity` reachable, which would flood logs | Startup argument evidence | Low | memcached protocol.txt | safe | manual |  | medium | - | - |
| 33 | `stats reset` availability (never issued) | Note that `stats reset` would destroy the counters used for capacity forensics; confirm whether it is restricted | Startup/settings evidence | Low | memcached protocol.txt | safe | manual |  | medium | - | - |
| 34 | `maxbytes` memory limit | Read `maxbytes` and `limit_maxbytes` to confirm a bound exists, preventing memory exhaustion of the host | Byte values | Low | memcached protocol.txt | passive | manual |  | medium | - | - |
| 35 | Eviction policy configuration | Read `evictions` setting and `lru_maintainer_thread`/`lru_crawler` state to determine whether the cache is bounded or unbounded | Settings and counters | Low | memcached protocol.txt | passive | manual |  | medium | - | - |
| 36 | Slab automove and reassign | Confirm `slab_automove` and `slab_reassign` state, which affects cross-tenant memory isolation on shared instances | Setting values | Medium | memcached protocol.txt | safe | manual |  | medium | - | - |
| 37 | `item_size_max` and large-value handling | Read `item_size_max` to bound what a single entry can hold and how that interacts with the app's object sizes | Byte value | Low | memcached protocol.txt | passive | manual |  | medium | - | - |
| 38 | extstore path disclosure | If `-o ext_path` is set, read `ext_path` from `stats settings` and inspect permissions on the flash file | Path and permissions | High | memcached extstore wiki | safe | manual |  | medium | - | - |
| 39 | UNIX socket exposure | Read `domain_socket` and `umask` to check for a world-accessible local socket that bypasses network ACLs | Socket path and mode | High | memcached protocol.txt | passive | manual |  | medium | - | - |
| 40 | Process privilege level | Determine whether memcached runs as `memcached`/nobody or as root, since it needs no privileged port when bound above 1024 | Process owner | Medium | MITRE ATT&CK T1078 | passive | manual |  | medium | - | - |
| 41 | Configuration file permissions | Review the startup command and any `-o` file for embedded credentials or TLS key paths with weak permissions | Config artefact and mode | Medium | MITRE ATT&CK T1552.001 | passive | manual |  | medium | - | - |
| 42 | Proxy-protocol source spoofing | Determine whether `-o proxy_protocol` (PROXY protocol) is enabled, which trusts a client-supplied source address | Startup argument evidence | High | memcached protocol.txt | passive | manual |  | medium | - | - |
| 43 | Connection-limit and backlog posture | Read `maxconns`, `maxconns_fast`, and `maxconns_handler` to understand whether connections are dropped fast or queued | Settings values | Low | memcached protocol.txt | passive | manual |  | medium | - | - |
| 44 | UDP amplification posture (no traffic generated) | Document that an unauthenticated UDP listener permits reflection by combining a small request with a large cached value; confirm whether `-U` is disabled | `udpport`/`inter` settings plus network ACL | Critical | memcached protocol.txt | safe | manual |  | medium | - | - |
| 45 | UDP source-address validation | Confirm at the network edge whether inbound 11211/udp is permitted from the internet, which is the precondition for reflection | Firewall/security-group rules | Critical | CIS Controls v8 Control 12 | safe | manual |  | medium | - | - |
| 46 | Internet exposure of TCP 11211 | Confirm whether 11211/tcp is reachable from the internet rather than only inside the VPC | Reachability test from an external authorised probe point | Critical | CIS Controls v8 Control 12 | safe | manual |  | medium | - | - |
| 47 | Container and Kubernetes exposure | Check whether 11211 is published via NodePort, LoadBalancer, or hostPort rather than a ClusterIP service | Service definition | High | CIS Controls v8 Control 4 | passive | manual |  | medium | - | - |
| 48 | Namespace and tenant isolation | Establish whether multiple applications share one instance with prefix-only separation (no enforced isolation) | Key prefix map versus instance inventory | High | CIS Controls v8 Control 4 | safe | manual |  | medium | - | - |
| 49 | Cross-tenant read reachability | From one application's test credentials, confirm whether another tenant's key prefix is *readable* by name lookup only (bounded, no values) | Key existence check per prefix | High | OWASP WSTG-ATHZ-04 | safe | manual |  | medium | - | - |
| 50 | Cache-poisoning precondition | Assess whether an attacker who reaches 11211 could write keys consumed by the app; confirmed from design, no writes performed | Architecture evidence | High | MITRE ATT&CK T1565.001 | state_changing | manual |  | medium | - | reversibility-and-cleanup.md |
| 51 | Stale-key and expiry design | Review expiry flags in the metadump sample to identify non-expiring sensitive entries kept indefinitely | `exp` field values | Medium | memcached protocol.txt | passive | manual |  | medium | - | - |
| 52 | Absence of access logging | Confirm that memcached has no per-request access log and that no proxy-level log exists to compensate | Log inventory | High | CIS Controls v8 Control 8 | safe | manual |  | medium | - | - |
| 53 | Detection: `stats` query anomaly | Replay a bounded `stats` sequence from a non-application host and verify whether the SIEM raises an anomaly | Alert correlation | Medium | MITRE ATT&CK T1046 | safe | manual |  | medium | - | - |
| 54 | Detection: key-dump pattern | Perform the bounded `stats cachedump`/`metadump` sequence and record whether any detection fires | SOC alert or explicit no-alert | Medium | MITRE ATT&CK T1005 | safe | manual |  | medium | - | - |
| 55 | Detection: UDP 11211 baseline and egress | Verify whether inbound and outbound 11211/udp are baselined and alerted at the network edge | Flow record review | High | MITRE ATT&CK T1498 | passive | manual |  | medium | - | - |
| 56 | Detection: connection-count anomaly | Compare `curr_connections` against the application baseline and confirm whether a deviation alert exists | Baseline document | Medium | MITRE ATT&CK T1046 | passive | manual |  | medium | - | - |
| 57 | Detection: startup drift without `-l` | Confirm whether a new memcached process started without a bind restriction raises a configuration-drift alert | Alert on an approved test start | Medium | CIS Controls v8 Control 4 | safe | manual |  | medium | - | - |

## Tool map

- `nmap -p11211 --script memcached-info <target>` — issues `stats` and reports version, uptime, connections, and item counts. Read-only and `safe`-class; the primary fingerprint.
- `nmap -sU -p11211 --script memcached-info <target>` — UDP variant where supported; use with `--version-intensity 0` and a single probe to avoid any amplification-adjacent behaviour.
- `nmap -p11211 --script banner --version-all` — fallback if `memcached-info` is unavailable.
- `nmap -p11211 --script ssl-cert` — on `-Z`-enabled instances only; a plaintext instance will fail the handshake, which is expected.
- `nc -w 2 <host> 11211` then a single typed `version` — the lowest-impact manual probe.
- `printf 'version\r\n' | nc -w 2 <host> 11211` — scriptable one-shot that sends exactly one command.
- `printf 'stats settings\r\n' | nc -w 2 <host> 11211` — reads the full configuration posture in one round trip; keep the output in the evidence file, redacting `ext_path` if sensitive.
- `printf 'stats cachedump 1 20\r\n' | nc -w 2 <host> 11211` — bounded, key-names-only enumeration of the first slab. Do not increase the limit; record names, not values.
- `memcached-tool <host>:11211 display` — Linux read-only slab display; `memcached-tool ... dump` is **not** authorised because it exports keys and metadata wholesale.
- Python `pymemcache` client used only for `version()`, `stats()`, and `get(canary_key)` with a hard timeout.
- Explicitly do **not** run: `flush_all`, `flush_all <delay>`, `shutdown`, `stats reset`, `verbosity`, `slabs reassign`, `lru_crawler enable`, `set`/`add`/`replace`/`cas`/`delete`/`incr`, or `memcached-tool dump`. There is no NSE script in scope that writes to the cache; avoid third-party "memcached takeover" or amplification scripts entirely.
- Host-side read-only review: `ps -o user,args -C memcached` for `-l`, `-U`, `-m`, `-Z`, and `-o` arguments; `systemctl cat memcached`.

## False-positive traps

- A successful `version` through mcrouter, Twemproxy, or Envoy does not mean the backend is unauthenticated — those proxies commonly add SASL or TLS while the `version` string passes through.
- Managed caches (ElastiCache Memcached, Azure Cache, GCP Memorystore) restrict `stats`, `stats settings`, and enumeration entirely; a failed `stats` there is a provider control, not a secured instance.
- A TCP-only scan result says nothing about UDP: `-U 0` disables UDP and produces a false negative, while a UDP-open result without an internet path is not an amplification risk.
- Port 11211 is sometimes occupied by a different service in container images; confirm the literal `VERSION` reply before recording a Memcached finding.
- `stats cachedump` is disabled or deprecated in some builds and returns `CLIENT_ERROR` or nothing — that is a configuration state, not proof that keys are protected.
- A cache holding only rendered HTML fragments or feature flags has low sensitivity even when fully unauthenticated; severity must follow the *content* classification, which is why the canary-key agreement matters.
- TLS terminating at an Envoy sidecar means the network path looks encrypted while the hop from sidecar to memcached is plaintext — an easy "encrypted" false positive.

## Reporting notes

- **Evidence to capture**: the exact `VERSION` line, `stats` and `stats settings` excerpts (redacting `ext_path` if it reveals storage layout), the `inter`/`udpport`/`auth_enabled_sasl` values, the sampled key names with a clear statement of how many were sampled, and the firewall/security-group rule that makes the instance reachable. For UDP, record only "port open from source X" — never an amplification measurement.
- **Severity rationale**: unauthenticated reachability from the internet with UDP enabled is Critical, because it is simultaneously a data-exposure and reflection-amplification exposure. Internal-only, unauthenticated, holding session tokens is High. Internal-only with SASL or a network ACL and no sensitive content is Low/Info. Reachability is always established before content sensitivity; a cache with no sensitive data still rates Medium if the internet can reach it.
- **Remediation framing**: disable UDP (`-U 0`) unless there is a documented need, bind to a specific interface with `-l`, put the instance behind a security group limited to application subnets, enable SASL or the ASCII auth token, run as an unprivileged user with a private `-s` socket where possible, enable TLS with client verification for cross-host traffic, restrict `flush_all`/`shutdown` by build-time or network controls, and add proxy-level request logging plus SIEM alerting for `stats` and enumeration patterns.
