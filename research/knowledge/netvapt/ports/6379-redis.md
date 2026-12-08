# 6379/tcp — Redis

## Scope and safety

- Redis is an in-memory data store with a command surface that includes persistence to disk, module loading, and replication — a single careless write can destroy or exfiltrate the whole dataset. Testing is confined to instances named in the engagement scope, with the application owner aware that a benchmark/load-test instance exists.
- All validation is read-only. `FLUSHALL`, `FLUSHDB`, `DEBUG`, `MODULE LOAD`, `CONFIG SET`, `SHUTDOWN`, `SLAVEOF`/`REPLICAOF`, `KEYS *`, `SAVE`/`BGSAVE`, and any `SET`/`DEL` are treated as **configuration and posture checks only** and are never issued against a live dataset.
- Key enumeration uses `SCAN` with a small `COUNT` (≤100) over a bounded cursor walk and records key *names and patterns*, not values. At most one `GET`/`GETRANGE` is performed on a mutually agreed canary key to prove exposure.
- No cache poisoning: nothing is written, overwritten, or evicted deliberately, and no key-space notification or client-side-cache invalidation traffic is generated.
- Pacing: ≤2 connections/second per instance, ≤5 `AUTH` attempts per test account per hour, and `SCAN`/`INFO` walks limited to 60 seconds total per instance.

## Fingerprint signals

- **`INFO` output**: `redis_version`, `redis_mode` (standalone/cluster/sentinel), `os`, `arch_bits`, `uptime_in_seconds`, `run_id`, `executable`, and `config_file`. `INFO` requires no authentication only when the instance is unprotected — that distinction is itself the finding.
- **Protocol negotiation**: `COMMAND DOCS` / `HELLO 3` reveals RESP3 support and the server's protocol capabilities; `HELLO` also returns the current authenticated user and the default ACL user, which is a direct privilege signal.
- **Error strings**: `-NOAUTH Authentication required.`, `-DENIED`, `-NOPERM this user has no permissions to run the '<cmd>' command`, and `-ERR This instance has cluster support disabled` are all distinctive. `CONFIG GET *` returns `protected-mode` and `bind` values directly when permitted.
- **Cluster/keyspace**: `CLUSTER INFO` and `CLUSTER NODES` confirm cluster mode and the bus port (default 16379 = port + 10000); `DBSIZE` and `INFO keyspace` give database counts without touching values.
- **TLS**: Redis uses the same port with `tls-port`, so presence of TLS must be tested by attempting a TLS handshake on 6379 and observing a handshake failure versus a Redis `-ERR` reply, not by port alone.
- **False-fingerprint traps**: Twemproxy/nutcracker, Envoy Redis proxy, mcrouter, and cloud-managed proxies (ElastiCache, MemoryDB, Azure Cache, GCP Memorystore) answer `PING` but **mask** the real backend's `INFO`/`CONFIG`/`ACL` surface and frequently rewrite or reject `COMMAND`/`HELLO`. A 6379 that answers `-ERR unknown command 'INFO'` after a successful `PING` is a proxy, not an exposed Redis. Also: Redis-compatible stores (KeyDB, Dragonfly, Garnet, Valkey) report different `redis_version` semantics; stunnel/TLS terminators hide the true `bind` posture; and IPv6-only `bind ::1` instances are invisible to IPv4 sweeps.

## Scenario catalogue (50+)

| # | Scenario | Check | Signal | Severity | Source | Safety | Status | Reviewed | Gain | Tools | Rollback |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | Port confirmation with `PING` | Send a single inline `PING` and confirm the `+PONG` reply distinguishes Redis from a generic TCP accept | `+PONG` versus timeout or TLS alert | Info | Redis docs - Protocol specification (RESP) | safe | manual |  | medium | - | - |
| 2 | Unauthenticated command reachability | Issue `PING` with no `AUTH` and record whether the reply is `+PONG` or `-NOAUTH` | Reply class | Critical | Redis docs - SECURITY | safe | manual |  | medium | - | - |
| 3 | Version fingerprint via `INFO server` | Read `redis_version`, `redis_git_sha1`, and `executable` in one `INFO` call | Version string | Info | Redis docs - INFO command | passive | manual |  | medium | - | - |
| 4 | `INFO` section availability | Enumerate which `INFO` sections are readable (`server`, `clients`, `memory`, `persistence`, `keyspace`, `replication`) under the current auth state | Section list plus content | Low | Redis docs - INFO command | passive | manual |  | medium | - | - |
| 5 | RESP2 versus RESP3 negotiation | Issue `HELLO 3` once and record whether RESP3 is supported and which user the session maps to | `HELLO` map with `proto`, `user`, `modules` | Info | Redis docs - Protocol specification (RESP) | safe | manual |  | medium | - | - |
| 6 | Protected-mode posture | Confirm `protected-mode yes` via `CONFIG GET protected-mode` when authorised, or infer from whether a non-loopback unauthenticated connection is refused | Config value or connection refusal | High | Redis docs - SECURITY | safe | manual |  | medium | - | - |
| 7 | `bind` directive scope | Read `CONFIG GET bind` (or review `redis.conf`) and classify as `127.0.0.1`, a specific interface, or `0.0.0.0` | Bind value | High | Redis docs - SECURITY | passive | manual |  | medium | - | - |
| 8 | `requirepass` absence | Determine whether a global password is configured at all, from `CONFIG GET requirepass` or the presence of `-NOAUTH` | Empty value versus `-NOAUTH` | Critical | Redis docs - SECURITY | passive | manual |  | medium | - | - |
| 9 | ACL user inventory | With authorised credentials, list users via `ACL LIST` and `ACL WHOAMI` and record the count and naming | User list (redact password hashes) | Medium | Redis docs - ACL | safe | manual |  | medium | - | - |
| 10 | Default user `default` state | Check whether the `default` user is `on` with `~*` and `+@all`, i.e. full unauthenticated equivalence | ACL rule string for `default` | Critical | Redis docs - ACL | passive | manual |  | medium | - | - |
| 11 | Dangerous command categories granted | For each ACL user, inspect the command categories and flag `+@admin`, `+@dangerous`, `+@scripting`, `+@transaction` grants | ACL category list | High | Redis docs - ACL | safe | manual |  | medium | - | - |
| 12 | `CONFIG GET` read exposure | Determine whether `CONFIG GET` is permitted, which discloses paths, TLS config, and replication settings (`CONFIG SET` is never executed) | Command permitted/denied | Medium | Redis docs - SECURITY | passive | manual |  | medium | - | - |
| 13 | `CONFIG SET` availability (posture only) | Establish whether `CONFIG SET` is reachable by any user through ACL and `rename-command` review — **not** by executing it | ACL/rename evidence only | Critical | Redis docs - SECURITY | state_changing | manual |  | medium | - | reversibility-and-cleanup.md |
| 14 | `DEBUG` command availability (posture only) | Confirm via ACL/`rename-command` whether `DEBUG` is exposed; never invoked (it can crash or dump memory) | Config/ACL evidence | High | Redis docs - SECURITY | state_changing | manual |  | medium | - | reversibility-and-cleanup.md |
| 15 | `MODULE LIST` enumeration | Read the loaded module list to detect modules with their own attack surface (RediSearch, RedisJSON, RedisGears, custom `.so`) | Module names and versions | Medium | Redis docs - MODULE LIST command | passive | manual |  | medium | - | - |
| 16 | `MODULE LOAD` reachability (posture only) | Determine whether module loading is possible by config review of `enable-module-command` and ACL grants; never executed | Config plus ACL evidence | Critical | Redis docs - SECURITY | state_changing | manual |  | medium | - | reversibility-and-cleanup.md |
| 17 | `SLAVEOF`/`REPLICAOF` reachability (posture only) | Assess through ACL and `rename-command` whether replication direction could be changed; never issued | ACL/rename evidence | Critical | Redis docs - SECURITY | state_changing | manual |  | medium | - | reversibility-and-cleanup.md |
| 18 | `MONITOR` availability | Check whether `MONITOR` is granted, which would permit live observation of every command including credentials in `AUTH` | ACL/permission outcome | High | Redis docs - MONITOR command | passive | manual |  | medium | - | - |
| 19 | Keyspace size disclosure | Read `DBSIZE` and `INFO keyspace` to record database count, key counts, and expiry ratios | Key counts per DB | Low | Redis docs - INFO command | passive | manual |  | medium | - | - |
| 20 | Bounded key enumeration | Walk `SCAN` with `COUNT 100` over a limited cursor budget and classify key naming patterns | Sample key names (redacted) | Medium | Redis docs - SCAN command | safe | manual |  | medium | - | - |
| 21 | Sensitive data in key names | Inspect the sampled key names for emails, session tokens, tenant IDs, or object IDs encoded in the key itself | Pattern classification | High | OWASP WSTG-INFO-05 | passive | manual |  | medium | - | - |
| 22 | Canary value read | Perform exactly one `GET` on an owner-designated canary key to prove value readability without touching real data | Value returned for the canary only | Medium | Redis docs - GET command | safe | manual |  | medium | - | - |
| 23 | `DUMP`/`RESTORE` posture | Confirm via ACL whether `DUMP` is permitted (serialised value retrieval) without actually dumping production keys | ACL outcome | High | Redis docs - DUMP command | safe | manual |  | medium | - | - |
| 24 | Persistence configuration | Read `appendonly`, `appendfsync`, and `save` to determine whether data survives restart and how much is on disk | Persistence settings | Low | Redis docs - Persistence | passive | manual |  | medium | - | - |
| 25 | RDB file location and permissions | From `CONFIG GET dir` and `dbfilename`, check the directory's filesystem permissions to see whether the dump is world-readable | Path plus `stat` output | High | Redis docs - Persistence | safe | manual |  | medium | - | - |
| 26 | `rename-command` posture | Review whether dangerous verbs have been renamed or disabled; record which are still at their default names | `rename-command` lines in config | High | Redis docs - SECURITY | state_changing | manual |  | medium | - | reversibility-and-cleanup.md |
| 27 | Lua `EVAL` availability | Check whether `EVAL`/`EVALSHA`/`FCALL` are permitted for the session user (no script executed) | Command permission outcome | High | Redis docs - SECURITY | passive | manual |  | medium | - | - |
| 28 | Lua sandbox robustness | Record the Redis version against the documented Lua sandbox hardening history; no script is run | Version mapped to vendor changelog | Medium | Redis docs - Programmability | passive | manual |  | medium | - | - |
| 29 | Function library persistence | Enumerate `FUNCTION LIST` to see whether server-side libraries are loaded and persist across restarts | Library names and engines | Medium | Redis docs - Programmability | passive | manual |  | medium | - | - |
| 30 | Cluster mode detection | Issue `CLUSTER INFO` and record `cluster_enabled` and slot coverage | Cluster state fields | Info | Redis docs - Cluster specification | safe | manual |  | medium | - | - |
| 31 | Cluster bus exposure | Check whether the bus port (port + 10000, default 16379) is reachable from an untrusted segment | Port state and reachability | High | Redis docs - Cluster specification | passive | manual |  | medium | - | - |
| 32 | `CLUSTER NODES` information disclosure | Read `CLUSTER NODES` for internal IPs, node IDs, and role assignment | Node list | Medium | Redis docs - CLUSTER NODES command | passive | manual |  | medium | - | - |
| 33 | Plaintext listener alongside TLS | Determine whether `tls-port` is configured while the plaintext `port` remains open, defeating the encryption | Both ports accepting connections | High | Redis docs - TLS support | passive | manual |  | medium | - | - |
| 34 | TLS configuration and ciphers | On TLS-enabled instances, complete one handshake and record protocol version, cipher, and certificate chain | Handshake parameters | Medium | NIST SP 800-52 Rev. 2 | safe | manual |  | medium | - | - |
| 35 | Certificate trust and expiry | Validate the server certificate against the hostname and record expiry and CA trust | Certificate fields | Medium | NIST SP 800-52 Rev. 2 | safe | manual |  | medium | - | - |
| 36 | Unauthenticated replica of exposed master | Assess (config review) whether replication is authenticated with `masterauth`/`masteruser`; no replica is created | Config evidence | High | Redis docs - Replication | safe | manual |  | medium | - | - |
| 37 | Unauthenticated replication acceptance | Determine whether the instance would accept an inbound `REPLCONF`/`PSYNC` from an arbitrary peer; validated from ACL and `protected-mode` state, not by attaching | Config/ACL evidence | Critical | Redis docs - Replication | passive | manual |  | medium | - | - |
| 38 | `maxmemory` and eviction policy | Read `maxmemory` and `maxmemory-policy` to identify `noeviction` OOM risk versus silent key loss under `allkeys-lru` | Settings values | Low | Redis docs - Eviction policies | passive | manual |  | medium | - | - |
| 39 | Keyspace notification exposure | Check `notify-keyspace-events`; an open setting leaks every write to any subscribed client | Setting value | Medium | Redis docs - Keyspace notifications | state_changing | manual |  | medium | - | reversibility-and-cleanup.md |
| 40 | `CLIENT LIST` disclosure | Determine whether `CLIENT LIST` is readable, exposing peer IPs, client names, and commanded operations | Client rows | Medium | Redis docs - CLIENT LIST command | passive | manual |  | medium | - | - |
| 41 | `INFO clients` connection visibility | Compare `connected_clients` and `blocked_clients` against expected application pools to spot unknown consumers | Counts versus baseline | Low | Redis docs - INFO command | passive | manual |  | medium | - | - |
| 42 | Slowlog exposure | Read `SLOWLOG LEN` and a bounded `SLOWLOG GET` to see whether key names and arguments are retained where third parties can read them | Slowlog entries | Medium | Redis docs - SLOWLOG GET command | passive | manual |  | medium | - | - |
| 43 | `CONFIG GET dir`/`logfile` path disclosure | Confirm whether filesystem layout and service account are revealed to an unprivileged session | Path strings | Low | Redis docs - SECURITY | safe | manual |  | medium | - | - |
| 44 | UNIX socket exposure | Check whether `unixsocket` is configured and its `unixsocketperm`, which can grant local privilege escalation to any local user | Socket path and mode | High | Redis docs - SECURITY | state_changing | manual |  | medium | - | reversibility-and-cleanup.md |
| 45 | Sentinel exposure | Enumerate 26379 for an unauthenticated Sentinel that reveals master addresses and permits failover commands | `INFO sentinel` output | High | Redis docs - Sentinel | passive | manual |  | medium | - | - |
| 46 | Container/Kubernetes service exposure | Check whether 6379 is published via NodePort, LoadBalancer, or hostPort, bypassing network policy | Service definition or port reachability | High | CIS Controls v8 Control 4 | passive | manual |  | medium | - | - |
| 47 | Cloud security-group exposure | Review ingress rules for 6379 against 0.0.0.0/0 or broad VPC CIDRs | Rule list | Critical | CIS Controls v8 Control 12 | passive | manual |  | medium | - | - |
| 48 | Proxy masking the backend | Determine whether `PING` succeeds while `INFO`/`COMMAND`/`HELLO` are rejected, indicating a proxy in front of the real instance | Command-by-command response matrix | Info | Redis docs - Protocol specification (RESP) | passive | manual |  | medium | - | - |
| 49 | ACL key pattern breadth | Inspect `~pattern` entries per user for `~*` or over-broad prefixes that grant cross-tenant key access | ACL key patterns | High | Redis docs - ACL | state_changing | manual |  | medium | - | reversibility-and-cleanup.md |
| 50 | Credentials in config or process args | Review `redis.conf` permissions and `ps` output for `requirepass`/`masterauth` passed on the command line | Config/args evidence | High | MITRE ATT&CK T1552.001 | passive | manual |  | medium | - | - |
| 51 | AUTH attempt rate limiting | Perform ≤5 bounded `AUTH` failures against the test account and observe delay, connection reset, or `ACL LOG` entries | Timing and `ACL LOG` output | Medium | NIST SP 800-115 §5 | safe | manual |  | medium | - | - |
| 52 | `ACL LOG` review | Read `ACL LOG` for historical denials, which shows whether the control plane is instrumented at all | Log entry count and content | Low | Redis docs - ACL | passive | manual |  | medium | - | - |
| 53 | Application-side credential handling | Review the application configuration for a blank or default `requirepass` and for a shared password across environments | Config artefact review | High | MITRE ATT&CK T1552.001 | passive | manual |  | medium | - | - |
| 54 | Detection: `AUTH` failure telemetry | Confirm whether failed `AUTH` bursts appear in `ACL LOG`, the Redis log, or the SIEM | Alert correlation during a bounded test | Medium | CIS Controls v8 Control 8 | safe | manual |  | medium | - | - |
| 55 | Detection: dangerous-command alerting | Verify whether `CONFIG SET`, `MODULE`, `REPLICAOF`, or `DEBUG` invocations by non-admin users raise an alert (checked by rule review, not by execution) | Rule inventory | High | MITRE ATT&CK T1562.001 | passive | manual |  | medium | - | - |
| 56 | Detection: keyspace-scan detection | Replay a slow bounded `SCAN` walk and confirm whether a scanning pattern is detected or baselined as normal | SOC alert or explicit no-alert | Medium | MITRE ATT&CK T1005 | safe | manual |  | medium | - | - |
| 57 | Detection: egress baseline on 6379 | Verify whether outbound 6379 from application or database segments is baselined, since replication abuse and exfiltration both use it | Flow record review | Medium | MITRE ATT&CK T1048 | passive | manual |  | medium | - | - |
| 58 | Detection: listener drift | Confirm a new or changed 6379 listener on a managed host generates a configuration-drift alert | Alert on an approved test change | Medium | CIS Controls v8 Control 4 | safe | manual |  | medium | - | - |

## Tool map

- `nmap -p6379 --script redis-info <target>` — issues `INFO` and reports version, role, and keyspace counts. Read-only; the primary safe fingerprint.
- `nmap -p6379 --script redis-brute <target>` — credential guessing. Only against the designated test instance with an approved credential list; never against production.
- `nmap -p6379,16379,26379 --script ssl-cert` — for TLS-enabled instances and cluster bus/sentinel discovery.
- `redis-cli -h <host> -p 6379 --no-auth-warning PING` — the single safest liveness probe.
- `redis-cli ... INFO server`, `INFO keyspace`, `DBSIZE`, `CLUSTER INFO` — read-only metadata.
- `redis-cli ... ACL WHOAMI` and `ACL LIST` — permission model review; redact password hashes from evidence.
- `redis-cli ... SCAN 0 COUNT 100` — bounded enumeration. Do **not** use `KEYS *` on a production instance; it blocks the single-threaded event loop.
- `redis-cli ... --scan --pattern '<agreed-prefix>*'` — scoped alternative when a prefix is agreed with the owner.
- `redis-cli ... CLIENT LIST` and `SLOWLOG GET 10` — bounded, but note both can contain sensitive arguments in the output.
- `redis-cli ... --tls --cacert <ca.pem> PING` — verify TLS posture on the same port.
- Explicitly do **not** run: `FLUSHALL`, `FLUSHDB`, `DEBUG SLEEP`/`DEBUG JMAP`/`DEBUG SEGFAULT`, `MODULE LOAD`, `CONFIG SET`, `REPLICAOF`, `SHUTDOWN`, `SAVE`, `SCRIPT LOAD`, `FUNCTION LOAD`, `EVAL`, or any write command.
- Host-side read-only review on authorised systems: `redis-cli CONFIG GET dir dbfilename appendonly maxmemory`, and `stat` on the RDB/AOF path.

## False-positive traps

- Any managed Redis (ElastiCache, MemoryDB, Azure Cache, Memorystore) answers `PING` while silently disabling or rewriting `INFO`, `CONFIG`, `COMMAND`, `ACL`, and `HELLO`. Reporting "unauthenticated Redis with CONFIG SET reachable" from a `PING` alone is a common false positive.
- A `+PONG` behind an authenticated proxy still requires TLS client certificates or IAM auth at the proxy layer; the network-level absence of `AUTH` does not mean the data is unauthenticated to callers.
- `-NOAUTH` proves authentication is *required*, not that the password is strong. Conversely, a `+PONG` may be a proxy health check that never touches the datastore.
- Port 6379 is frequently reused by non-Redis services in container platforms; confirm the RESP protocol reply shape (`+`, `-`, `:`, `$`, `*`) before recording a Redis finding.
- TLS on 6379 does not fail with an application error when probed in plaintext — a TLS alert on a plain `PING` must not be misread as "service down".
- Redis-compatible forks (KeyDB, Dragonfly, Garnet, Valkey) report version strings that will not match Redis CVE applicability; verify the exact engine before assigning a version-based severity.
- An IPv6-only `bind ::1` instance is unreachable over IPv4 and will look absent; a cluster bus on 16379 may be the only externally visible component.

## Reporting notes

- **Evidence to capture**: `INFO server` and `INFO keyspace` excerpts, the `AUTH`/`NOAUTH` reply verbatim, ACL user and key-pattern listings with hashes redacted, `CONFIG GET` output limited to security-relevant keys, the `bind`/`protected-mode`/`requirepass` state, and the sampled key-name patterns (never values).
- **Severity rationale**: an internet-reachable, unauthenticated instance with `+@all` on the default user is Critical — the realistic outcome is full dataset read plus persistence via RDB path abuse. An instance bound to localhost with `requirepass` set and `rename-command` applied is Info/Low even if the version is old. Reachability plus effective ACL grants drive the rating, not the version string.
- **Remediation framing**: enable ACLs with per-application users and least-privilege key patterns, set `protected-mode yes` and bind to a specific interface, disable or rename `CONFIG`, `DEBUG`, `MODULE`, and `REPLICAOF`, run as a non-login service account with a 0700 `dir`, require TLS on all paths, close the cluster bus and Sentinel to untrusted segments, restrict `unixsocketperm`, and forward `ACL LOG` plus slowlog to the SIEM.
