# 9200/tcp — Elasticsearch (HTTP/REST API)

## Scope and safety

- Elasticsearch is a document store plus a cluster control plane; the REST API mixes read, write, and cluster-mutating operations on the same port. Testing is confined to clusters named in scope, and destructive or state-changing endpoints are assessed from documentation, configuration, and role definitions rather than by calling them.
- Nothing is indexed, updated, deleted, or reindexed. `_delete_by_query`, `_update_by_query`, `_reindex`, `_bulk`, `_forcemerge`, `_close`, `_delete`, snapshot `_restore`, and `_cluster/settings` PUTs are **posture checks only** and are never executed.
- Document reads are limited to a `size: 0` search (hit count only) plus, with written owner approval, at most one sample document from a non-sensitive index to prove exposure. No bulk export, no scroll, no `_msearch` fan-out.
- Scripting is never executed: Painless inline/stored script availability is read from settings and cluster configuration, not proven by running a script.
- Pacing: ≤2 requests/second, `_cat` calls limited to the specific endpoint needed, search requests capped at 30 per cluster, and no wildcard index patterns that would scan the whole cluster.

## Fingerprint signals

- **Root response body**: `GET :9200/` returns JSON with `name` (node name), `cluster_name`, `cluster_uuid`, `version.number`, `version.build_flavor` (`default` vs `oss` — `oss` builds historically ship without X-Pack security), `version.build_hash`, `version.build_date`, `version.lucene_version`, and the `tagline`. The `tagline` field is the single most reliable Elasticsearch marker.
- **Version semantics**: the `7.x`/`8.x`/`9.x` major determines whether security is on by default (8.x enables `xpack.security` by default and enrols with TLS), which changes what 9200 exposes out of the box.
- **Authorization surface**: HTTP 401 with a `WWW-Authenticate: Basic` header means security is enabled; HTTP 200 with a document body on `/`, `/_cat/indices`, or `/_cluster/health` means anonymous access is granted; HTTP 403 means authentication succeeded but the role lacks the privilege. Recording which of 200/401/403 returned on which path *is* the access-control finding.
- **Headers**: `X-elastic-product: Elasticsearch` is a deliberate anti-spoofing header added in 7.14+; its absence on a JSON body that looks like Elasticsearch suggests a proxy, mock, or imposter. `X-elastic-product-origin` and `X-Found-Handling-Instance` indicate Elastic Cloud.
- **`_nodes/` and `_cluster/state`**: expose node roles, transport addresses, JVM, and plugin lists when anonymous access is granted.
- **False-fingerprint traps**: a reverse proxy or API gateway may answer with a cached or synthetic `/` response; Kibana on 5601 proxies many ES APIs and will answer `_cat` calls while hiding 9200; OpenSearch returns a near-identical body but reports `version.distribution: opensearch` and a different `tagline`; Solr and Meilisearch return different JSON entirely; and Elastic Cloud's proxy terminates TLS and can present 401 before traffic reaches the cluster regardless of internal auth.

## Scenario catalogue (50+)

| # | Scenario | Check | Signal | Severity | Source | Safety | Status | Reviewed | Gain | Tools | Rollback |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | Root endpoint identification | `GET /` once and capture the JSON envelope including `tagline` and `cluster_name` | Response body fields | Info | Elastic docs — cluster info API | safe | manual |  | medium | - | - |
| 2 | Version and build flavor | Record `version.number`, `build_flavor`, and `build_hash` to classify the deployment | Version triple | Info | Elastic docs — cluster info API | passive | manual |  | medium | - | - |
| 3 | `X-elastic-product` header check | Confirm the header is present to distinguish genuine Elasticsearch from an imposter or proxy | Header presence/absence | Info | Elastic docs — cluster info API | safe | manual |  | medium | - | - |
| 4 | Security-enabled determination | Compare the status code for `GET /` versus `GET /_cat/indices` (200 vs 401 vs 403) | Status-code matrix | Critical | Elastic docs — security overview | passive | manual |  | medium | - | - |
| 5 | Anonymous cluster health | Request `/_cluster/health` without credentials and record whether a JSON body is returned | Health JSON plus status code | High | Elastic docs — cluster health API | safe | manual |  | medium | - | - |
| 6 | Anonymous index enumeration | Request `/_cat/indices?v` and record whether the index list is disclosed | Index names and doc counts | High | Elastic docs — cat indices API | safe | manual |  | medium | - | - |
| 7 | Node inventory disclosure | Request `/_cat/nodes?v` for node names, roles, heap, and IPs | Node rows | Medium | Elastic docs — cat nodes API | safe | manual |  | medium | - | - |
| 8 | Shard topology disclosure | Request `/_cat/shards` for index-to-node placement and shard states | Shard rows | Medium | Elastic docs — cat shards API | safe | manual |  | medium | - | - |
| 9 | Cluster-level `_cat` sweep | Enumerate which `_cat` endpoints answer anonymously (`_cat/aliases`, `_cat/templates`, `_cat/plugins`) | Reachable endpoint list | Medium | Elastic docs — cat APIs | passive | manual |  | medium | - | - |
| 10 | Plugin inventory | Read `/_cat/plugins` or `/_nodes/plugins` for installed plugins and their versions | Plugin names/versions | Medium | Elastic docs — nodes info API | passive | manual |  | medium | - | - |
| 11 | Index-count and size aggregation | Sum index count and store size from `_cat/indices` without reading documents | Totals reported | Low | Elastic docs — cat indices API | safe | manual |  | medium | - | - |
| 12 | Field mapping exposure | Request `GET /<index>/_mapping` for one named index and inspect field names for PII schema | Field names and types | High | Elastic docs — get mapping API | safe | manual |  | medium | - | - |
| 13 | Mapping depth and dynamic templates | Read `_index_template` and confirm whether dynamic mapping is enabled (unbounded field growth) | Template body | Low | Elastic docs — index templates API | passive | manual |  | medium | - | - |
| 14 | Hit-count-only search | Issue `GET /<index>/_search` with `size: 0` and `track_total_hits` to prove query access without retrieving documents | `hits.total.value` | Medium | Elastic docs — search API | safe | manual |  | medium | - | - |
| 15 | Single-document proof read | With written approval, retrieve one pre-agreed non-sensitive document by ID and record only that it exists | Document ID and field names | High | Elastic docs — get API | safe | manual |  | medium | - | - |
| 16 | Index naming disclosure | Classify index names for tenant, application, environment, and customer identifiers | Name patterns | Medium | OWASP WSTG-INFO-05 | safe | manual |  | medium | - | - |
| 17 | Alias exposure | Read `_cat/aliases` for aliases that reveal write-target indices or legacy naming | Alias-to-index map | Info | Elastic docs — cat aliases API | state_changing | manual |  | medium | - | reversibility-and-cleanup.md |
| 18 | ILM policy exposure | Read `_ilm/policy` for retention and rollover configuration affecting data lifecycle | Policy JSON | Low | Elastic docs — ILM API | passive | manual |  | medium | - | - |
| 19 | Snapshot repository listing | Read `/_snapshot` (or `/_snapshot/_all`) for repository names and types | Repository list | High | Elastic docs — snapshot and restore | passive | manual |  | medium | - | - |
| 20 | Snapshot repository path disclosure | Inspect repository settings for `fs.location`, S3 bucket, or GCS path, revealing the storage trust boundary | Storage URL/path | High | Elastic docs — snapshot and restore | passive | manual |  | medium | - | - |
| 21 | Snapshot restore reachability (posture only) | Confirm from roles whether `POST /_snapshot/<repo>/<snap>/_restore` would be permitted; never executed | Role privilege evidence | Critical | Elastic docs — snapshot and restore | safe | manual |  | medium | - | - |
| 22 | Reindex availability (posture only) | Determine from role definitions whether `_reindex` is granted to externally reachable identities; never executed | Role privilege evidence | High | Elastic docs — reindex API | passive | manual |  | medium | - | - |
| 23 | Bulk write endpoint exposure (posture only) | Assess whether `_bulk`, `_doc`, and `_delete_by_query` are reachable anonymously; never issued | Privilege matrix | High | Elastic docs — document APIs | state_changing | manual |  | medium | - | reversibility-and-cleanup.md |
| 24 | Rollover abuse posture (posture only) | Review whether `_rollover` and alias manipulation are granted, which enables index-target redirection | Role/alias evidence | Medium | Elastic docs — rollover API | passive | manual |  | medium | - | - |
| 25 | Painless scripting enablement | Read `script.allowed_types` and `script.allowed_contexts` to establish whether `inline` scripts are permitted | Setting values | High | Elastic docs — scripting security | passive | manual |  | medium | - | - |
| 26 | Inline script execution | Not performed. Record availability only, since inline Painless is the primary injection surface in ES | Configuration evidence | High | Elastic docs — scripting security | safe | manual |  | medium | - | - |
| 27 | Stored script inventory | Read `GET _scripts/` for stored script IDs and languages | Script IDs | Medium | Elastic docs — stored scripts API | passive | manual |  | medium | - | - |
| 28 | Search-template injection surface | Inspect `_search/template` and `_render/template` availability, which accepts Mustache payloads | Endpoint reachability | Medium | Elastic docs — search templates | passive | manual |  | medium | - | - |
| 29 | Script fields and runtime fields | Determine whether `script_fields` and runtime fields are permitted by role (not executed) | Role/setting evidence | Medium | Elastic docs — scripting security | passive | manual |  | medium | - | - |
| 30 | Plaintext HTTP on 9200 | Confirm whether the API answers plain HTTP while TLS is expected | Protocol version on the wire | High | Elastic docs — TLS setup | safe | manual |  | medium | - | - |
| 31 | Certificate validity and chain | On TLS-enabled clusters, capture the leaf certificate and check CN/SAN, expiry, and CA trust | Certificate fields | Medium | NIST SP 800-52 Rev. 2 | safe | manual |  | medium | - | - |
| 32 | Alternate TLS port exposure | Enumerate 9243 and any proxy port for a second, possibly weaker, entry point | Reachable TLS endpoints | Medium | Elastic docs — TLS setup | passive | manual |  | medium | - | - |
| 33 | Transport port exposure | Check whether 9300 is reachable from untrusted segments | Port state | High | Elastic docs — transport TLS | passive | manual |  | medium | - | - |
| 34 | Transport TLS enforcement | Determine from configuration whether `xpack.security.transport.ssl.enabled` is set, since plaintext transport allows node impersonation | Config evidence | High | Elastic docs — transport TLS | passive | manual |  | medium | - | - |
| 35 | API key inventory | With authorised credentials, call `GET /_security/api_key` and record key count, names, and expiry (never the secret) | Key metadata only | High | Elastic docs — API keys | safe | manual |  | medium | - | - |
| 36 | API key scope breadth | Inspect a sampled key's role descriptors and `restriction` (source IP, role limits) | Key descriptor JSON | High | Elastic docs — API keys | passive | manual |  | medium | - | - |
| 37 | Role model review | Read `GET /_security/role` for custom roles with `*` index patterns or cluster `all` | Role definitions | High | Elastic docs — role management | passive | manual |  | medium | - | - |
| 38 | Role mapping review | Read `GET /_security/role_mapping` for mappings to `superuser` or broad groups | Mapping rules | High | Elastic docs — role mapping | passive | manual |  | medium | - | - |
| 39 | Native user enumeration | Read `GET /_security/user` (authorised) for user list and assigned roles, redacting hashes | User/role matrix | Medium | Elastic docs — user management | passive | manual |  | medium | - | - |
| 40 | Anonymous role configuration | Confirm in `elasticsearch.yml` whether the `anonymous` service account has a role assigned | Config evidence | Critical | Elastic docs — anonymous access | safe | manual |  | medium | - | - |
| 41 | Default superuser state | Determine whether the built-in `elastic` account still uses an unrotated bootstrap password | Credential-management evidence | Critical | Elastic docs — built-in users | passive | manual |  | medium | - | - |
| 42 | Service account exposure | Check `kibana_system`, `logstash_system`, `beats_system` for reused or stored credentials | Config artefact review | High | Elastic docs — built-in users | passive | manual |  | medium | - | - |
| 43 | Security disabled by configuration | Confirm `xpack.security.enabled` state from `elasticsearch.yml` or from the absence of 401 responses | Config/response evidence | Critical | Elastic docs — security settings | safe | manual |  | medium | - | - |
| 44 | Enrollment token exposure | Check whether an enrollment token or `elastic` password is stored in world-readable files or shell history | Artefact review | High | Elastic docs — enrollment token | passive | manual |  | medium | - | - |
| 45 | Node stats disclosure | Request `/_nodes/stats` anonymously if permitted and record what operational data is exposed | Stats JSON keys | Medium | Elastic docs — nodes stats API | safe | manual |  | medium | - | - |
| 46 | Node settings path disclosure | Request `/_nodes/settings` for `path.data`, `path.logs`, and JVM arguments | Path strings | Medium | Elastic docs — nodes info API | safe | manual |  | medium | - | - |
| 47 | Cluster settings disclosure | Read `GET /_cluster/settings?include_defaults=true` for watermark, allocation, and security settings | Settings JSON | Medium | Elastic docs — cluster settings API | passive | manual |  | medium | - | - |
| 48 | Disk watermark and shard allocation | Record watermark thresholds that an attacker could exploit to block writes (a destructive availability path) | Watermark values | Low | Elastic docs — disk-based shard allocation | passive | manual |  | medium | - | - |
| 49 | Discovery and seed host disclosure | Read `discovery.seed_hosts` and `cluster.initial_master_nodes` from node settings | Host list | Low | Elastic docs — discovery settings | passive | manual |  | medium | - | - |
| 50 | CORS posture | Check `http.cors.enabled` and `http.cors.allow-origin` for a wildcard that enables browser-based cross-origin access | CORS headers on a preflight | Medium | Elastic docs — HTTP settings | passive | manual |  | medium | - | - |
| 51 | Proxy authentication header trust | Determine whether a fronting proxy injects identity headers that the cluster blindly trusts | Proxy config plus a header test | High | Elastic docs — proxy authentication | passive | manual |  | medium | - | - |
| 52 | Reverse proxy stripping auth | Test whether the proxy enforces auth on every path or only on `/`, leaving `_cat` and `_search` open | Per-path status matrix | Critical | OWASP WSTG-ATHZ-02 | safe | manual |  | medium | - | - |
| 53 | Kibana anonymous path | Enumerate 5601 for anonymous Kibana access that reaches the cluster with the Kibana service account's privileges | Kibana access without login | High | Elastic docs — Kibana security | passive | manual |  | medium | - | - |
| 54 | Multi-tenant index leakage | Compare an anonymous or low-privilege identity's visible indices against the documented tenant boundary | Visible index set | Critical | Elastic docs — document-level security | passive | manual |  | medium | - | - |
| 55 | Audit logging state | Confirm `xpack.security.audit.enabled` and the audit output type in configuration | Config evidence | High | Elastic docs — audit logging | safe | manual |  | medium | - | - |
| 56 | Slowlog and deprecation log absence | Check whether search slowlog, indexing slowlog, and deprecation logs are configured for a reviewable trail | Settings review | Low | Elastic docs — slow log | passive | manual |  | medium | - | - |
| 57 | Log retention and access | Confirm the cluster log path permissions and retention to establish who can read or alter the audit trail | Filesystem/log config | Medium | NIST SP 800-92 | safe | manual |  | medium | - | - |
| 58 | Detection: anonymous `_cat` bursts | Replay a bounded `_cat` enumeration and verify whether the SIEM alerts on unauthenticated enumeration patterns | Alert correlation | Medium | MITRE ATT&CK T1087 | safe | manual |  | medium | - | - |
| 59 | Detection: snapshot and reindex API calls | Verify by rule review whether `_snapshot` and `_reindex` invocations are alerted as high-risk control-plane operations | Rule inventory | High | MITRE ATT&CK T1530 | passive | manual |  | medium | - | - |
| 60 | Detection: user and role creation events | Confirm that `_security/user` and `_security/role` write events are audited and forwarded | Audit record presence | High | MITRE ATT&CK T1136 | state_changing | manual |  | medium | - | reversibility-and-cleanup.md |
| 61 | Detection: plaintext and downgraded TLS use | Verify whether the SIEM alerts when a client reaches 9200 without TLS or after a certificate-validation exception | Alert rule inventory plus a single observed probe | Medium | NIST SP 800-92 | passive | manual |  | medium | - | - |
| 62 | Detection: bulk-read search patterns | Confirm whether high-volume `_search`/`_msearch`/scroll traffic is baselined, since scroll abuse is the primary bulk-extraction path | Baseline versus alert threshold | Medium | MITRE ATT&CK T1005 | safe | manual |  | medium | - | - |

## Tool map

- `nmap -p9200,9243 --script http-title,http-headers,ssl-cert <target>` — identifies the ES HTTP front end and captures TLS details. No dedicated NSE Elasticsearch script exists in the official set, so `http-title`/`http-headers` plus a single `curl` is the reliable path.
- `curl -s -i http://<host>:9200/` — the canonical one-shot fingerprint; capture the status line, `X-elastic-product`, and body.
- `curl -s -i http://<host>:9200/_cluster/health?pretty` — read-only, and the cleanest anonymous-access test.
- `curl -s 'http://<host>:9200/_cat/indices?v&h=index,docs.count,store.size'` — column-limited enumeration to avoid dumping full stats.
- `curl -s -XGET 'http://<host>:9200/<index>/_search?pretty' -H 'Content-Type: application/json' -d '{"size":0,"track_total_hits":true}'` — hit count only, no document bodies.
- `curl -s 'http://<host>:9200/<index>/_mapping?pretty'` — schema disclosure test for one named index.
- `curl -s 'http://<host>:9200/_nodes/settings?filter_path=**.path,**.xpack.security*'` — path-filtered to avoid an unbounded settings dump.
- `curl -s -u <user> 'https://<host>:9200/_security/role?pretty'` and `/_security/api_key` — authorised privilege review; never print key secrets.
- `curl -sk --tlsv1.2 https://<host>:9200/` — TLS posture probe; do not use `-k` as a validation result, only as a capture convenience.
- Explicitly do **not** run: `_reindex`, `_update_by_query`, `_delete_by_query`, `_bulk`, `_forcemerge`, `_close`, `DELETE /<index>`, `POST /_snapshot/.../_restore`, `PUT /_cluster/settings`, `PUT /_security/*`, or any `_scripts` PUT.
- Kibana-side read-only check: `curl -s http://<host>:5601/api/status` for version and auth posture.

## False-positive traps

- Kibana, Elastic Cloud's proxy, and API gateways answer ES-shaped JSON or proxy `_cat` calls, so a 9200 finding may belong to a gateway whose real backend is properly authenticated.
- OpenSearch returns a body nearly identical to Elasticsearch; check `version.distribution` and `tagline` before applying Elastic-specific guidance or version-based severity.
- A 401 from a fronting proxy does not prove the cluster enforces authentication internally — the transport port 9300 or an internal service may still be open.
- `_cat/indices` returning 200 on an empty cluster proves reachability, not data exposure; pair the finding with the actual index count and sampled classification.
- Version-only findings on an old build are frequently overstated: many 7.x clusters run with `xpack.security.enabled: true` under a paid licence and are correctly configured despite the version.
- `build_flavor: oss` does not automatically mean unauthenticated — OSS builds had no X-Pack security, but they may still sit behind a proxy that authenticates.
- Cloud-managed Elasticsearch (Elastic Cloud, AWS OpenSearch Service) terminates TLS at the provider edge; the certificate identity belongs to the provider, not the tenant, and is not a misconfiguration.

## Reporting notes

- **Evidence to capture**: the `/` response body, the 200/401/403 matrix per tested path, the list of anonymously reachable endpoints, index names with doc counts (redacted where they contain tenant identifiers), and version plus build flavour. Store the raw HTTP status lines as the primary artefact.
- **Severity rationale**: anonymous `_search` against production data indexes is Critical, because a single request returns bulk business records. Anonymous `_cluster/health` alone is Low. Availability of `_snapshot/_restore` or `_reindex` to an external identity is Critical even if unused, because it enables data destruction or redirection. Security enabled with a weak bootstrap password is High, not Critical, only if the cluster is not externally reachable.
- **Remediation framing**: enable `xpack.security` with TLS on both HTTP and transport layers, remove the `anonymous` role, enforce per-tenant index patterns with document-level security, rotate the built-in `elastic` and service-account credentials, scope API keys with source-IP restrictions and expiry, disable inline scripting where runtime fields suffice, restrict `_snapshot` repositories to least-privilege service identities, and enable the audit log with SIEM forwarding.
