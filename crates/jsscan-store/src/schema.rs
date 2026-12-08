//! The schema text, copied verbatim from `internal/platform/store_migrate.go`.
//!
//! Verbatim matters: SQLite stores the original `CREATE` statement text in
//! `sqlite_master.sql`, including inline comments and line breaks. A cosmetic
//! reformat would make `sqlite3 .schema` differ between a Go-created store and a
//! Rust-created one, which is the Phase 1 gate. So the whitespace, the comment
//! lines and the ordering are all load-bearing.

/// The `CREATE TABLE` / `CREATE INDEX` block, executed as one batch on every open.
pub const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS scans (
  id TEXT PRIMARY KEY,
  domain TEXT NOT NULL,
  status TEXT NOT NULL,
  created_at TEXT NOT NULL,
  finished_at TEXT,
  options_json TEXT NOT NULL,
  warnings_json TEXT NOT NULL DEFAULT '[]',
  error TEXT NOT NULL DEFAULT '',
  enum_json TEXT NOT NULL DEFAULT '',
  live_json TEXT NOT NULL DEFAULT '',
  crawl_json TEXT NOT NULL DEFAULT '',
  progress_json TEXT NOT NULL DEFAULT '',
  stopped_stage TEXT NOT NULL DEFAULT '',
  nuclei_json TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS scan_names (
  scan_id TEXT NOT NULL,
  name TEXT NOT NULL,
  sources_json TEXT NOT NULL,
  PRIMARY KEY (scan_id, name)
);
CREATE TABLE IF NOT EXISTS scan_hosts (
  scan_id TEXT NOT NULL,
  host TEXT NOT NULL,
  status TEXT NOT NULL,
  ips_json TEXT NOT NULL DEFAULT '[]',
  code INTEGER NOT NULL DEFAULT 0,
  location TEXT NOT NULL DEFAULT '',
  tls_valid INTEGER, -- null / 0 / 1
  tls_info_json TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  elapsed_ms INTEGER NOT NULL DEFAULT 0,
  cname TEXT NOT NULL DEFAULT '',
  response_hash TEXT NOT NULL DEFAULT '',
  content_length INTEGER NOT NULL DEFAULT 0,
  ech_adserved INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (scan_id, host)
);
CREATE TABLE IF NOT EXISTS scan_exclusions (
  scan_id TEXT NOT NULL,
  host TEXT NOT NULL,
  PRIMARY KEY (scan_id, host)
);
CREATE TABLE IF NOT EXISTS scan_url_exclusions (
  scan_id TEXT NOT NULL,
  pattern TEXT NOT NULL,
  PRIMARY KEY (scan_id, pattern)
);
CREATE TABLE IF NOT EXISTS scan_urls (
  scan_id TEXT NOT NULL,
  host TEXT NOT NULL,
  url TEXT NOT NULL,
  status_code INTEGER NOT NULL DEFAULT 0,
  content_type TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT '',
  method TEXT NOT NULL DEFAULT '',
  candidate_type TEXT NOT NULL DEFAULT '',
  unverified INTEGER NOT NULL DEFAULT 0,
  body_hash TEXT NOT NULL DEFAULT '',
  parent_url TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (scan_id, host, url, kind)
);
CREATE TABLE IF NOT EXISTS scan_params (
  scan_id TEXT NOT NULL,
  host TEXT NOT NULL,
  param_name TEXT NOT NULL,
  source_url TEXT NOT NULL DEFAULT '',
  param_type TEXT NOT NULL DEFAULT '',
  http_method TEXT NOT NULL DEFAULT '',
  endpoint TEXT NOT NULL DEFAULT '',
  body_shape TEXT NOT NULL DEFAULT '',
  content_type TEXT NOT NULL DEFAULT '',
  bound INTEGER NOT NULL DEFAULT 0,
  value_kind TEXT NOT NULL DEFAULT '',
  occurrences INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY (scan_id, host, param_name, source_url, endpoint)
);
CREATE TABLE IF NOT EXISTS scan_secrets (
  scan_id TEXT NOT NULL,
  type TEXT NOT NULL,
  value TEXT NOT NULL,
  context TEXT NOT NULL DEFAULT '',
  source_url TEXT NOT NULL DEFAULT '',
  line_number INTEGER NOT NULL DEFAULT 0,
  severity TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  entropy REAL NOT NULL DEFAULT 0,
  confidence TEXT NOT NULL DEFAULT '',
  note TEXT NOT NULL DEFAULT '',
  occurrences INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY (scan_id, type, value)
);
CREATE TABLE IF NOT EXISTS scan_nuclei (
  scan_id TEXT NOT NULL,
  template_id TEXT NOT NULL,
  template TEXT NOT NULL DEFAULT '',
  type TEXT NOT NULL DEFAULT '',
  host TEXT NOT NULL,
  matched_at TEXT NOT NULL DEFAULT '',
  matcher_name TEXT NOT NULL DEFAULT '',
  extractor_results_json TEXT NOT NULL DEFAULT '{}',
  ip TEXT NOT NULL DEFAULT '',
  timestamp TEXT NOT NULL DEFAULT '',
  curl_command TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT '',
  tags_json TEXT NOT NULL DEFAULT '[]',
  reference_json TEXT NOT NULL DEFAULT '[]',
  description TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (scan_id, template_id, host, matched_at)
);
CREATE TABLE IF NOT EXISTS scan_authdiff (
  scan_id TEXT NOT NULL,
  host TEXT NOT NULL,
  url TEXT NOT NULL,
  method TEXT NOT NULL DEFAULT 'GET',
  auth_status INTEGER NOT NULL DEFAULT 0,
  unauth_status INTEGER NOT NULL DEFAULT 0,
  verdict TEXT NOT NULL DEFAULT '',
  note TEXT NOT NULL DEFAULT '',
  second_id TEXT NOT NULL DEFAULT 'unauthenticated',
  PRIMARY KEY (scan_id, host, method, url)
);
CREATE TABLE IF NOT EXISTS scan_findings (
  scan_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT '',
  score INTEGER NOT NULL DEFAULT 0,
  host TEXT NOT NULL DEFAULT '',
  url TEXT NOT NULL DEFAULT '',
  param TEXT NOT NULL DEFAULT '',
  evidence TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (scan_id, kind, host, url, param, evidence)
);
-- Independent evidence collected without crawling the target: OpenAPI/Swagger
-- documents and operations, Wayback historical URLs, optional host/page lists.
-- detail carries raw document/operation JSON verbatim; verified is NULL until
-- the explicit gated verifier runs (0 = checked and absent, 1 = present).
CREATE TABLE IF NOT EXISTS scan_evidence (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id TEXT NOT NULL,
  source TEXT NOT NULL,
  host TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL,
  url TEXT NOT NULL DEFAULT '',
  path TEXT NOT NULL DEFAULT '',
  method TEXT NOT NULL DEFAULT '',
  status_code INTEGER NOT NULL DEFAULT 0,
  title TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  verified INTEGER,
  verify_status INTEGER NOT NULL DEFAULT 0,
  note TEXT NOT NULL DEFAULT '',
  fetched_at TEXT NOT NULL,
  UNIQUE(scan_id, source, host, kind, path, method, url)
);
CREATE INDEX IF NOT EXISTS idx_scan_urls_host_url ON scan_urls(scan_id, host, url);
CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scan_secrets_scan_id ON scan_secrets(scan_id);
CREATE INDEX IF NOT EXISTS idx_scan_nuclei_scan_id ON scan_nuclei(scan_id);
CREATE INDEX IF NOT EXISTS idx_scan_params_scan_id ON scan_params(scan_id);
CREATE INDEX IF NOT EXISTS idx_scan_findings_scan_id ON scan_findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_scan_evidence_scan ON scan_evidence(scan_id, source, host, kind);
CREATE INDEX IF NOT EXISTS idx_scan_evidence_unverified ON scan_evidence(scan_id, verified);
-- Discovered authorisation records (bug-bounty / VDP programmes), one per
-- domain: the full discovery record verbatim plus its verdict. Domains are
-- global keys, not scan children — a lookup outlives any single scan.
CREATE TABLE IF NOT EXISTS vdp_records (
  domain TEXT PRIMARY KEY,
  fetched_at TEXT NOT NULL,
  verdict TEXT NOT NULL DEFAULT '',
  record_json TEXT NOT NULL
);
-- Harness (Pi) activity log: the extension POSTs prompts, tool calls, gate
-- blocks and policy/arm events so the dashboard can show what the agent
-- session is doing. Bounded by InsertAgentEvent's prune; ids order the log.
CREATE TABLE IF NOT EXISTS agent_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  session_id TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL,
  msg TEXT NOT NULL DEFAULT '',
  data_json TEXT NOT NULL DEFAULT '{}'
);
-- URL scope predicates join scan_urls to hosts and exclusions with lower() on both
-- sides; without these expression indexes every URL row re-scanned the scan's whole
-- host table (summarizeURLs on a 45k-URL scan: 12s+ — and the scheduler used to call
-- it once a minute for every terminal scan). See TestMigrateCreatesScopePredicateIndexes.
CREATE INDEX IF NOT EXISTS idx_scan_hosts_scan_lowerhost ON scan_hosts(scan_id, lower(host));
CREATE INDEX IF NOT EXISTS idx_scan_exclusions_scan_lowerhost ON scan_exclusions(scan_id, lower(host));
-- The URL aggregates and the URI-page kind filters compare lower(u.kind), which
-- a plain (scan_id, host, url) index cannot seek: the scan-open summary and the
-- route-endpoint count both end up scanning every URL row of the scan. The
-- expression index also carries url, so COUNT(DISTINCT url) over route rows is
-- answered from the index alone. See TestMigrateCreatesURLLowerKindIndex.
CREATE INDEX IF NOT EXISTS idx_scan_urls_scan_lowerkind_url ON scan_urls(scan_id, lower(kind), url);
-- Network VAPT: a LAN discovery run and its devices. These are run-scoped, not
-- scan-scoped — they carry no scan_id on purpose, so DeleteScan's cascade and
-- its schema-derived pin stay exactly as they were (§3.110/§3.111).
CREATE TABLE IF NOT EXISTS net_runs (
  id TEXT PRIMARY KEY,
  cidr TEXT NOT NULL,
  iface TEXT NOT NULL,
  engine TEXT NOT NULL DEFAULT 'netprobe',
  profile TEXT NOT NULL DEFAULT 'probe',
  routed INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'queued',
  error TEXT NOT NULL DEFAULT '',
  host_count INTEGER NOT NULL DEFAULT 0,
  packets_sent INTEGER NOT NULL DEFAULT 0,
  duration_ms INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  finished_at TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS net_hosts (
  run_id TEXT NOT NULL,
  ip TEXT NOT NULL,
  mac TEXT NOT NULL DEFAULT '',
  vendor TEXT NOT NULL DEFAULT '',
  hostnames TEXT NOT NULL DEFAULT '',
  os_hint TEXT NOT NULL DEFAULT '',
  ttl INTEGER NOT NULL DEFAULT 0,
  sources TEXT NOT NULL DEFAULT '',
  -- Facts the device published about itself: DHCP vendor class/client id,
  -- mDNS TXT, SSDP manufacturer/model/friendlyName. Comma-separated.
  identity TEXT NOT NULL DEFAULT '',
  excluded INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (run_id, ip)
);
CREATE TABLE IF NOT EXISTS net_ports (
  run_id TEXT NOT NULL,
  ip TEXT NOT NULL,
  port INTEGER NOT NULL,
  proto TEXT NOT NULL DEFAULT 'tcp',
  state TEXT NOT NULL DEFAULT 'open',
  service TEXT NOT NULL DEFAULT '',
  product TEXT NOT NULL DEFAULT '',
  version TEXT NOT NULL DEFAULT '',
  extrainfo TEXT NOT NULL DEFAULT '',
  cpe TEXT NOT NULL DEFAULT '',
  tunnel TEXT NOT NULL DEFAULT '',
  method TEXT NOT NULL DEFAULT '',
  tls_subject TEXT NOT NULL DEFAULT '',
  tls_issuer TEXT NOT NULL DEFAULT '',
  tls_not_after TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (run_id, ip, port, proto)
);
CREATE INDEX IF NOT EXISTS idx_net_hosts_run ON net_hosts(run_id);
CREATE INDEX IF NOT EXISTS idx_net_runs_created ON net_runs(created_at DESC);

-- VAPT engagement: the long-lived object that owns the scope, the linked discovery
-- and deep-scan runs, the hypotheses and the assistant's token budget.
CREATE TABLE IF NOT EXISTS engagements (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  cidr TEXT NOT NULL DEFAULT '',
  iface TEXT NOT NULL DEFAULT '',
  authorization TEXT NOT NULL DEFAULT '',
  scope_json TEXT NOT NULL DEFAULT '',
  token_budget INTEGER NOT NULL DEFAULT 20000,
  tokens_used INTEGER NOT NULL DEFAULT 0,
  cache_hits INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'open',
  created_at TEXT NOT NULL,
  knowledge_version TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS engagement_hypotheses (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  host TEXT NOT NULL,
  claim TEXT NOT NULL,
  rationale TEXT NOT NULL,
  confidence TEXT NOT NULL DEFAULT 'medium',
  severity TEXT NOT NULL DEFAULT 'info',
  status TEXT NOT NULL DEFAULT 'proposed',
  fingerprint TEXT NOT NULL,
  check_action TEXT NOT NULL DEFAULT '',
  port INTEGER NOT NULL DEFAULT 0,
  proto TEXT NOT NULL DEFAULT 'tcp',
  service TEXT NOT NULL DEFAULT '',
  check_id TEXT NOT NULL DEFAULT '',
  check_class TEXT NOT NULL DEFAULT 'safe',
  check_status TEXT NOT NULL DEFAULT 'none',
  check_result TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (engagement_id, host, fingerprint)
);
CREATE TABLE IF NOT EXISTS engagement_checks (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  hypothesis_id TEXT NOT NULL,
  host TEXT NOT NULL,
  action TEXT NOT NULL,
  class TEXT NOT NULL DEFAULT 'safe',
  status TEXT NOT NULL DEFAULT 'done',
  command TEXT NOT NULL DEFAULT '',
  output TEXT NOT NULL DEFAULT '',
  parsed TEXT NOT NULL DEFAULT '',
  error TEXT NOT NULL DEFAULT '',
  started_at TEXT NOT NULL,
  finished_at TEXT NOT NULL,
  actor TEXT NOT NULL DEFAULT '',
  authorization TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_engagement_checks
  ON engagement_checks(engagement_id, started_at DESC);
CREATE TABLE IF NOT EXISTS engagement_audit_events (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  actor TEXT NOT NULL DEFAULT '',
  detail_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_engagement_audit
  ON engagement_audit_events(engagement_id, created_at);
CREATE TRIGGER IF NOT EXISTS engagement_checks_append_only
  BEFORE UPDATE ON engagement_checks
  BEGIN SELECT RAISE(ABORT, 'engagement_checks is append-only'); END;
CREATE TRIGGER IF NOT EXISTS engagement_checks_no_delete
  BEFORE DELETE ON engagement_checks
  BEGIN SELECT RAISE(ABORT, 'engagement_checks is append-only'); END;
CREATE TRIGGER IF NOT EXISTS engagement_audit_events_append_only
  BEFORE UPDATE ON engagement_audit_events
  BEGIN SELECT RAISE(ABORT, 'engagement_audit_events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS engagement_audit_events_no_delete
  BEFORE DELETE ON engagement_audit_events
  BEGIN SELECT RAISE(ABORT, 'engagement_audit_events is append-only'); END;
CREATE TABLE IF NOT EXISTS engagement_findings (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  hypothesis_id TEXT NOT NULL,
  host TEXT NOT NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'info',
  status TEXT NOT NULL DEFAULT 'open',
  kind TEXT NOT NULL DEFAULT 'finding',
  port INTEGER NOT NULL DEFAULT 0,
  proto TEXT NOT NULL DEFAULT 'tcp',
  service TEXT NOT NULL DEFAULT '',
  check_id TEXT NOT NULL DEFAULT '',
  confidence TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL DEFAULT '',
  evidence TEXT NOT NULL DEFAULT '',
  remediation TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (engagement_id, hypothesis_id)
);
CREATE INDEX IF NOT EXISTS idx_engagement_findings
  ON engagement_findings(engagement_id, severity);
CREATE INDEX IF NOT EXISTS idx_engagement_hypotheses
  ON engagement_hypotheses(engagement_id, host);
CREATE TABLE IF NOT EXISTS engagement_assistant_runs (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  model TEXT NOT NULL DEFAULT 'rules',
  input_tokens INTEGER NOT NULL DEFAULT 0,
  output_tokens INTEGER NOT NULL DEFAULT 0,
  cache_hits INTEGER NOT NULL DEFAULT 0,
  escalations INTEGER NOT NULL DEFAULT 0,
  note TEXT NOT NULL DEFAULT '',
  purpose TEXT NOT NULL DEFAULT 'analyze',
  context_tokens INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_engagement_assistant_runs
  ON engagement_assistant_runs(engagement_id, created_at DESC);
-- The context compiler's cache: a service fingerprint maps to a rule-derived
-- hypothesis template. A hit costs zero tokens and is reused across hosts/runs.
CREATE TABLE IF NOT EXISTS hypothesis_cache (
  fingerprint TEXT PRIMARY KEY,
  claim TEXT NOT NULL,
  rationale TEXT NOT NULL,
  confidence TEXT NOT NULL,
  severity TEXT NOT NULL,
  check_action TEXT NOT NULL,
  check_id TEXT NOT NULL DEFAULT '',
  check_class TEXT NOT NULL DEFAULT 'safe',
  hits INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
"#;

/// `ALTER TABLE ... ADD COLUMN` statements applied after `SCHEMA`.
///
/// Every one of these is allowed to fail with "duplicate column name": the
/// columns are also in the `CREATE` block, so on a fresh database each statement
/// is a no-op that errors. That is the design, not an oversight — see the
/// comment in the Go original.
pub const ADDED_COLUMNS: &[&str] = &[
    r#"ALTER TABLE engagements ADD COLUMN knowledge_version TEXT NOT NULL DEFAULT ''"#,
    // The normalized scope spec ({"cidrs":[],"hosts":[],"excluded":[]}). Empty
    // means "the engagement CIDR", so an old store needs no backfill.
    r#"ALTER TABLE engagements ADD COLUMN scope_json TEXT NOT NULL DEFAULT ''"#,
    // Who authorised a check and the authorization text in force when it ran.
    r#"ALTER TABLE engagement_checks ADD COLUMN actor TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE engagement_checks ADD COLUMN authorization TEXT NOT NULL DEFAULT ''"#,
    // The scans table grew these after the first stores were written.
    r#"ALTER TABLE scans ADD COLUMN crawl_json TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE scans ADD COLUMN progress_json TEXT NOT NULL DEFAULT ''"#,
    // progress_at is when progress_json was last written. A running scan whose
    // snapshot stops moving is stalled; the dashboard renders "no progress for
    // Nm" instead of a live bar for a wedged crawl (changelog §3.69).
    r#"ALTER TABLE scans ADD COLUMN progress_at TEXT NOT NULL DEFAULT ''"#,
    // crawl_frontier_json is the pending crawl queue captured when a run stops.
    // Resume restores it, so the discovered-but-unfetched work continues instead
    // of the stage restarting from the host seeds (changelog §3.70).
    r#"ALTER TABLE scans ADD COLUMN crawl_frontier_json TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE scans ADD COLUMN stopped_stage TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE scans ADD COLUMN nuclei_json TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE scans ADD COLUMN scheduled_at TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE scan_hosts ADD COLUMN tls_info_json TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE scan_hosts ADD COLUMN cname TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE scan_hosts ADD COLUMN response_hash TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE scan_hosts ADD COLUMN content_length INTEGER NOT NULL DEFAULT 0"#,
    r#"ALTER TABLE scan_hosts ADD COLUMN tech_hints_json TEXT NOT NULL DEFAULT '[]'"#,
    r#"ALTER TABLE scan_hosts ADD COLUMN takeover_provider TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE scan_hosts ADD COLUMN takeover_vulnerable INTEGER NOT NULL DEFAULT 0"#,
    r#"ALTER TABLE scan_hosts ADD COLUMN takeover_claimable INTEGER NOT NULL DEFAULT 0"#,
    r#"ALTER TABLE scan_hosts ADD COLUMN dns_records_json TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE scan_hosts ADD COLUMN open_ports_json TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE scan_urls ADD COLUMN body_hash TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE scan_urls ADD COLUMN parent_url TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE scan_urls ADD COLUMN ws_status TEXT NOT NULL DEFAULT ''"#,
    // The source column held two vocabularies: how a URL was discovered
    // (seed, script, link, sitemap, config-probe) and the file a route
    // candidate was found in (a URL). Split them, so a column holds one
    // kind of thing. Existing rows are copied on the mount below.
    r#"ALTER TABLE scan_urls ADD COLUMN discovered_from TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE scan_urls ADD COLUMN found_in TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE scan_secrets ADD COLUMN entropy REAL NOT NULL DEFAULT 0"#,
    r#"ALTER TABLE scan_secrets ADD COLUMN confidence TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE scan_secrets ADD COLUMN verified INTEGER"#,
    r#"ALTER TABLE scan_secrets ADD COLUMN note TEXT NOT NULL DEFAULT ''"#,
    // Triage enrichment (2026-10, roadmap phases 1–3): the AST call-site role of
    // each value, its dotted config path, webpack module id, offline token
    // metadata (JWT claims / AWS account id) and the two-tier policy verdict,
    // plus a cross-chunk module export index for the correlate pass.
    r#"ALTER TABLE scan_secrets ADD COLUMN ast_sink_type TEXT NOT NULL DEFAULT 'BARE_LITERAL'"#,
    r#"ALTER TABLE scan_secrets ADD COLUMN enclosing_symbol_path TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE scan_secrets ADD COLUMN webpack_module_id TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE scan_secrets ADD COLUMN token_meta_json TEXT NOT NULL DEFAULT '{}'"#,
    r#"ALTER TABLE scan_secrets ADD COLUMN policy_status TEXT NOT NULL DEFAULT 'UNCLASSIFIED'"#,
    // The reason behind a verification verdict. A false verdict means "the
    // check did not confirm it" — which is either the provider refusing it or
    // the probe failing — and the difference decides whether the row belongs
    // in a report as a dead key or an unanswered question.
    r#"ALTER TABLE scan_secrets ADD COLUMN verify_detail TEXT NOT NULL DEFAULT ''"#,
    // Cross-domain repeat count for the unnamed entropy family: how many
    // distinct scans hold the same value. Typed detectors stay 0; the Secrets
    // tab sorts repeats last. The stored value is never modified.
    r#"ALTER TABLE scan_secrets ADD COLUMN domain_count INTEGER NOT NULL DEFAULT 0"#,
    // Opt-in LLM judge verdict + reason (2026-12-07). A proposal, never a
    // confirmation; empty means never judged.
    r#"ALTER TABLE scan_secrets ADD COLUMN judge_verdict TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE scan_secrets ADD COLUMN judge_reason TEXT NOT NULL DEFAULT ''"#,
    // Which identity the differential replay compared the primary against. A
    // role-versus-role replay is an IDOR test; an unauthenticated one is a
    // broken-access-control test, and a reader cannot tell them apart without
    // this column.
    r#"ALTER TABLE scan_authdiff ADD COLUMN second_id TEXT NOT NULL DEFAULT 'unauthenticated'"#,
    r#"ALTER TABLE scan_params ADD COLUMN http_method TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE scan_params ADD COLUMN endpoint TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE scan_params ADD COLUMN body_shape TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE scan_params ADD COLUMN content_type TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE scan_params ADD COLUMN bound INTEGER NOT NULL DEFAULT 0"#,
    r#"ALTER TABLE scan_params ADD COLUMN value_kind TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE scan_params ADD COLUMN occurrences INTEGER NOT NULL DEFAULT 1"#,
    r#"ALTER TABLE scan_hosts ADD COLUMN ech_adserved INTEGER NOT NULL DEFAULT 0"#,
    // net_runs gained routed when routed SYN mode landed; older stores need the
    // column before the first routed run is recorded.
    r#"ALTER TABLE net_runs ADD COLUMN routed INTEGER NOT NULL DEFAULT 0"#,
    // duration_ms is the helper's own runtime, not created_at→finished_at: the
    // difference between the two is queue time and Go-side reverse DNS.
    r#"ALTER TABLE net_runs ADD COLUMN duration_ms INTEGER NOT NULL DEFAULT 0"#,
    // The engine that produced the run (built-in netprobe, nmap or rustscan).
    // Existing rows are the built-in probe by definition.
    r#"ALTER TABLE net_runs ADD COLUMN engine TEXT NOT NULL DEFAULT 'netprobe'"#,
    // probe (service ports) or full (all TCP ports). Older rows used the service set.
    r#"ALTER TABLE net_runs ADD COLUMN profile TEXT NOT NULL DEFAULT 'probe'"#,
    // net_ports gained a service label when the nmap -sV pass landed.
    r#"ALTER TABLE net_ports ADD COLUMN service TEXT NOT NULL DEFAULT ''"#,
    // The port model is protocol-aware: TCP and UDP on the same number are
    // different endpoints. Older rows were all TCP.
    r#"ALTER TABLE net_ports ADD COLUMN proto TEXT NOT NULL DEFAULT 'tcp'"#,
    // Structured service metadata from nmap XML: product, version, extra info,
    // CPE identifiers, tunnel and probe method. Kept beside the display label.
    r#"ALTER TABLE net_ports ADD COLUMN product TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE net_ports ADD COLUMN version TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE net_ports ADD COLUMN extrainfo TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE net_ports ADD COLUMN cpe TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE net_ports ADD COLUMN tunnel TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE net_ports ADD COLUMN method TEXT NOT NULL DEFAULT ''"#,
    // net_hosts gained an operator scope flag when recon-first VAPT landed.
    r#"ALTER TABLE net_hosts ADD COLUMN excluded INTEGER NOT NULL DEFAULT 0"#,
    // Self-description harvested from DHCP/mDNS/SSDP, comma-separated key=value facts.
    r#"ALTER TABLE net_hosts ADD COLUMN identity TEXT NOT NULL DEFAULT ''"#,
    // A run belongs to the engagement it was started for.
    r#"ALTER TABLE net_runs ADD COLUMN engagement_id TEXT NOT NULL DEFAULT ''"#,
    // P1: hypotheses carry their target and the safe-check action.
    r#"ALTER TABLE engagement_hypotheses ADD COLUMN port INTEGER NOT NULL DEFAULT 0"#,
    // Hypotheses inherit the protocol of the endpoint they describe.
    r#"ALTER TABLE engagement_hypotheses ADD COLUMN proto TEXT NOT NULL DEFAULT 'tcp'"#,
    // Deep discovery stored the protocol in the service label before the column
    // existed. Keep the old rows correct across the migration.
    r#"UPDATE engagement_hypotheses SET proto='udp' WHERE service LIKE 'udp/%'"#,
    // Findings now carry the endpoint and the finding/observation split, so the
    // report and the dashboard classify the same row the same way.
    r#"ALTER TABLE engagement_findings ADD COLUMN kind TEXT NOT NULL DEFAULT 'finding'"#,
    r#"ALTER TABLE engagement_findings ADD COLUMN port INTEGER NOT NULL DEFAULT 0"#,
    r#"ALTER TABLE engagement_findings ADD COLUMN proto TEXT NOT NULL DEFAULT 'tcp'"#,
    r#"ALTER TABLE engagement_findings ADD COLUMN service TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE engagement_findings ADD COLUMN check_id TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE engagement_findings ADD COLUMN confidence TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE engagement_findings ADD COLUMN summary TEXT NOT NULL DEFAULT ''"#,
    r#"UPDATE engagement_findings SET kind='observation' WHERE severity='info'"#,
    r#"UPDATE engagement_findings SET
         port=COALESCE((SELECT h.port FROM engagement_hypotheses h WHERE h.id=engagement_findings.hypothesis_id), 0),
         proto=COALESCE((SELECT h.proto FROM engagement_hypotheses h WHERE h.id=engagement_findings.hypothesis_id), 'tcp'),
         service=COALESCE((SELECT h.service FROM engagement_hypotheses h WHERE h.id=engagement_findings.hypothesis_id), ''),
         check_id=COALESCE((SELECT h.check_id FROM engagement_hypotheses h WHERE h.id=engagement_findings.hypothesis_id), ''),
         confidence=COALESCE((SELECT h.confidence FROM engagement_hypotheses h WHERE h.id=engagement_findings.hypothesis_id), '')
       WHERE port=0"#,
    r#"ALTER TABLE engagement_hypotheses ADD COLUMN service TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE engagement_hypotheses ADD COLUMN check_id TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE engagement_hypotheses ADD COLUMN check_class TEXT NOT NULL DEFAULT 'safe'"#,
    r#"ALTER TABLE engagement_hypotheses ADD COLUMN check_status TEXT NOT NULL DEFAULT 'none'"#,
    r#"ALTER TABLE engagement_hypotheses ADD COLUMN check_result TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE hypothesis_cache ADD COLUMN check_id TEXT NOT NULL DEFAULT ''"#,
    r#"ALTER TABLE hypothesis_cache ADD COLUMN check_class TEXT NOT NULL DEFAULT 'safe'"#,
    // The assistant ledger records what each call was for and how much context it compiled.
    r#"ALTER TABLE engagement_assistant_runs ADD COLUMN purpose TEXT NOT NULL DEFAULT 'analyze'"#,
    r#"ALTER TABLE engagement_assistant_runs ADD COLUMN context_tokens INTEGER NOT NULL DEFAULT 0"#,
];

/// The `source` split, applied to rows written before the split existed.
pub const SPLIT_SOURCE: &str = r#"UPDATE scan_urls SET
	  discovered_from = CASE
	    WHEN source LIKE 'http://%' OR source LIKE 'https://%' THEN 'route-candidate'
	    ELSE source END,
	  found_in = CASE
	    WHEN source LIKE 'http://%' OR source LIKE 'https://%' THEN source
	    ELSE '' END
	  WHERE source <> '' AND discovered_from = '' AND found_in = ''"#;

/// Tables created after the main block, in the order the Go code creates them.
pub const LATE_TABLES: &[&str] = &[
    r#"CREATE TABLE IF NOT EXISTS scan_module_exports (
  scan_id TEXT NOT NULL,
  host TEXT NOT NULL,
  source_url TEXT NOT NULL,
  module_id TEXT NOT NULL,
  exported_symbol TEXT NOT NULL,
  ref_url TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (scan_id, host, source_url, module_id, exported_symbol, ref_url)
)"#,
    // The original identifiers a source map names. A minified bundle calls
    // everything a/b/c; the map's names[] is what the source called them, and
    // the cross-module binder reads this table.
    r#"CREATE TABLE IF NOT EXISTS scan_source_names (
  scan_id TEXT NOT NULL,
  host TEXT NOT NULL,
  source_url TEXT NOT NULL,
  name TEXT NOT NULL,
  PRIMARY KEY (scan_id, source_url, name)
)"#,
    r#"CREATE INDEX IF NOT EXISTS idx_scan_source_names_scan ON scan_source_names(scan_id, source_url)"#,
    r#"CREATE INDEX IF NOT EXISTS idx_scan_secrets_policy ON scan_secrets(scan_id, policy_status)"#,
    // Evidence collection runs. A collection that finds nothing writes no
    // rows, so without this the tab cannot tell "not collected yet" from
    // "collected, found nothing" — and the first is a missing click, not a
    // finding. The key is an autoincrement, not the timestamp: two runs in
    // the same clock tick (Windows' timer is 15.6 ms) would otherwise
    // collide.
    r#"CREATE TABLE IF NOT EXISTS scan_evidence_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id TEXT NOT NULL,
  collected_at TEXT NOT NULL,
  sources_json TEXT NOT NULL DEFAULT '[]',
  rows_found INTEGER NOT NULL DEFAULT 0,
  hosts INTEGER NOT NULL DEFAULT 0
)"#,
    r#"CREATE INDEX IF NOT EXISTS idx_scan_evidence_runs_scan ON scan_evidence_runs(scan_id, id DESC)"#,
    r#"CREATE INDEX IF NOT EXISTS idx_scan_params_scan_id ON scan_params(scan_id)"#,
    // Append-only audit. Stores created before this table exist need it created
    // on open, and the triggers are what make the log tamper-evident.
    r#"CREATE TABLE IF NOT EXISTS engagement_audit_events (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  actor TEXT NOT NULL DEFAULT '',
  detail_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
)"#,
    r#"CREATE INDEX IF NOT EXISTS idx_engagement_audit
  ON engagement_audit_events(engagement_id, created_at)"#,
    r#"CREATE TRIGGER IF NOT EXISTS engagement_checks_append_only
  BEFORE UPDATE ON engagement_checks
  BEGIN SELECT RAISE(ABORT, 'engagement_checks is append-only'); END"#,
    r#"CREATE TRIGGER IF NOT EXISTS engagement_checks_no_delete
  BEFORE DELETE ON engagement_checks
  BEGIN SELECT RAISE(ABORT, 'engagement_checks is append-only'); END"#,
    r#"CREATE TRIGGER IF NOT EXISTS engagement_audit_events_append_only
  BEFORE UPDATE ON engagement_audit_events
  BEGIN SELECT RAISE(ABORT, 'engagement_audit_events is append-only'); END"#,
    r#"CREATE TRIGGER IF NOT EXISTS engagement_audit_events_no_delete
  BEFORE DELETE ON engagement_audit_events
  BEGIN SELECT RAISE(ABORT, 'engagement_audit_events is append-only'); END"#,
];
