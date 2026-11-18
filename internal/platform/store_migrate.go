package platform

import (
	"fmt"
)

func (s *Store) migrate() error {
	_, err := s.db.Exec(`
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
`)
	if err != nil {
		return err
	}
	// Older DBs may lack crawl_json / stopped_stage / nuclei_json — ignore duplicate-column errors.
	_, _ = s.db.Exec(`ALTER TABLE scans ADD COLUMN crawl_json TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE scans ADD COLUMN progress_json TEXT NOT NULL DEFAULT ''`)
	// progress_at is when progress_json was last written. A running scan whose
	// snapshot stops moving is stalled; the dashboard renders "no progress for
	// Nm" instead of a live bar for a wedged crawl (changelog §3.69).
	_, _ = s.db.Exec(`ALTER TABLE scans ADD COLUMN progress_at TEXT NOT NULL DEFAULT ''`)
	// crawl_frontier_json is the pending crawl queue captured when a run stops.
	// Resume restores it, so the discovered-but-unfetched work continues instead
	// of the stage restarting from the host seeds (changelog §3.70).
	_, _ = s.db.Exec(`ALTER TABLE scans ADD COLUMN crawl_frontier_json TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE scans ADD COLUMN stopped_stage TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE scans ADD COLUMN nuclei_json TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE scans ADD COLUMN scheduled_at TEXT NOT NULL DEFAULT ''`)

	// Add new columns to scan_hosts
	_, _ = s.db.Exec(`ALTER TABLE scan_hosts ADD COLUMN tls_info_json TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE scan_hosts ADD COLUMN cname TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE scan_hosts ADD COLUMN response_hash TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE scan_hosts ADD COLUMN content_length INTEGER NOT NULL DEFAULT 0`)
	_, _ = s.db.Exec(`ALTER TABLE scan_hosts ADD COLUMN tech_hints_json TEXT NOT NULL DEFAULT '[]'`)
	_, _ = s.db.Exec(`ALTER TABLE scan_hosts ADD COLUMN takeover_provider TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE scan_hosts ADD COLUMN takeover_vulnerable INTEGER NOT NULL DEFAULT 0`)
	_, _ = s.db.Exec(`ALTER TABLE scan_hosts ADD COLUMN takeover_claimable INTEGER NOT NULL DEFAULT 0`)
	_, _ = s.db.Exec(`ALTER TABLE scan_hosts ADD COLUMN dns_records_json TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE scan_hosts ADD COLUMN open_ports_json TEXT NOT NULL DEFAULT ''`)

	// Add new columns to scan_urls
	_, _ = s.db.Exec(`ALTER TABLE scan_urls ADD COLUMN body_hash TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE scan_urls ADD COLUMN parent_url TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE scan_urls ADD COLUMN ws_status TEXT NOT NULL DEFAULT ''`)
	// The source column held two vocabularies: how a URL was discovered
	// (seed, script, link, sitemap, config-probe) and the file a route
	// candidate was found in (a URL). Split them, so a column holds one
	// kind of thing. Existing rows are copied on the mount below.
	_, _ = s.db.Exec(`ALTER TABLE scan_urls ADD COLUMN discovered_from TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE scan_urls ADD COLUMN found_in TEXT NOT NULL DEFAULT ''`)

	// Add new columns to scan_secrets
	_, _ = s.db.Exec(`ALTER TABLE scan_secrets ADD COLUMN entropy REAL NOT NULL DEFAULT 0`)
	_, _ = s.db.Exec(`ALTER TABLE scan_secrets ADD COLUMN confidence TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE scan_secrets ADD COLUMN verified INTEGER`) // NULL = not verified
	_, _ = s.db.Exec(`ALTER TABLE scan_secrets ADD COLUMN note TEXT NOT NULL DEFAULT ''`)

	// Triage enrichment (2026-10, roadmap phases 1–3): the AST call-site role of
	// each value, its dotted config path, webpack module id, offline token
	// metadata (JWT claims / AWS account id) and the two-tier policy verdict,
	// plus a cross-chunk module export index for the correlate pass.
	_, _ = s.db.Exec(`ALTER TABLE scan_secrets ADD COLUMN ast_sink_type TEXT NOT NULL DEFAULT 'BARE_LITERAL'`)
	_, _ = s.db.Exec(`ALTER TABLE scan_secrets ADD COLUMN enclosing_symbol_path TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE scan_secrets ADD COLUMN webpack_module_id TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE scan_secrets ADD COLUMN token_meta_json TEXT NOT NULL DEFAULT '{}'`)
	_, _ = s.db.Exec(`ALTER TABLE scan_secrets ADD COLUMN policy_status TEXT NOT NULL DEFAULT 'UNCLASSIFIED'`)
	// The reason behind a verification verdict. A false verdict means "the
	// check did not confirm it" — which is either the provider refusing it or
	// the probe failing — and the difference decides whether the row belongs
	// in a report as a dead key or an unanswered question.
	_, _ = s.db.Exec(`ALTER TABLE scan_secrets ADD COLUMN verify_detail TEXT NOT NULL DEFAULT ''`)
	// Cross-domain repeat count for the unnamed entropy family: how many
	// distinct scans hold the same value. Typed detectors are never counted —
	// the column stays 0 for them and the Secrets tab sorts repeats last.
	_, _ = s.db.Exec(`ALTER TABLE scan_secrets ADD COLUMN domain_count INTEGER NOT NULL DEFAULT 0`)
	// Which identity the differential replay compared the primary against. A
	// role-versus-role replay is an IDOR test; an unauthenticated one is a
	// broken-access-control test, and a reader cannot tell them apart without
	// this column.
	_, _ = s.db.Exec(`ALTER TABLE scan_authdiff ADD COLUMN second_id TEXT NOT NULL DEFAULT 'unauthenticated'`)
	// The source split, applied to the rows that are already stored: a source
	// that is an absolute URL is the file a route was read out of, and anything
	// else is a discovery label. The rows written before the split keep their
	// evidence in source, and the two new columns say which vocabulary each
	// value belonged to.
	_, _ = s.db.Exec(`UPDATE scan_urls SET
	  discovered_from = CASE
	    WHEN source LIKE 'http://%' OR source LIKE 'https://%' THEN 'route-candidate'
	    ELSE source END,
	  found_in = CASE
	    WHEN source LIKE 'http://%' OR source LIKE 'https://%' THEN source
	    ELSE '' END
	  WHERE source <> '' AND discovered_from = '' AND found_in = ''`)
	_, _ = s.db.Exec(`CREATE TABLE IF NOT EXISTS scan_module_exports (
  scan_id TEXT NOT NULL,
  host TEXT NOT NULL,
  source_url TEXT NOT NULL,
  module_id TEXT NOT NULL,
  exported_symbol TEXT NOT NULL,
  ref_url TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (scan_id, host, source_url, module_id, exported_symbol, ref_url)
)`)
	// The original identifiers a source map names. A minified bundle calls
	// everything a/b/c; the map's names[] is what the source called them, and
	// the cross-module binder reads this table.
	_, _ = s.db.Exec(`CREATE TABLE IF NOT EXISTS scan_source_names (
  scan_id TEXT NOT NULL,
  host TEXT NOT NULL,
  source_url TEXT NOT NULL,
  name TEXT NOT NULL,
  PRIMARY KEY (scan_id, source_url, name)
)`)
	_, _ = s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_scan_source_names_scan ON scan_source_names(scan_id, source_url)`)
	_, _ = s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_scan_secrets_policy ON scan_secrets(scan_id, policy_status)`)

	// Evidence collection runs. A collection that finds nothing writes no
	// rows, so without this the tab cannot tell "not collected yet" from
	// "collected, found nothing" — and the first is a missing click, not a
	// finding. The key is an autoincrement, not the timestamp: two runs in
	// the same clock tick (Windows' timer is 15.6 ms) would otherwise
	// collide.
	_, _ = s.db.Exec(`CREATE TABLE IF NOT EXISTS scan_evidence_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id TEXT NOT NULL,
  collected_at TEXT NOT NULL,
  sources_json TEXT NOT NULL DEFAULT '[]',
  rows_found INTEGER NOT NULL DEFAULT 0,
  hosts INTEGER NOT NULL DEFAULT 0
)`)
	_, _ = s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_scan_evidence_runs_scan ON scan_evidence_runs(scan_id, id DESC)`)

	// Request-skeleton context for parameters (fetch/axios verbs, endpoints, shapes)
	_, _ = s.db.Exec(`ALTER TABLE scan_params ADD COLUMN http_method TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE scan_params ADD COLUMN endpoint TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE scan_params ADD COLUMN body_shape TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE scan_params ADD COLUMN content_type TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE scan_params ADD COLUMN bound INTEGER NOT NULL DEFAULT 0`)
	_, _ = s.db.Exec(`ALTER TABLE scan_params ADD COLUMN value_kind TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE scan_params ADD COLUMN occurrences INTEGER NOT NULL DEFAULT 1`)
	_, _ = s.db.Exec(`ALTER TABLE scan_hosts ADD COLUMN ech_adserved INTEGER NOT NULL DEFAULT 0`)
	// net_runs gained routed when routed SYN mode landed; older stores need the
	// column before the first routed run is recorded.
	_, _ = s.db.Exec(`ALTER TABLE net_runs ADD COLUMN routed INTEGER NOT NULL DEFAULT 0`)
	// duration_ms is the helper's own runtime, not created_at→finished_at: the
	// difference between the two is queue time and Go-side reverse DNS.
	_, _ = s.db.Exec(`ALTER TABLE net_runs ADD COLUMN duration_ms INTEGER NOT NULL DEFAULT 0`)
	// net_ports gained a service label when the Rust server's nmap -sV pass
	// landed. The column is written by Rust; Go keeps the schema compatible.
	_, _ = s.db.Exec(`ALTER TABLE net_ports ADD COLUMN service TEXT NOT NULL DEFAULT ''`)
	// The recon-first flow lets the operator mark devices out of scope.
	_, _ = s.db.Exec(`ALTER TABLE net_hosts ADD COLUMN excluded INTEGER NOT NULL DEFAULT 0`)
	// The shared helper reports the richer port model (and self-description on
	// hosts) since the Rust port landed it. These additive columns mirror the
	// Rust store, so either server can write what the helper emits.
	_, _ = s.db.Exec(`ALTER TABLE net_hosts ADD COLUMN identity TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE net_ports ADD COLUMN proto TEXT NOT NULL DEFAULT 'tcp'`)
	_, _ = s.db.Exec(`ALTER TABLE net_ports ADD COLUMN product TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE net_ports ADD COLUMN version TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE net_ports ADD COLUMN extrainfo TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE net_ports ADD COLUMN cpe TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE net_ports ADD COLUMN tunnel TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE net_ports ADD COLUMN method TEXT NOT NULL DEFAULT ''`)

	// Create scan_params table if it doesn't exist (handled by CREATE TABLE IF NOT EXISTS above)
	// but add index if table was created
	_, _ = s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_scan_params_scan_id ON scan_params(scan_id)`)

	// A parameter is a fact about an endpoint, not only about the script that
	// named it: `id` in /users/:id and `id` in /orders/:id were one row, so the
	// second endpoint's parameter was silently dropped. The key must carry the
	// endpoint; SQLite cannot alter a primary key, so the table is rebuilt once.
	if err := s.migrateParamsPrimaryKey(); err != nil {
		return err
	}
	// The binding table's key gains ref_url so two importers of one symbol are
	// two rows. The table had no writer before this batch.
	if err := s.migrateModuleExportsPK(); err != nil {
		return err
	}
	// net_ports keyed on (run_id, ip, port), so a UDP answer overwrote the TCP
	// answer on the same number. UDP discovery needs the protocol in the key.
	if err := s.migrateNetPortsPK(); err != nil {
		return err
	}
	if err := s.migrateURLRows(); err != nil {
		return err
	}
	if err := s.migrateSecretRows(); err != nil {
		return err
	}
	// Host-level findings (header, cookie, jwt, waf) collapse to one fact per
	// host at read time; the partial unique index keeps the same
	// (kind, host, param, evidence) from being stored twice for url='' rows
	// across rescans. Per-URL findings keep their URL in the key and are
	// untouched.
	_, _ = s.db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS
		idx_scan_signals_host_dedup
		ON scan_findings(scan_id, kind, host, param, evidence)
		WHERE url = ''`)
	return nil
}

// migrateParamsPrimaryKey rebuilds scan_params so its primary key includes the
// endpoint. The old key (scan, host, name, source_url) collapsed two endpoints
// named in the same script into one row. SQLite cannot ALTER a primary key, so
// the table is copied and renamed; the operation is one transaction, and on a
// 217k-row table it is a few seconds. It runs once — paramsPKHasEndpoint
// short-circuits every later open.
func (s *Store) migrateParamsPrimaryKey() error {
	if s.paramsPKHasEndpoint() {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`CREATE TABLE scan_params_pk_migration (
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
)`); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT OR IGNORE INTO scan_params_pk_migration
  (scan_id, host, param_name, source_url, param_type, http_method, endpoint, body_shape, content_type, bound, value_kind, occurrences)
  SELECT scan_id, host, param_name, source_url, param_type, http_method, endpoint, body_shape, content_type, bound, value_kind, occurrences FROM scan_params`); err != nil {
		return err
	}
	if _, err := tx.Exec(`DROP TABLE scan_params`); err != nil {
		return err
	}
	if _, err := tx.Exec(`ALTER TABLE scan_params_pk_migration RENAME TO scan_params`); err != nil {
		return err
	}
	if _, err := tx.Exec(`CREATE INDEX IF NOT EXISTS idx_scan_params_scan_id ON scan_params(scan_id)`); err != nil {
		return err
	}
	return tx.Commit()
}

// paramsPKHasEndpoint reports whether endpoint is already part of the primary
// key. A read failure answers true: a migration must not run on a guess.
func (s *Store) paramsPKHasEndpoint() bool {
	rows, err := s.db.Query(`PRAGMA table_info(scan_params)`)
	if err != nil {
		return true
	}
	defer rows.Close()
	for rows.Next() {
		var cid, notNull, pk int
		var name, typ string
		var dflt any
		if err := rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk); err != nil {
			return true
		}
		if name == "endpoint" {
			return pk > 0
		}
	}
	// No endpoint column (or no table): the CREATE/ALTER path owns it.
	return true
}

// migrateNetPortsPK rebuilds net_ports so its primary key includes proto.
// The old key (run_id, ip, port) let a UDP answer overwrite the TCP answer on
// the same port number; SQLite cannot ALTER a primary key, so the table is
// copied and renamed inside one transaction. It runs once — netPortsPKHasProto
// short-circuits every later open.
func (s *Store) migrateNetPortsPK() error {
	if s.netPortsPKHasProto() {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`CREATE TABLE net_ports_pk_migration (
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
)`); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT OR IGNORE INTO net_ports_pk_migration
  (run_id, ip, port, proto, state, service, product, version, extrainfo, cpe,
   tunnel, method, tls_subject, tls_issuer, tls_not_after)
  SELECT run_id, ip, port, proto, state, service, product, version, extrainfo, cpe,
         tunnel, method, tls_subject, tls_issuer, tls_not_after FROM net_ports`); err != nil {
		return err
	}
	if _, err := tx.Exec(`DROP TABLE net_ports`); err != nil {
		return err
	}
	if _, err := tx.Exec(`ALTER TABLE net_ports_pk_migration RENAME TO net_ports`); err != nil {
		return err
	}
	return tx.Commit()
}

// netPortsPKHasProto reports whether proto is already part of the primary key.
// A read failure answers true: a migration must not run on a guess.
func (s *Store) netPortsPKHasProto() bool {
	rows, err := s.db.Query(`PRAGMA table_info(net_ports)`)
	if err != nil {
		return true
	}
	defer rows.Close()
	for rows.Next() {
		var cid, notNull, pk int
		var name, typ string
		var dflt any
		if err := rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk); err != nil {
			return true
		}
		if name == "proto" {
			return pk > 0
		}
	}
	// No proto column (or no table): the CREATE/ALTER path owns it.
	return true
}

// migrateModuleExportsPK rebuilds scan_module_exports so its primary key
// includes ref_url, the importer. Without it two importers of the same symbol
// collapsed to one row and the use-site half of the binding was lost. The
// table had no writer before this batch, so the rebuild copies nothing on a
// live store; the copy keeps any rows a newer run wrote.
func (s *Store) migrateModuleExportsPK() error {
	if s.moduleExportsPKHasRef() {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`CREATE TABLE scan_module_exports_new (
  scan_id TEXT NOT NULL,
  host TEXT NOT NULL,
  source_url TEXT NOT NULL,
  module_id TEXT NOT NULL,
  exported_symbol TEXT NOT NULL,
  ref_url TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (scan_id, host, source_url, module_id, exported_symbol, ref_url)
)`); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT OR IGNORE INTO scan_module_exports_new
  (scan_id, host, source_url, module_id, exported_symbol, ref_url)
  SELECT scan_id, host, source_url, module_id, exported_symbol, ref_url FROM scan_module_exports`); err != nil {
		return err
	}
	if _, err := tx.Exec(`DROP TABLE scan_module_exports`); err != nil {
		return err
	}
	if _, err := tx.Exec(`ALTER TABLE scan_module_exports_new RENAME TO scan_module_exports`); err != nil {
		return err
	}
	return tx.Commit()
}

// moduleExportsPKHasRef reports whether ref_url is part of the primary key. A
// read failure answers true: a migration must not run on a guess.
func (s *Store) moduleExportsPKHasRef() bool {
	rows, err := s.db.Query(`PRAGMA table_info(scan_module_exports)`)
	if err != nil {
		return true
	}
	defer rows.Close()
	for rows.Next() {
		var cid, notNull, pk int
		var name, typ string
		var dflt any
		if err := rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk); err != nil {
			return true
		}
		if name == "ref_url" {
			return pk > 0
		}
	}
	return true
}

// migrateSecretRows re-keys the secret table from (scan, type, value, source)
// to (scan, type, value), so a value found in forty files is one row with an
// occurrence count rather than forty rows.
//
// The rows are the evidence and the values are never dropped: the first
// occurrence keeps its context and its file, and the count records the rest.
// The live JSONL stream still carries every occurrence — this is the stored
// shape, not the reported one.
func (s *Store) migrateSecretRows() error {
	rows, err := s.db.Query(`PRAGMA table_info(scan_secrets)`)
	if err != nil {
		return err
	}
	columns := map[string]bool{}
	primaryKeys := 0
	for rows.Next() {
		var cid int
		var name, typ string
		var notNull int
		var defaultValue any
		var pk int
		if err := rows.Scan(&cid, &name, &typ, &notNull, &defaultValue, &pk); err != nil {
			_ = rows.Close()
			return err
		}
		columns[name] = true
		if pk > 0 {
			primaryKeys++
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}
	// Already re-keyed, and the counter is there.
	if primaryKeys == 3 && columns["occurrences"] {
		return nil
	}

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(`
CREATE TABLE scan_secrets_v2 (
  scan_id TEXT NOT NULL, type TEXT NOT NULL, value TEXT NOT NULL,
  context TEXT NOT NULL DEFAULT '', source_url TEXT NOT NULL DEFAULT '',
  line_number INTEGER NOT NULL DEFAULT 0, severity TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '', entropy REAL NOT NULL DEFAULT 0,
  confidence TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '',
  occurrences INTEGER NOT NULL DEFAULT 1,
  ast_sink_type TEXT NOT NULL DEFAULT 'BARE_LITERAL',
  enclosing_symbol_path TEXT NOT NULL DEFAULT '',
  webpack_module_id TEXT NOT NULL DEFAULT '',
  token_meta_json TEXT NOT NULL DEFAULT '{}',
  policy_status TEXT NOT NULL DEFAULT 'UNCLASSIFIED',
  verified INTEGER, verify_detail TEXT NOT NULL DEFAULT '',
  domain_count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (scan_id, type, value)
)`); err != nil {
		return fmt.Errorf("create v2 secrets table: %w", err)
	}

	// The triage columns were added by ALTER statements, so an old table may not
	// have all of them; the copy names each one and falls back to its default.
	col := func(name, def string) string {
		if columns[name] {
			return name
		}
		return def
	}
	// One grouped pass: the first row of each (scan, type, value) is kept — the
	// rowid join picks it — and the group's size is the occurrence count. A
	// correlated count per row would be quadratic on a table this size.
	copySQL := fmt.Sprintf(`
INSERT INTO scan_secrets_v2
  (scan_id,type,value,context,source_url,line_number,severity,description,entropy,confidence,note,
   occurrences,ast_sink_type,enclosing_symbol_path,webpack_module_id,token_meta_json,policy_status,verified,verify_detail,domain_count)
SELECT s.scan_id,s.type,s.value,s.context,s.source_url,s.line_number,s.severity,s.description,s.entropy,s.confidence,s.note,
       g.occ,
       %s,%s,%s,%s,%s,%s,%s,%s
  FROM (SELECT scan_id,type,value, MIN(rowid) AS keep_rowid, COUNT(*) AS occ
          FROM scan_secrets GROUP BY scan_id,type,value) g
  JOIN scan_secrets s ON s.rowid = g.keep_rowid`,
		col("ast_sink_type", "'BARE_LITERAL'"),
		col("enclosing_symbol_path", "''"),
		col("webpack_module_id", "''"),
		col("token_meta_json", "'{}'"),
		col("policy_status", "'UNCLASSIFIED'"),
		col("verified", "NULL"),
		col("verify_detail", "''"),
		col("domain_count", "0"))
	if _, err := tx.Exec(copySQL); err != nil {
		return fmt.Errorf("copy secrets: %w", err)
	}
	if _, err := tx.Exec(`DROP TABLE scan_secrets`); err != nil {
		return fmt.Errorf("drop old secrets table: %w", err)
	}
	if _, err := tx.Exec(`ALTER TABLE scan_secrets_v2 RENAME TO scan_secrets`); err != nil {
		return fmt.Errorf("rename secrets table: %w", err)
	}
	if _, err := tx.Exec(`CREATE INDEX idx_scan_secrets_scan_id ON scan_secrets(scan_id)`); err != nil {
		return fmt.Errorf("create secrets index: %w", err)
	}
	return tx.Commit()
}

func (s *Store) migrateURLRows() error {
	rows, err := s.db.Query(`PRAGMA table_info(scan_urls)`)
	if err != nil {
		return err
	}
	columns := map[string]bool{}
	primaryKeys := 0
	for rows.Next() {
		var cid, notNull, pk int
		var name, typ string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &typ, &notNull, &defaultValue, &pk); err != nil {
			_ = rows.Close()
			return err
		}
		columns[name] = true
		if pk > 0 {
			primaryKeys++
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if columns["method"] && columns["candidate_type"] && columns["unverified"] && primaryKeys == 4 {
		return nil
	}
	methodExpr, typeExpr, unverifiedExpr := "''", "''", "0"
	if columns["method"] {
		methodExpr = "method"
	}
	if columns["candidate_type"] {
		typeExpr = "candidate_type"
	}
	if columns["unverified"] {
		unverifiedExpr = "unverified"
	}
	wsExpr := "''"
	if columns["ws_status"] {
		wsExpr = "ws_status"
	}

	// Use explicit transaction for safety
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	_, err = tx.Exec(`
CREATE TABLE scan_urls_v2 (
  scan_id TEXT NOT NULL, host TEXT NOT NULL, url TEXT NOT NULL,
  status_code INTEGER NOT NULL DEFAULT 0, content_type TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT '',
  method TEXT NOT NULL DEFAULT '', candidate_type TEXT NOT NULL DEFAULT '',
  unverified INTEGER NOT NULL DEFAULT 0, ws_status TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (scan_id, host, url, kind)
)`)
	if err != nil {
		return fmt.Errorf("create v2 table: %w", err)
	}

	_, err = tx.Exec(fmt.Sprintf(`
INSERT OR IGNORE INTO scan_urls_v2
  (scan_id,host,url,status_code,content_type,title,kind,source,method,candidate_type,unverified,ws_status)
SELECT scan_id,host,url,status_code,content_type,title,kind,source,%s,%s,%s,%s FROM scan_urls`,
		methodExpr, typeExpr, unverifiedExpr, wsExpr))
	if err != nil {
		return fmt.Errorf("copy data: %w", err)
	}

	_, err = tx.Exec(`DROP TABLE scan_urls`)
	if err != nil {
		return fmt.Errorf("drop old table: %w", err)
	}

	_, err = tx.Exec(`ALTER TABLE scan_urls_v2 RENAME TO scan_urls`)
	if err != nil {
		return fmt.Errorf("rename table: %w", err)
	}

	_, err = tx.Exec(`CREATE INDEX idx_scan_urls_host_url ON scan_urls(scan_id, host, url)`)
	if err != nil {
		return fmt.Errorf("create index: %w", err)
	}

	return tx.Commit()
}
