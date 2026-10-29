CREATE TABLE scan_secrets (
  scan_id TEXT NOT NULL, type TEXT NOT NULL, value TEXT NOT NULL, context TEXT NOT NULL DEFAULT '',
  source_url TEXT NOT NULL DEFAULT '', line_number INTEGER NOT NULL DEFAULT 0,
  severity TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
  entropy REAL NOT NULL DEFAULT 0, confidence TEXT NOT NULL DEFAULT '',
  note TEXT NOT NULL DEFAULT '', verified INTEGER,
  ast_sink_type TEXT NOT NULL DEFAULT 'BARE_LITERAL',
  enclosing_symbol_path TEXT NOT NULL DEFAULT '',
  webpack_module_id TEXT NOT NULL DEFAULT '',
  token_meta_json TEXT NOT NULL DEFAULT '{}',
  policy_status TEXT NOT NULL DEFAULT 'UNCLASSIFIED',
  PRIMARY KEY (scan_id, type, value, source_url)
);
CREATE TABLE scan_params (
  scan_id TEXT NOT NULL, host TEXT NOT NULL, param_name TEXT NOT NULL,
  source_url TEXT NOT NULL DEFAULT '', param_type TEXT NOT NULL DEFAULT '',
  http_method TEXT NOT NULL DEFAULT '', endpoint TEXT NOT NULL DEFAULT '',
  body_shape TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (scan_id, host, param_name, source_url)
);
CREATE TABLE scan_module_exports (
  scan_id TEXT NOT NULL, host TEXT NOT NULL, source_url TEXT NOT NULL,
  module_id TEXT NOT NULL, exported_symbol TEXT NOT NULL, ref_url TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (scan_id, host, source_url, module_id, exported_symbol)
);
