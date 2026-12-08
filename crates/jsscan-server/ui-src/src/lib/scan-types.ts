export interface ScanCounts {
  unique?: number;
  confirmed?: number;
  sole?: number;
  resolves?: number;
  not_resolves?: number;
  in_scope?: number;
  out_of_scope?: number;
  confirmed_in_scope?: number;
  sole_in_scope?: number;
  dropped_unresolvable?: number;
  [key: string]: unknown;
}

export interface SourceDrop {
  source: string;
  current: number;
  baseline: number;
  runs: number;
  [key: string]: unknown;
}

export interface EnumDropped {
  dropped?: number;
  unverified?: number;
  families?: Array<Record<string, unknown>>;
  [key: string]: unknown;
}

export interface EnumSummary {
  counts?: ScanCounts;
  source_counts?: Record<string, number>;
  source_name_counts?: Record<string, number>;
  source_sole_counts?: Record<string, number>;
  source_resolves?: Record<string, number>;
  source_totals?: Record<string, number>;
  source_durations?: Record<string, number>;
  source_drops?: SourceDrop[];
  dropped?: EnumDropped;
  [key: string]: unknown;
}

export interface LiveSummary {
  counts?: Record<string, number>;
  [key: string]: unknown;
}

export interface ScopeSummary {
  alive_in_scope?: number;
  alive_out_of_scope?: number;
  [key: string]: unknown;
}

export interface HostSummary {
  total?: number;
  [key: string]: unknown;
}

export interface SecretRollup {
  rows?: number;
  distinct_values?: number;
  signal_values?: number;
  noise_values?: number;
  places?: number;
  [key: string]: unknown;
}

export interface UrlScope {
  total?: number;
  in_scope?: number;
  excluded_count?: number;
  js_in_scope?: number;
  route_candidates?: number;
  route_candidate_rows?: number;
  [key: string]: unknown;
}

export interface CrawlSummary {
  mode?: string;
  counts?: Record<string, number>;
  [key: string]: unknown;
}

export interface ScanOptions {
  unlimited?: boolean;
  skip_nuclei?: boolean;
  ignore_robots?: boolean;
  fetch_external_scripts?: boolean;
  archived_bundles?: boolean;
  auth_diff?: boolean;
  verify_secrets?: boolean;
  probe_websockets?: boolean;
  confirm_signals?: boolean;
  schedule_interval_min?: number;
  schedule_paused?: boolean;
  webhook_url?: string;
  nuclei?: Record<string, unknown> | null;
  secondary_auth?: Record<string, unknown> | null;
  [key: string]: unknown;
}

export interface NucleiSummary {
  severities?: Record<string, unknown>;
  matches?: number;
  [key: string]: unknown;
}

export interface ScanDetail {
  id: string;
  domain: string;
  status: string;
  created_at?: string;
  name_count?: number;
  alive_count?: number;
  progress?: { stage?: string; pct?: number; message?: string; [key: string]: unknown } | null;
  progress_at?: string | null;
  error?: string;
  stopped_stage?: string;
  warnings?: string[];
  excluded?: string[];
  url_excluded?: string[];
  names?: string[];
  hosts?: HostRow[];
  urls?: UrlRow[];
  crawl?: CrawlSummary | null;
  enum?: EnumSummary;
  live?: LiveSummary;
  scope?: ScopeSummary;
  host_summary?: HostSummary;
  secret_rollup?: SecretRollup;
  url_scope?: UrlScope;
  evidence_count?: number;
  options?: ScanOptions;
  nuclei?: NucleiSummary | null;
  nuclei_results?: NucleiResult[];
  [key: string]: unknown;
}

export interface HostRow {
  host: string;
  status?: string;
  out_of_scope?: boolean;
  code?: number | string;
  cname?: string;
  takeover_vulnerable?: boolean;
  takeover_provider?: string;
  tech_hints?: string[] | null;
  ips?: string[] | null;
  reason?: string;
  tls_info?: TlsInfo | null;
  ech_adserved?: boolean;
  [key: string]: unknown;
}

export interface TlsCertificate {
  subject?: string;
  issuer?: string;
  serial_number?: string;
  not_before?: string;
  not_after?: string;
  days_until_expiry?: number;
  dns_names?: string[] | null;
  public_key_algorithm?: string;
  public_key_size?: number;
  signature_algorithm?: string;
  sha256_fingerprint?: string;
  key_usage?: string[] | null;
  ext_key_usage?: string[] | null;
  is_expired?: boolean;
  is_expiring_soon?: boolean;
  [key: string]: unknown;
}

export interface TlsInfo {
  version?: string;
  cipher_suite?: string;
  valid?: boolean;
  ja4s?: string;
  client_config_sha256?: string;
  ja3?: string;
  server_hello_sha256?: string;
  ja3s?: string;
  handshake_ms?: number;
  handshake_time?: number | string;
  alpn?: string[] | null;
  ocsp_stapling?: boolean;
  tls_ticket?: boolean;
  error?: string;
  certificates?: TlsCertificate[] | null;
  [key: string]: unknown;
}

export interface ParamRow {
  param_name: string;
  param_type?: string;
  http_method?: string;
  endpoint?: string;
  skeleton?: string;
  bound?: boolean;
  value_kind?: string;
  occurrences?: number;
  source_url?: string;
  host?: string;
  body_shape?: string;
  [key: string]: unknown;
}

export interface SecretRow {
  type: string;
  value: string;
  severity?: string;
  source_url?: string;
  verified?: boolean | null;
  verify_detail?: string;
  judge_verdict?: string;
  judge_reason?: string;
  policy_status?: string;
  confidence?: string;
  entropy?: number;
  occurrences?: number;
  domain_count?: number;
  enclosing_symbol_path?: string;
  webpack_module_id?: string;
  line_number?: number;
  /** Grouped-view fields; a raw row has neither. */
  symbol?: string;
  sources?: string[];
  [key: string]: unknown;
}

export interface UrlRow {
  url: string;
  host?: string;
  kind?: string;
  method?: string;
  status_code?: number | string;
  source?: string;
  unverified?: boolean;
  out_of_scope?: boolean;
  parent_url?: string;
  body_hash?: string;
  candidate_type?: string;
  title?: string;
  ws_status?: string;
  [key: string]: unknown;
}

export interface UrlPage {
  items?: UrlRow[];
  total?: number;
  offset?: number;
  limit?: number;
  total_urls?: number;
  group_by?: string;
  /** Per-host URL totals when the page is grouped by host. */
  host_totals?: Record<string, number>;
  /** Hosts whose rows were cut by the per-host cap. */
  truncated_hosts?: string[];
  [key: string]: unknown;
}

export interface NucleiResult {
  severity?: string;
  template_id?: string;
  template?: string;
  host?: string;
  matched_at?: string;
  matcher_name?: string;
  type?: string;
  [key: string]: unknown;
}

export interface ReplayRequestShape {
  http_method?: string;
  endpoint?: string;
  host?: string;
  source_url?: string;
  param_type?: string;
  body_shape?: string;
  skeleton?: string;
  [key: string]: unknown;
}

export interface ReplayResponse {
  sent?: number;
  errors?: unknown[];
  skipped?: number;
  skipped_reason?: string;
  capped?: boolean;
  [key: string]: unknown;
}
