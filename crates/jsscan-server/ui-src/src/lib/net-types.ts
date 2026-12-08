export const LAB_AUTHORIZATION =
  'Lab authorization: operator owns this test network and scope was confirmed in the local lab.';

export interface NetProfile {
  id: string;
  name?: string;
  description?: string;
  external_only?: boolean;
  [key: string]: unknown;
}

export interface NetInterface {
  name: string;
  address?: string;
  cidrs?: string[] | null;
  [key: string]: unknown;
}

export interface NetInterfacesResponse {
  interfaces?: NetInterface[];
  error?: string;
  [key: string]: unknown;
}

export interface ProfilesResponse {
  profiles?: NetProfile[];
  [key: string]: unknown;
}

export interface NetRunSummary {
  id: string;
  cidr?: string;
  iface?: string;
  status?: string;
  engine?: string;
  profile?: string;
  routed?: boolean;
  host_count?: number;
  packets_sent?: number;
  duration_ms?: number;
  created_at?: string;
  engagement_id?: string;
  [key: string]: unknown;
}

export interface NetEngagementSummary {
  id: string;
  name?: string;
  cidr?: string;
  status?: string;
  hypothesis_count?: number;
  finding_count?: number;
  token_budget?: number;
  tokens_used?: number;
  input_tokens?: number;
  output_tokens?: number;
  context_tokens?: number;
  assistant_calls?: number;
  cache_hits?: number;
  created_at?: string;
  [key: string]: unknown;
}

export interface NetPort {
  port?: number;
  state?: string;
  service?: string;
  product?: string;
  version?: string;
  extrainfo?: string;
  cpe?: string[] | null;
  tunnel?: string;
  method?: string;
  tls_subject?: string;
  tls_issuer?: string;
  tls_not_after?: string;
  [key: string]: unknown;
}

export interface NetHost {
  ip: string;
  mac?: string;
  vendor?: string;
  hostnames?: string[] | null;
  os_hint?: string;
  os?: string;
  ports?: NetPort[] | null;
  services?: NetService[] | null;
  sources?: string[] | null;
  names?: string[] | null;
  excluded?: boolean;
  device_type?: string;
  device_confidence?: string;
  identity?: string[] | null;
  signals?: string[] | null;
  possible_honeypot?: boolean;
  honeypot_score?: number;
  firewall?: string;
  filtered_ports?: number;
  risks?: string[] | null;
  hypothesis_count?: number;
  cohort?: {
    size?: number;
    members?: string[] | null;
    shared?: string[] | null;
    outliers?: string[] | null;
    [key: string]: unknown;
  } | null;
  [key: string]: unknown;
}

export interface NetService {
  port?: number;
  service?: string;
  product?: string;
  version?: string;
  extrainfo?: string;
  cpe?: string[] | null;
  tunnel?: string;
  method?: string;
  [key: string]: unknown;
}

export interface NetHypothesis {
  id: string;
  host?: string;
  port?: number;
  proto?: string;
  service?: string;
  severity?: string;
  confidence?: string;
  claim?: string;
  rationale?: string;
  check_action?: string;
  check_id?: string;
  check_class?: string;
  check_status?: string;
  check_result?: string;
  status?: string;
  [key: string]: unknown;
}

export interface NetFinding {
  id: string;
  hypothesis_id?: string;
  kind?: string;
  severity?: string;
  title?: string;
  host?: string;
  port?: number;
  proto?: string;
  service?: string;
  check_id?: string;
  confidence?: string;
  summary?: string;
  remediation?: string;
  evidence?: string;
  status?: string;
  [key: string]: unknown;
}

export interface NetCoverage {
  ip?: string;
  port?: number;
  proto?: string;
  service?: string;
  safe?: number;
  safe_ran?: number;
  confirmed?: number;
  opaque?: number;
  manual?: number;
  status?: string;
  [key: string]: unknown;
}

export interface NetCheck {
  started_at?: string;
  action?: string;
  status?: string;
  host?: string;
  command?: string;
  error?: string;
  actor?: string;
  [key: string]: unknown;
}

export interface NetAuditEvent {
  kind?: string;
  actor?: string;
  detail?: Record<string, unknown> | null;
  created_at?: string;
  [key: string]: unknown;
}

export interface NetLedgerRow {
  purpose?: string;
  model?: string;
  input_tokens?: number;
  output_tokens?: number;
  context_tokens?: number;
  cache_hits?: number;
  note?: string;
  created_at?: string;
  [key: string]: unknown;
}

export interface NetListener {
  port?: number;
  process?: string;
  pid?: number;
  address?: string;
  path?: string;
  [key: string]: unknown;
}

export interface NetLocalAttribution {
  available?: boolean;
  error?: string;
  listeners?: NetListener[];
  [key: string]: unknown;
}

export interface NetDiffPort {
  host?: string;
  port?: number;
  service?: string;
  [key: string]: unknown;
}

export interface NetDiff {
  available?: boolean;
  note?: string;
  head?: { profile?: string; created_at?: string; [key: string]: unknown };
  base?: { profile?: string; created_at?: string; [key: string]: unknown };
  hosts_added?: string[] | null;
  hosts_removed?: string[] | null;
  ports_added?: NetDiffPort[] | null;
  ports_removed?: NetDiffPort[] | null;
  [key: string]: unknown;
}

export interface NetBudget {
  token_budget?: number;
  tokens_used?: number;
  input_tokens?: number;
  output_tokens?: number;
  context_tokens?: number;
  context_total?: number;
  calls?: number;
  cache_hits?: number;
  remaining?: number;
  mode?: string;
  [key: string]: unknown;
}

export interface NetEngagementDetail {
  engagement: {
    id?: string;
    name?: string;
    cidr?: string;
    iface?: string;
    status?: string;
    authorization?: string;
    created_at?: string;
    scope?: {
      defaulted?: boolean;
      cidrs?: string[] | null;
      hosts?: string[] | null;
      excluded?: string[] | null;
      [key: string]: unknown;
    } | null;
    assess_progress?: {
      phase?: string;
      tested?: number;
      findings?: number;
      failed?: number;
      [key: string]: unknown;
    } | null;
    [key: string]: unknown;
  };
  hosts?: NetHost[];
  hypotheses?: NetHypothesis[];
  findings?: NetFinding[];
  port_coverage?: NetCoverage[];
  runs?: NetRunSummary[];
  assistant_runs?: NetLedgerRow[];
  checks?: NetCheck[];
  audit?: NetAuditEvent[];
  diff?: NetDiff;
  budget?: NetBudget;
  graph?: {
    facts?: number;
    tests?: number;
    terminal?: number;
    runnable?: number;
    stop_reason?: string;
    [key: string]: unknown;
  } | null;
  next_probe?: {
    host?: string;
    port?: number;
    claim?: string;
    reason?: string;
    check_action?: string;
    [key: string]: unknown;
  } | null;
  digest?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface NetQueueDevice {
  host?: string;
  state?: string;
  done?: number;
  failed?: number;
  total?: number;
  [key: string]: unknown;
}

export interface NetQueueStatus {
  running?: boolean;
  total?: number;
  done?: number;
  failed?: number;
  current?: string;
  stop_requested?: boolean;
  devices?: NetQueueDevice[];
  [key: string]: unknown;
}

export interface NetRunDetail {
  run: NetRunSummary & {
    error?: string;
    [key: string]: unknown;
  };
  hosts?: NetHost[];
  [key: string]: unknown;
}

export interface NetIntelCve {
  id?: string;
  severity?: string;
  cvss?: number | string;
  kev?: boolean;
  epss?: number | string;
  description?: string;
  [key: string]: unknown;
}

export interface NetIntelResponse {
  cves?: NetIntelCve[];
  provenance?: Array<{ source?: string; cached?: boolean; fetched_at?: string; [key: string]: unknown }> | null;
  notes?: string[] | null;
  [key: string]: unknown;
}
