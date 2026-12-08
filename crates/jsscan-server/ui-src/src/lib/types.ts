export type JsonValue =
  | string
  | number
  | boolean
  | null
  | JsonValue[]
  | { [key: string]: JsonValue };

export interface ApiErrorBody {
  error?: unknown;
}

export interface ScanSummary {
  id: string;
  domain: string;
  status: string;
  created_at?: string;
  name_count?: number;
  alive_count?: number;
  schedule_interval_min?: number;
  schedule_paused?: boolean;
  progress?: ProgressFrame | null;
  progress_at?: string | null;
  [key: string]: unknown;
}

export interface ProgressFrame {
  stage?: string;
  pct?: number;
  message?: string;
  done?: boolean;
  error?: string;
  [key: string]: unknown;
}

export interface ModuleDescriptor {
  id: string;
  name?: string;
  summary?: string;
  category?: string;
  home_href?: string;
  default?: boolean;
  [key: string]: unknown;
}

export interface ModulesResponse {
  modules?: ModuleDescriptor[];
  brand?: string;
  [key: string]: unknown;
}

export interface AgentState {
  connected?: boolean;
  busy?: boolean;
  armed?: boolean;
  armed_seconds_left?: number;
  policy_loaded?: boolean;
  allow_scan_start?: boolean;
  manual_only?: boolean;
  session_id?: string;
  policy_hash?: string;
  policy_domain?: string;
  cwd?: string;
  last_seen?: boolean;
  last_seen_sec_ago?: number;
  scope_in?: string[];
  scope_out?: string[];
  [key: string]: unknown;
}

export interface AgentEvent {
  id?: number;
  ts?: string;
  kind?: string;
  msg?: string;
  data?: Record<string, unknown> | null;
  [key: string]: unknown;
}

export interface BuildResponse {
  build?: string;
  [key: string]: unknown;
}
