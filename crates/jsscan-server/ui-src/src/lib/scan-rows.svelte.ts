import { api } from './api';
import { showToast } from './toast';
import type {
  HostRow,
  ParamRow,
  ScanDetail,
  SecretRow,
} from './scan-types';

/**
 * The scan-data module — deep.
 *
 * One interface hides everything scan tabs must not re-learn:
 * stale-while-revalidate row loading (a refresh never nulls rows on
 * screen; it swaps them only when the replacement arrives — the
 * invariant that prevents Parameters/Secrets flicker on live scans),
 * in-flight dedupe, fingerprint badges, count-driven refresh triggers,
 * and the 500-row render cap's Show-all flags.
 *
 * Callers ask for rows/badges and report scan updates; they never
 * orchestrate fetches. The HTTP fetch is the production adapter; tests
 * and the smoke harness can substitute an in-memory adapter through
 * the same seam (two adapters justify it).
 */

export type RowKind = 'params' | 'secrets' | 'hosts' | 'sourcenames' | 'moduleexports';

export interface SourceMapRow {
  source_url: string;
  count?: number;
  names?: string[] | null;
  [key: string]: unknown;
}

export interface ModuleBindingRow {
  exported_symbol?: string;
  source_url?: string;
  module_id?: string;
  ref_url?: string;
  [key: string]: unknown;
}

export type RowData<K extends RowKind = RowKind> = K extends 'params'
  ? ParamRow[]
  : K extends 'secrets'
    ? SecretRow[]
    : K extends 'hosts'
      ? HostRow[]
      : K extends 'sourcenames'
        ? SourceMapRow[]
        : ModuleBindingRow[];

/** Transport seam: production fetches the scan row endpoints. */
export interface ScanRowsAdapter {
  fetchRows<K extends RowKind>(scanId: string, kind: K): Promise<RowData<K>[]>;
  fetchFingerprint(scanId: string): Promise<{ params?: number }>;
}

export const httpAdapter: ScanRowsAdapter = {
  async fetchRows(scanId, kind) {
    if (kind === 'params') {
      const res = await api<{ params?: ParamRow[] }>(`/api/scans/${encodeURIComponent(scanId)}/params?all=1`);
      return (res.params ?? []) as unknown as RowData<typeof kind>[];
    }
    if (kind === 'sourcenames') {
      const res = await api<{ maps?: SourceMapRow[] }>(`/api/scans/${encodeURIComponent(scanId)}/source-names`);
      return (res.maps ?? []) as unknown as RowData<typeof kind>[];
    }
    if (kind === 'moduleexports') {
      const res = await api<{ rows?: ModuleBindingRow[] }>(`/api/scans/${encodeURIComponent(scanId)}/module-exports`);
      return (res.rows ?? []) as unknown as RowData<typeof kind>[];
    }
    if (kind === 'hosts') {
      const res = await api<{ hosts?: HostRow[] }>(`/api/scans/${encodeURIComponent(scanId)}/hosts?all=1`);
      return (res.hosts ?? []) as unknown as RowData<typeof kind>[];
    }
    const res = await api<{ secrets?: SecretRow[] }>(`/api/scans/${encodeURIComponent(scanId)}/secrets?all=1`);
    return (res.secrets ?? []) as unknown as RowData<typeof kind>[];
  },
  async fetchFingerprint(scanId) {
    return api<{ params?: number }>(`/api/scans/${encodeURIComponent(scanId)}/fingerprint`);
  },
};

interface KindState<K extends RowKind> {
  rows: RowData<K> | null;
  loading: boolean;
  showAll: boolean;
}

function emptyKind<K extends RowKind>(): KindState<K> {
  return { rows: null, loading: false, showAll: false };
}

export class ScanRows {
  readonly adapter: ScanRowsAdapter;
  scanId = $state<string | null>(null);
  params = $state<KindState<'params'>>(emptyKind());
  secrets = $state<KindState<'secrets'>>(emptyKind());
  hosts = $state<KindState<'hosts'>>(emptyKind());
  sourcenames = $state<KindState<'sourcenames'>>(emptyKind());
  moduleexports = $state<KindState<'moduleexports'>>(emptyKind());
  badges = $state<{ params: number } | null>(null);
  badgesLoading = $state(false);
  private inFlight = new Set<string>();

  constructor(adapter: ScanRowsAdapter = httpAdapter) {
    this.adapter = adapter;
  }

  /** Point the module at a scan, discarding the previous scan's rows. */
  forScan(scanId: string | null): this {
    if (this.scanId === scanId) return this;
    this.inFlight.clear();
    this.scanId = scanId;
    this.params = emptyKind();
    this.secrets = emptyKind();
    this.hosts = emptyKind();
    this.sourcenames = emptyKind();
    this.moduleexports = emptyKind();
    this.badges = null;
    this.badgesLoading = false;
    return this;
  }

  reset(scanId: string | null = null): void {
    this.inFlight.clear();
    this.scanId = scanId;
    this.params = emptyKind();
    this.secrets = emptyKind();
    this.hosts = emptyKind();
    this.sourcenames = emptyKind();
    this.moduleexports = emptyKind();
    this.badges = null;
    this.badgesLoading = false;
  }

  private state<K extends RowKind>(kind: K): KindState<K> {
    return this[kind] as KindState<K>;
  }

  private setState<K extends RowKind>(kind: K, next: KindState<K>): void {
    (this as Record<RowKind, KindState<RowKind>>)[kind] = next as KindState<RowKind>;
  }

  rows<K extends RowKind>(kind: K): RowData<K> | null {
    return this.state(kind).rows;
  }

  loading<K extends RowKind>(kind: K): boolean {
    return this.state(kind).loading;
  }

  showAll<K extends RowKind>(kind: K): boolean {
    return this.state(kind).showAll;
  }

  expand<K extends RowKind>(kind: K): void {
    const s = this.state(kind);
    this.setState(kind, { ...s, showAll: true });
  }

  /**
   * Stale-while-revalidate load. Without `refresh`, cached rows (or an
   * in-flight fetch) short-circuit; with it, rows stay on screen until
   * the replacement lands.
   */
  async ensure<K extends RowKind>(scanOrId: ScanDetail | string, kind: K, refresh = false): Promise<void> {
    const scanId = typeof scanOrId === 'string' ? scanOrId : scanOrId.id;
    const key = `${scanId}:${kind}`;
    if (this.scanId !== scanId) {
      this.forScan(scanId);
    } else if (!refresh && (this.state(kind).rows || this.state(kind).loading)) {
      return;
    }
    if (this.inFlight.has(key)) return;
    this.inFlight.add(key);
    this.setState(kind, { ...this.state(kind), loading: true });
    try {
      const rows = await this.adapter.fetchRows(scanId, kind);
      if (this.scanId !== scanId) return;
      this.setState(kind, { rows: rows as unknown as RowData<K>, loading: false, showAll: this.state(kind).showAll });
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
      if (this.scanId === scanId) this.setState(kind, { ...this.state(kind), loading: false });
    } finally {
      this.inFlight.delete(key);
    }
  }

  invalidateSecrets(scanId: string): void {
    if (this.scanId !== scanId) return;
    this.secrets = { ...this.secrets, rows: null };
    this.badges = null;
  }

  async loadBadges(scanId: string): Promise<void> {
    if (this.scanId !== scanId || this.badgesLoading) return;
    this.badgesLoading = true;
    try {
      const fp = await this.adapter.fetchFingerprint(scanId);
      if (this.scanId === scanId) this.badges = { params: fp.params ?? 0 };
    } catch {
      // A badge that cannot load shows "…" — never a fake 0.
    } finally {
      if (this.scanId === scanId) this.badgesLoading = false;
    }
  }

  /**
   * Report a fresh scan shell (initial load or SSE refresh): refresh
   * any cached row set whose server-side count has grown, and reload
   * the fingerprint badge. Callers no longer compare counts themselves.
   */
  adoptScan(scan: ScanDetail): void {
    if (this.scanId !== scan.id) return;
    const secretRows = scan.secret_rollup?.rows;
    if (this.secrets.rows && typeof secretRows === 'number' && this.secrets.rows.length < secretRows) {
      void this.ensure(scan.id, 'secrets', true);
    }
    const hostTotal = scan.host_summary?.total;
    if (this.hosts.rows && typeof hostTotal === 'number' && this.hosts.rows.length < hostTotal) {
      void this.ensure(scan.id, 'hosts', true);
    }
    const badgeParams = this.badges?.params;
    if (this.params.rows && typeof badgeParams === 'number' && this.params.rows.length < badgeParams) {
      void this.ensure(scan.id, 'params', true);
    }
    void this.loadBadges(scan.id);
  }

  /** Ensure the rows the given tab needs (hosts/tls share one fetch). */
  ensureForTab(scanId: string, tab: string): void {
    if (tab === 'hosts' || tab === 'tls') void this.ensure(scanId, 'hosts');
    else if (tab === 'params') void this.ensure(scanId, 'params');
    else if (tab === 'secrets') void this.ensure(scanId, 'secrets');
    else if (tab === 'modules') {
      void this.ensure(scanId, 'sourcenames');
      void this.ensure(scanId, 'moduleexports');
    }
  }

  paramBadge(scan: ScanDetail): number | string {
    if (this.scanId === scan.id) {
      if (this.badges) return this.badges.params ?? 0;
      if (this.params.rows) return this.params.rows.length;
    }
    return '…';
  }

  secretBadge(scan: ScanDetail): number {
    if (this.scanId === scan.id && this.secrets.rows) return this.secrets.rows.length;
    return scan.secret_rollup?.rows ?? 0;
  }
}

/** The dashboard's one scan-data instance (HTTP adapter). */
export const scanRows = new ScanRows();
