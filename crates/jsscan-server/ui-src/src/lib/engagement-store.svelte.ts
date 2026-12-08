import { tick } from 'svelte';
import { api } from './api';
import { arr } from './format';
import { LAB_AUTHORIZATION } from './net-types';
import type {
  NetEngagementDetail,
  NetFinding,
  NetHypothesis,
  NetIntelResponse,
  NetQueueStatus,
} from './net-types';
import { showToast } from './toast';

/**
 * The engagement module — deep.
 *
 * One interface (`createEngagement(id)`) hides everything the panels must
 * not re-learn: fetching, authorization/scope forms, the assess + queue
 * pollers, host selection, and every mutation (run/retry/status/intel).
 * Panels are presentational adapters over this interface; locality means
 * poll/race fixes land once and every panel inherits them.
 *
 * Implementation note: plain $state fields on a class (Svelte 5 runes in
 * .svelte.ts). `load()` preserves scroll/focus across refreshes exactly
 * as the monolith did — behaviour is unchanged, only the seam moved.
 */

export type EngagementTab = 'overview' | 'findings' | 'assessment' | 'hypotheses' | 'activity';

export interface HostGroup {
  host: string;
  items: NetHypothesis[];
  ports: Map<number, { port: number; items: NetHypothesis[]; services: Set<string> }>;
}

const sevRank: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
export const sevClass: Record<string, string> = { critical: 'bad', high: 'bad', medium: 'warn', low: 'ok', info: 'count' };

const observationTitles = new Set([
  'Deep-discovered endpoint identified',
  'Dynamic endpoint identified',
  'Deep discovery found open endpoints',
]);

export function isObservation(finding: NetFinding): boolean {
  return (
    finding.kind === 'observation' ||
    (!finding.kind && (finding.severity === 'info' || observationTitles.has(String(finding.title ?? ''))))
  );
}

function localRisk(port: number, processName: unknown): string {
  const name = String(processName ?? '').toLowerCase();
  if (name.includes('action1')) return 'Remote management agent exposed — restrict to the management network and verify the installed version.';
  if (name.includes('vmware-authd')) return 'VMware management plane exposed — restrict 902/912 to administrators.';
  if (name.includes('spotify')) return 'Local app listener — low risk unless the LAN is untrusted.';
  if (port === 5040) return 'CDPSvc nearby sharing — disable it if the host does not use cross-device features.';
  if (port === 445) return 'SMB — see the SMB findings; restrict 445 to the file-sharing subnet.';
  if (port === 135) return 'Windows RPC endpoint mapper — expected, but restrict it at the firewall.';
  if (['lsass', 'wininit', 'spoolsv', 'services', 'svchost'].some((value) => name.includes(value))) {
    return 'Windows RPC/service endpoint — normal, but verify the firewall scope.';
  }
  return 'Local listener — verify the owner and business need.';
}

export function parseCheckResult(hypothesis: NetHypothesis): Record<string, unknown> {
  try {
    return JSON.parse(hypothesis.check_result || '{}') as Record<string, unknown>;
  } catch {
    return {};
  }
}

export function checkDetailBits(parsed: Record<string, unknown>): Array<[string, string]> {
  const details = parsed.details;
  if (!details || typeof details !== 'object' || Array.isArray(details)) return [];
  return Object.entries(details as Record<string, unknown>)
    .filter(([, value]) => String(value ?? '').trim())
    .map(([key, value]) => [key.replace(/_/g, ' '), String(value)]);
}

function compareIp(left: string, right: string): number {
  const a = String(left).split('.').map((part) => Number(part) || 0);
  const b = String(right).split('.').map((part) => Number(part) || 0);
  for (let i = 0; i < 4; i += 1) {
    if ((a[i] || 0) !== (b[i] || 0)) return (a[i] || 0) - (b[i] || 0);
  }
  return String(left).localeCompare(String(right));
}

type LocalAttribution = { available?: boolean; error?: string; listeners?: Array<Record<string, unknown>> };

export class EngagementStore {
  id: string;
  data = $state<NetEngagementDetail | null>(null);
  local = $state<LocalAttribution | null>(null);
  loading = $state(true);
  error = $state('');
  activeTab = $state<EngagementTab>('overview');
  selectedHosts = $state<Set<string>>(new Set());
  authorizationText = $state('');
  authorizedBy = $state('');
  scopeText = $state('');
  authStatus = $state('');
  recordingAuth = $state(false);
  recompiling = $state(false);
  assessing = $state<'normal' | 'deep' | ''>('');
  assessStatus = $state('');
  queueStatusText = $state('Preparing safe checks…');
  queue = $state<NetQueueStatus | null>(null);
  stoppingQueue = $state(false);
  intelKey = $state('');
  intelBusy = $state(false);
  intelResult = $state<NetIntelResponse | null>(null);
  intelError = $state('');
  busyHypotheses = $state<Set<string>>(new Set());
  busyFindings = $state<Set<string>>(new Set());
  focusHypothesis = $state('');
  queueTimer: number | undefined;
  assessTimer: number | undefined;
  selectionTimer: number | undefined;
  sawActiveAssess = false;
  queueWasRunning = false;
  queueRefreshed = false;
  mountedForId = '';

  constructor(id: string) {
    this.id = id;
  }

  // ---- derived views (formerly loose $derived.by blocks) ----
  engagement = $derived(this.data?.engagement ?? {});
  hosts = $derived(this.data?.hosts ?? []);
  hypotheses = $derived(this.data?.hypotheses ?? []);
  findings = $derived(this.data?.findings ?? []);
  portCoverage = $derived(this.data?.port_coverage ?? []);
  runs = $derived(this.data?.runs ?? []);
  ledger = $derived(this.data?.assistant_runs ?? []);
  checks = $derived(this.data?.checks ?? []);
  audit = $derived(this.data?.audit ?? []);
  scope = $derived(this.engagement.scope ?? {});
  diff = $derived(this.data?.diff ?? {});
  budget = $derived(this.data?.budget ?? {});
  total = $derived(Number(this.budget.token_budget) || 20000);
  used = $derived(Number(this.budget.tokens_used) || 0);
  budgetPct = $derived(Math.min(100, Math.round((this.used / Math.max(1, this.total)) * 100)));
  remaining = $derived(
    Number.isFinite(Number(this.budget.remaining)) ? Number(this.budget.remaining) : Math.max(0, this.total - this.used),
  );

  sortedHypotheses = $derived(
    [...this.hypotheses].sort(
      (a, b) =>
        (sevRank[a.severity ?? ''] ?? 9) - (sevRank[b.severity ?? ''] ?? 9) ||
        String(a.host ?? '').localeCompare(String(b.host ?? '')),
    ),
  );
  sortedFindings = $derived([...this.findings].sort((a, b) => (sevRank[a.severity ?? ''] ?? 9) - (sevRank[b.severity ?? ''] ?? 9)));
  findingByHypothesis = $derived(new Map(this.findings.map((finding) => [finding.hypothesis_id ?? '', finding])));
  hypothesisById = $derived(new Map(this.hypotheses.map((hypothesis) => [hypothesis.id, hypothesis])));
  actionableFindings = $derived(this.sortedFindings.filter((finding) => !isObservation(finding)));
  observations = $derived(this.sortedFindings.filter(isObservation));
  unidentified = $derived(
    this.portCoverage.filter((row) => /^(tcp|udp)\/unknown$/.test(String(row.service || '')) || !row.service),
  );

  endpointFor(finding: NetFinding): string {
    if (finding.port) return `${finding.host}:${finding.port}/${finding.proto || 'tcp'}`;
    const hypothesis = finding.hypothesis_id ? this.hypothesisById.get(finding.hypothesis_id) : undefined;
    if (!hypothesis) return finding.host ?? '';
    if (!hypothesis.port) return hypothesis.host ?? '';
    return `${hypothesis.host}:${hypothesis.port}/${hypothesis.proto || 'tcp'}`;
  }

  serviceFor(finding: NetFinding): string {
    if (finding.service) return finding.service;
    const hypothesis = finding.hypothesis_id ? this.hypothesisById.get(finding.hypothesis_id) : undefined;
    return hypothesis?.service || '';
  }

  probeByEndpoint = $derived.by(() => {
    const map = new Map<string, Record<string, unknown>>();
    for (const hypothesis of this.hypotheses) {
      if (hypothesis.check_id !== 'unidentified-probe' || !hypothesis.port) continue;
      let parsed: Record<string, unknown> = {};
      try {
        parsed = JSON.parse(hypothesis.check_result || '{}') as Record<string, unknown>;
      } catch {
        parsed = {};
      }
      map.set(`${hypothesis.host}:${hypothesis.port}/${hypothesis.proto || 'tcp'}`, parsed);
    }
    return map;
  });

  localListeners = $derived(this.local?.listeners ?? []);
  localByPort = $derived.by(() => {
    const map = new Map<number, Array<Record<string, unknown>>>();
    for (const listener of this.localListeners) {
      const port = Number(listener.port);
      map.set(port, [...(map.get(port) ?? []), listener]);
    }
    return map;
  });

  localAttributionRows = $derived.by(() => {
    const coveredPorts = new Set(this.portCoverage.map((row) => Number(row.port)));
    return [...this.localByPort.keys()]
      .filter((port) => coveredPorts.has(port))
      .sort((a, b) => a - b)
      .map((port) => {
        const listeners = this.localByPort.get(port) ?? [];
        const first = listeners[0] ?? {};
        const addresses = [...new Set(listeners.map((listener) => String(listener.address ?? '')).filter(Boolean))].join(', ');
        return { port, process: String(first.process ?? 'unknown'), pid: String(first.pid ?? ''), addresses, path: String(first.path ?? ''), risk: localRisk(port, first.process) };
      });
  });

  hostByIp = $derived(new Map(this.hosts.map((host) => [host.ip, host])));

  hostGroups = $derived.by(() => {
    const groups = new Map<string, HostGroup>();
    for (const hypothesis of this.sortedHypotheses) {
      const host = hypothesis.host || 'unknown';
      let group = groups.get(host);
      if (!group) {
        group = { host, items: [], ports: new Map() };
        groups.set(host, group);
      }
      group.items.push(hypothesis);
      const port = Number(hypothesis.port) || 0;
      let portGroup = group.ports.get(port);
      if (!portGroup) {
        portGroup = { port, items: [], services: new Set() };
        group.ports.set(port, portGroup);
      }
      portGroup.items.push(hypothesis);
      if (hypothesis.service) portGroup.services.add(hypothesis.service);
    }
    return [...groups.values()];
  });

  sortedHostGroups = $derived([...this.hostGroups].sort((a, b) => compareIp(a.host, b.host)));
  checksEnabled = $derived(String(this.engagement.authorization || '').trim().length > 0);

  pendingForSelected = $derived(
    this.hypotheses.filter(
      (hypothesis) =>
        hypothesis.check_class === 'safe' &&
        Boolean(hypothesis.check_id) &&
        hypothesis.check_status === 'none' &&
        this.selectedHosts.has(hypothesis.host ?? ''),
    ),
  );
  hasFailedForSelected = $derived(
    this.hypotheses.some((hypothesis) => hypothesis.check_status === 'error' && this.selectedHosts.has(hypothesis.host ?? '')),
  );
  queueRunning = $derived(Boolean(this.queue?.running));
  allHostsSelected = $derived(this.hosts.length > 0 && this.selectedHosts.size === this.hosts.length);

  tabCount(key: EngagementTab): number {
    if (key === 'overview' || key === 'assessment') return this.hosts.length;
    if (key === 'findings') return this.actionableFindings.length;
    if (key === 'hypotheses') return this.hypotheses.length;
    return this.checks.length + this.ledger.length;
  }

  queueDeviceBadge(ip: string) {
    const device = (this.queue?.devices ?? []).find((entry) => entry.host === ip);
    if (!device) return null;
    const totalCount = (device.done ?? 0) + (device.failed ?? 0);
    const tone =
      device.state === 'failed' || device.state === 'stopped'
        ? 'bad'
        : device.state === 'done'
          ? 'ok'
          : device.state === 'checking'
            ? 'live'
            : 'count';
    return { label: `${device.state} ${totalCount}/${device.total ?? 0}`, className: tone };
  }

  // ---- lifecycle ----
  async start(): Promise<void> {
    await this.load(false);
    void this.pollAssess();
    if (!String(this.engagement.authorization || '').trim()) {
      await this.recordLabAuthorization();
      void this.pollAssess();
    }
    this.queueTimer = window.setTimeout(() => void this.pollQueue(), 100);
  }

  destroy(): void {
    if (this.queueTimer) window.clearTimeout(this.queueTimer);
    if (this.assessTimer) window.clearTimeout(this.assessTimer);
    if (this.selectionTimer) window.clearTimeout(this.selectionTimer);
  }

  resetForId(nextId: string): void {
    this.id = nextId;
    this.data = null;
    this.local = null;
    this.loading = true;
    this.error = '';
    this.selectedHosts = new Set();
    this.queueWasRunning = false;
    this.queueRefreshed = false;
    this.sawActiveAssess = false;
    void this.load(false);
  }

  // ---- data + actions ----
  async load(preserveScroll = false, focus = ''): Promise<void> {
    const id = this.id;
    const previousScroll = window.scrollY;
    const anchor = focus ? document.querySelector<HTMLElement>(`[data-hyp-card="${CSS.escape(focus)}"]`) : null;
    const anchorTop = anchor?.getBoundingClientRect().top ?? null;

    try {
      const [detail, attribution] = await Promise.all([
        api<NetEngagementDetail>(`/api/m/netvapt/engagements/${encodeURIComponent(id)}`),
        api<LocalAttribution>('/api/m/netvapt/local-attribution').catch(() => ({
          available: false,
          listeners: [],
        })),
      ]);
      if (id !== this.id) return;
      this.data = detail;
      this.local = attribution;
      this.mountedForId = id;
      this.loading = false;
      this.error = '';
      this.authorizationText = detail.engagement.authorization || '';
      this.scopeText = detail.engagement.scope?.defaulted
        ? ''
        : JSON.stringify(
            {
              cidrs: arr(detail.engagement.scope?.cidrs),
              hosts: arr(detail.engagement.scope?.hosts),
              excluded: arr(detail.engagement.scope?.excluded),
            },
            null,
            2,
          );
      this.selectedHosts = new Set([...this.selectedHosts].filter((ip) => (detail.hosts ?? []).some((host) => host.ip === ip)));
      if (!this.authStatus) this.queueStatusText = this.selectedHosts.size ? 'Preparing safe checks…' : 'Tick at least one device to run checks.';
      if (detail.engagement.assess_progress?.phase && detail.engagement.assess_progress.phase !== 'done') {
        this.sawActiveAssess = true;
      }
      if (preserveScroll) {
        await tick();
        requestAnimationFrame(() => {
          const card = focus ? document.querySelector<HTMLElement>(`[data-hyp-card="${CSS.escape(focus)}"]`) : null;
          if (card) {
            if (anchorTop !== null) {
              window.scrollBy({ top: card.getBoundingClientRect().top - anchorTop, behavior: 'instant' as ScrollBehavior });
            } else {
              card.scrollIntoView({ block: 'center', behavior: 'instant' as ScrollBehavior });
            }
            card.querySelector<HTMLButtonElement>('[data-run]')?.focus({ preventScroll: true });
          } else {
            window.scrollTo({ top: previousScroll, behavior: 'instant' as ScrollBehavior });
          }
        });
      }
    } catch (err) {
      if (id !== this.id) return;
      this.loading = false;
      this.error = err instanceof Error ? err.message : String(err);
    }
  }

  async recordAuthorization(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (this.recordingAuth) return;
    this.recordingAuth = true;
    this.authStatus = 'Recording…';
    const body: Record<string, unknown> = { authorization: this.authorizationText.trim() };
    if (this.authorizedBy.trim()) body.authorized_by = this.authorizedBy.trim();
    const trimmedScope = this.scopeText.trim();
    if (trimmedScope) {
      try {
        body.scope = JSON.parse(trimmedScope) as unknown;
      } catch {
        body.scope = trimmedScope;
      }
    }
    try {
      await api(`/api/m/netvapt/engagements/${encodeURIComponent(this.id)}/authorization`, { method: 'POST', body });
      showToast('Authorization and scope recorded', 'ok');
      this.authStatus = '';
      await this.load(true);
    } catch (err) {
      this.authStatus = '';
      showToast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      this.recordingAuth = false;
    }
  }

  async recordLabAuthorization(): Promise<void> {
    if (String(this.engagement.authorization || '').trim()) return;
    try {
      await api(`/api/m/netvapt/engagements/${encodeURIComponent(this.id)}/authorization`, {
        method: 'POST',
        body: { authorization: LAB_AUTHORIZATION },
      });
    } catch {
      // The queue/assess polls will surface a real authorization failure later.
    }
  }

  async recompile(): Promise<void> {
    if (this.recompiling || this.queueRunning) return;
    this.recompiling = true;
    try {
      await api(`/api/m/netvapt/engagements/${encodeURIComponent(this.id)}/analyze`, {
        method: 'POST',
        body: { hosts: [...this.selectedHosts] },
      });
      await this.load(true);
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      this.recompiling = false;
    }
  }

  async startAssess(deep = false): Promise<void> {
    if (this.assessing) return;
    this.assessing = deep ? 'deep' : 'normal';
    try {
      const result = await api<{ status?: string; false_positives?: number }>(
        `/api/m/netvapt/engagements/${encodeURIComponent(this.id)}/assess${deep ? '?deep=1' : ''}`,
        { method: 'POST' },
      );
      showToast(`${deep ? 'Deep assess' : 'Assess'}: ${result.status || 'started'} · ${result.false_positives ?? 0} false positive(s) dismissed`, 'ok');
      this.sawActiveAssess = true;
      void this.pollAssess();
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      this.assessing = '';
    }
  }

  assessLine(progress: NonNullable<NetEngagementDetail['engagement']['assess_progress']>): string {
    return `${progress.tested ?? 0} checked · ${progress.findings ?? 0} finding(s)${progress.failed ? ` · ${progress.failed} failed` : ''}`;
  }

  async pollAssess(): Promise<void> {
    if (this.assessTimer) window.clearTimeout(this.assessTimer);
    this.assessTimer = undefined;
    try {
      const detail = await api<NetEngagementDetail>(`/api/m/netvapt/engagements/${encodeURIComponent(this.id)}`);
      const progress = detail.engagement.assess_progress;
      if (!progress || progress.phase === 'done') {
        if (this.sawActiveAssess) {
          this.sawActiveAssess = false;
          if (progress?.phase === 'done') showToast(`Automated assess finished: ${this.assessLine(progress)}`, 'ok');
          this.data = detail;
          await this.load(true);
          return;
        }
        this.assessStatus = '';
        return;
      }
      this.sawActiveAssess = true;
      if (progress.phase === 'awaiting_authorization') {
        this.assessStatus = 'Automated assess is waiting for the engagement authorization — opening this page records it.';
        this.assessTimer = window.setTimeout(() => void this.pollAssess(), 2500);
        return;
      }
      this.assessStatus = `Automated assess running: ${this.assessLine(progress)}`;
      this.assessTimer = window.setTimeout(() => void this.pollAssess(), 2000);
    } catch {
      this.assessTimer = window.setTimeout(() => void this.pollAssess(), 3000);
    }
  }

  scheduleQueuePoll(delayMs = 700): void {
    if (this.selectionTimer) window.clearTimeout(this.selectionTimer);
    this.selectionTimer = window.setTimeout(() => void this.pollQueue(), delayMs);
  }

  async pollQueue(): Promise<void> {
    if (this.queueTimer) window.clearTimeout(this.queueTimer);
    this.queueTimer = undefined;
    if (!this.selectedHosts.size && !this.queueWasRunning) {
      this.queueStatusText = 'Tick at least one device to run checks.';
      return;
    }
    try {
      const status = await api<NetQueueStatus>(`/api/m/netvapt/engagements/${encodeURIComponent(this.id)}/checks/queue`);
      this.queue = status;
      const totalCount = Number(status.total) || 0;
      const done = Number(status.done) || 0;
      const failed = Number(status.failed) || 0;
      const finished = done + failed;

      if (status.running) {
        this.queueWasRunning = true;
        this.queueStatusText = `Safe checks ${finished}/${totalCount}${status.current ? ` · ${status.current}` : ''}${status.stop_requested ? ' · stopping' : ''}`;
        this.queueTimer = window.setTimeout(() => void this.pollQueue(), 2000);
        return;
      }

      if (this.queueWasRunning && !this.queueRefreshed) {
        this.queueRefreshed = true;
        this.queueStatusText = `Safe checks complete: ${done} done${failed ? `, ${failed} failed` : ''}.`;
        await this.load(true);
        return;
      }

      if (!this.selectedHosts.size) {
        this.queueStatusText = 'Tick at least one device to run checks.';
        return;
      }

      const pending = this.pendingForSelected;
      const canStart = pending.length > 0 && !status.stop_requested && (totalCount === 0 || finished >= totalCount);
      if (canStart) {
        this.queueStatusText = `Starting ${pending.length} safe check${pending.length === 1 ? '' : 's'} for ${this.selectedHosts.size} device(s)…`;
        try {
          await api(`/api/m/netvapt/engagements/${encodeURIComponent(this.id)}/checks/queue`, {
            method: 'POST',
            body: { hosts: [...this.selectedHosts] },
          });
          this.queueWasRunning = true;
          this.queueTimer = window.setTimeout(() => void this.pollQueue(), 1000);
        } catch (err) {
          this.queueStatusText = `Check queue: ${err instanceof Error ? err.message : String(err)}`;
        }
        return;
      }

      this.queueStatusText = pending.length === 0
        ? 'Selected devices have no unchecked safe checks.'
        : `Safe checks: ${done} done${failed ? `, ${failed} failed` : ''}${status.stop_requested ? ' · stopped' : ''}.`;
    } catch {
      this.queueStatusText = 'Check queue unavailable; retrying…';
      this.queueTimer = window.setTimeout(() => void this.pollQueue(), 3000);
    }
  }

  refreshSelection(): void {
    if (this.queueWasRunning || this.queueRunning) return;
    if (!this.selectedHosts.size) {
      this.queueStatusText = 'Tick at least one device to run checks.';
      return;
    }
    this.scheduleQueuePoll(700);
  }

  toggleHost(ip: string, checked: boolean): void {
    const next = new Set(this.selectedHosts);
    if (checked) next.add(ip);
    else next.delete(ip);
    this.selectedHosts = next;
    this.refreshSelection();
  }

  toggleAllHosts(): void {
    this.selectedHosts = this.allHostsSelected ? new Set() : new Set(this.hosts.map((host) => host.ip));
    this.refreshSelection();
  }

  async retryFailed(): Promise<void> {
    if (!this.selectedHosts.size || this.queueRunning) return;
    this.queueStatusText = `Retrying failed checks for ${this.selectedHosts.size} device(s)…`;
    try {
      await api(`/api/m/netvapt/engagements/${encodeURIComponent(this.id)}/checks/queue`, {
        method: 'POST',
        body: { hosts: [...this.selectedHosts], retry_failed: true },
      });
      this.queueWasRunning = true;
      this.queueTimer = window.setTimeout(() => void this.pollQueue(), 600);
    } catch (err) {
      this.queueStatusText = `Retry failed: ${err instanceof Error ? err.message : String(err)}`;
    }
  }

  async stopQueue(): Promise<void> {
    if (this.stoppingQueue) return;
    this.stoppingQueue = true;
    try {
      await api(`/api/m/netvapt/engagements/${encodeURIComponent(this.id)}/checks/queue/stop`, { method: 'POST', body: {} });
      this.queueStatusText = 'Stopping after the current check…';
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      this.stoppingQueue = false;
    }
  }

  private setBusyHypothesis(id: string, busy: boolean): void {
    const next = new Set(this.busyHypotheses);
    if (busy) next.add(id);
    else next.delete(id);
    this.busyHypotheses = next;
  }

  private setBusyFinding(id: string, busy: boolean): void {
    const next = new Set(this.busyFindings);
    if (busy) next.add(id);
    else next.delete(id);
    this.busyFindings = next;
  }

  async runHypothesis(hypothesisId: string): Promise<void> {
    if (this.busyHypotheses.has(hypothesisId)) return;
    this.setBusyHypothesis(hypothesisId, true);
    this.activeTab = 'hypotheses';
    this.focusHypothesis = hypothesisId;
    try {
      await api(`/api/m/netvapt/engagements/${encodeURIComponent(this.id)}/hypotheses/${encodeURIComponent(hypothesisId)}/run`, {
        method: 'POST',
        body: {},
      });
      await this.load(true, hypothesisId);
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      this.setBusyHypothesis(hypothesisId, false);
    }
  }

  async setHypothesisStatus(hypothesisId: string, status: string): Promise<void> {
    if (this.busyHypotheses.has(hypothesisId)) return;
    this.setBusyHypothesis(hypothesisId, true);
    try {
      await api(`/api/m/netvapt/engagements/${encodeURIComponent(this.id)}/hypotheses/${encodeURIComponent(hypothesisId)}`, {
        method: 'POST',
        body: { status },
      });
      await this.load(true);
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      this.setBusyHypothesis(hypothesisId, false);
    }
  }

  async retestFinding(findingId: string): Promise<void> {
    if (this.busyFindings.has(findingId)) return;
    this.setBusyFinding(findingId, true);
    try {
      await api(`/api/m/netvapt/engagements/${encodeURIComponent(this.id)}/findings/${encodeURIComponent(findingId)}/retest`, {
        method: 'POST',
        body: {},
      });
      await this.load(true);
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      this.setBusyFinding(findingId, false);
    }
  }

  async setFindingStatus(findingId: string, status: string): Promise<void> {
    if (this.busyFindings.has(findingId)) return;
    this.setBusyFinding(findingId, true);
    try {
      await api(`/api/m/netvapt/engagements/${encodeURIComponent(this.id)}/findings/${encodeURIComponent(findingId)}/status`, {
        method: 'POST',
        body: { status },
      });
      await this.load(true);
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      this.setBusyFinding(findingId, false);
    }
  }

  async lookupIntel(): Promise<void> {
    const key = this.intelKey.trim();
    if (!key || this.intelBusy) return;
    this.intelBusy = true;
    this.intelError = '';
    this.intelResult = null;
    try {
      this.intelResult = await api<NetIntelResponse>(`/api/m/netvapt/intel?key=${encodeURIComponent(key)}`);
    } catch (err) {
      this.intelError = err instanceof Error ? err.message : String(err);
    } finally {
      this.intelBusy = false;
    }
  }
}

export function createEngagement(id: string): EngagementStore {
  return new EngagementStore(id);
}
