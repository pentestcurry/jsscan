<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import { api } from '../lib/api';
  import { scheduleInfo } from '../lib/dashboard';
  import { ACTIVE_STATUS, arr, fmtNum, fmtTime, isTerminal, progressAgeMin, progressMode, progressWidth } from '../lib/format';
  import { sseViewMatches, watchEvents } from '../lib/scan-events';
  import { enumDroppedNote, secretSeverityToggle } from '../lib/scan-store';
  import { scanRows } from '../lib/scan-rows.svelte';
  import { showToast } from '../lib/toast';
  import type { ProgressFrame } from '../lib/types';
  import type { ScanDetail } from '../lib/scan-types';
  import { defineLazy, preload, type LazySpec } from '../components/RouteView.svelte';
  import RouteView from '../components/RouteView.svelte';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';
  import HostsTab from '../components/HostsTab.svelte';
  import ScheduleControl from '../components/ScheduleControl.svelte';

  const ParamsTabLazy = defineLazy(() => import('../components/ParamsTab.svelte'));
  const SecretsTabLazy = defineLazy(() => import('../components/SecretsTab.svelte'));
  const TlsTabLazy = defineLazy(() => import('../components/TlsTab.svelte'));
  const NucleiTabLazy = defineLazy(() => import('../components/NucleiTab.svelte'));
  const AuthTabLazy = defineLazy(() => import('../components/AuthTab.svelte'));
  const EvidenceTabLazy = defineLazy(() => import('../components/EvidenceTab.svelte'));
  const ModulesTabLazy = defineLazy(() => import('../components/ModulesTab.svelte'));
  const ReplayModalLazy = defineLazy(() => import('../components/ReplayModal.svelte'));

  /** Warm a tab chunk on hover/focus so the click itself never waits. */
  function warmTab(tab: ScanTab): void {
    const spec = tab === 'params' ? ParamsTabLazy
      : tab === 'secrets' ? SecretsTabLazy
      : tab === 'tls' ? TlsTabLazy
      : tab === 'nuclei' ? NucleiTabLazy
      : tab === 'auth' ? AuthTabLazy
      : tab === 'evidence' ? EvidenceTabLazy
      : tab === 'modules' ? ModulesTabLazy
      : null;
    if (spec) preload(spec as LazySpec<Record<string, unknown>>);
  }

  type ScanTab = 'hosts' | 'params' | 'secrets' | 'tls' | 'nuclei' | 'auth' | 'evidence' | 'modules';

  let { id }: { id: string } = $props();

  let scan = $state<ScanDetail | null>(null);
  let loading = $state(true);
  let error = $state('');
  let compareOptions = $state<ScanDetail[]>([]);
  let activeTab = $state<ScanTab>('hosts');
  let hostFilter = $state('all');
  let nucleiSeverity = $state('all');
  let paramTypeFilter = $state('all');
  let paramBound = $state('all');
  let paramKind = $state('all');
  let paramVerifiedMethods = $state(false);
  let paramGroup = $state('type');
  let secretSeverity = $state<string[]>(['critical', 'high', 'medium']);
  let secretGroup = $state<'row' | 'value'>('row');
  let scanWarnings = $state<string[]>([]);
  let liveEvent = $state<ProgressFrame | null>(null);
  let evidenceTotal = $state<number | null>(null);
  let stopping = $state(false);
  let resuming = $state(false);
  let rescanning = $state(false);
  let rendering = $state(false);
  let exporting = $state('');
  let compareValue = $state('');
  let currentScanId = $state('');
  let replayOpen = $state(false);
  let replayTarget: { label: string; payload: Record<string, unknown> } | null = $state(null);
  let confirmOptions: { title: string; detail?: string; confirmLabel?: string } | null = $state(null);
  let confirmResolver: ((value: boolean) => void) | null = null;
  let closeEvents: (() => void) | null = null;
  let mountedForId = $state('');

  const enumCounts = $derived(scan?.enum?.counts ?? {});
  const liveCounts = $derived(scan?.live?.counts ?? {});
  const scope = $derived(scan?.scope ?? {});
  const inScopeAlive = $derived(scope.alive_in_scope ?? (scan?.hosts ?? []).filter((host) => host.status === 'alive' && !host.out_of_scope).length);
  const running = $derived(Boolean(scan && ACTIVE_STATUS.has(scan.status)));
  const interrupted = $derived(Boolean(scan && (scan.status === 'error' || scan.status === 'stopped') && (scan.error ?? '').startsWith('interrupted by server restart')));
  const canResume = $derived(Boolean(scan && ((scan.status === 'stopped' || scan.status === 'cancelled') && scan.stopped_stage) || interrupted));
  const canRescan = $derived(Boolean(scan && isTerminal(scan.status)));
  const canOpenURI = $derived(Boolean(scan && inScopeAlive > 0 && (scan.status === 'done' || scan.status === 'stopped' || scan.status === 'cancelled' || scan.status === 'error' || scan.status === 'crawling')));
  const hasStoredRows = $derived(Boolean(scan && (scan.crawl || (scan.urls ?? []).length || scan.host_summary?.total || (scan.hosts ?? []).length)));
  const persistedWarnings = $derived.by(() => {
    const warnings = [...scanWarnings];
    const message = scan?.progress?.message ?? '';
    if (scan?.progress?.stage === 'nuclei' && /not found/i.test(message) && !warnings.includes(message)) warnings.push(message);
    return warnings;
  });
  const droppedNote = $derived(scan ? enumDroppedNote(scan.enum?.dropped as never) : '');
  const paramsBadge = $derived(scan ? scanRows.paramBadge(scan) : '…');
  const secretsBadge = $derived(scan ? scanRows.secretBadge(scan) : 0);
  const hostsBadge = $derived(scan?.host_summary?.total ?? (scan?.hosts ?? []).length);
  const progressPct = $derived(liveEvent?.pct ?? scan?.progress?.pct ?? progressWidth(scan?.status ?? ''));
  const progressMessage = $derived(liveEvent?.message ?? scan?.progress?.message ?? '');
  const progressClass = $derived(`progress ${progressMode(liveEvent?.stage ?? scan?.status ?? '')}${scan && ACTIVE_STATUS.has(scan.status) && progressAgeMin(scan) > 1 ? ' progress-stalled' : ''}`);
  const stallAge = $derived(scan ? progressAgeMin(scan) : 0);
  const showStall = $derived(Boolean(scan && ACTIVE_STATUS.has(scan.status) && stallAge >= 3));
  const schedule = $derived(scan ? scheduleInfo(scan as unknown as Record<string, unknown>) : { mins: 0, paused: false });

  function confirmDelete(): Promise<boolean> {
    return new Promise((resolve) => {
      confirmResolver = resolve;
      confirmOptions = {
        title: 'Delete this scan?',
        detail: 'Every host, URL, secret and finding stored for this run is removed permanently.',
        confirmLabel: 'Delete',
      };
    });
  }

  function resolveConfirm(value: boolean): void {
    const resolve = confirmResolver;
    confirmResolver = null;
    resolve?.(value);
  }

  function addWarning(message: string): void {
    if (message && !scanWarnings.includes(message)) scanWarnings = [...scanWarnings, message];
  }

  function adoptScan(next: ScanDetail): void {
    scan = next;
    currentScanId = next.id;
    liveEvent = null;
    scanRows.adoptScan(next);
  }

  async function loadScan(): Promise<void> {
    try {
      const next = await api<ScanDetail>(`/api/scans/${encodeURIComponent(id)}`);
      if (!sseViewMatches(id, 'hosts')) return;
      scan = next;
      currentScanId = next.id;
      mountedForId = id;
      loading = false;
      error = '';
      try {
        const all = await api<ScanDetail[]>(`/api/scans?domain=${encodeURIComponent(next.domain)}`);
        if (sseViewMatches(id, 'hosts')) {
          compareOptions = (Array.isArray(all) ? all : [])
            .filter((candidate) => candidate.id !== next.id && candidate.domain === next.domain)
            .sort((a, b) => new Date(b.created_at ?? '').getTime() - new Date(a.created_at ?? '').getTime());
        }
      } catch {
        compareOptions = [];
      }
      if (sseViewMatches(id, 'hosts')) {
        ensureActiveRows(next);
        startEvents(next);
      }
    } catch (err) {
      if (sseViewMatches(id, 'hosts')) {
        loading = false;
        error = err instanceof Error ? err.message : String(err);
      }
    }
  }

  function ensureActiveRows(current: ScanDetail): void {
    scanRows.ensureForTab(current.id, activeTab);
  }

  function startEvents(current: ScanDetail): void {
    closeEvents?.();
    if (isTerminal(current.status)) return;
    closeEvents = watchEvents(id, 'hosts', {
      onProgress: (event) => {
        liveEvent = event;
      },
      onWarning: addWarning,
      onUpdate: async () => {
        const next = await api<ScanDetail>(`/api/scans/${encodeURIComponent(id)}`);
        if (sseViewMatches(id, 'hosts')) adoptScan(next);
      },
    });
  }

  function selectTab(tab: ScanTab): void {
    if (!scan) return;
    activeTab = tab;
    ensureActiveRows(scan);
  }

  async function stopScan(): Promise<void> {
    if (!scan || stopping) return;
    stopping = true;
    liveEvent = { stage: scan.status, message: 'Stop requested; waiting for the current crawl step to return.' };
    try {
      await api(`/api/scans/${encodeURIComponent(scan.id)}/stop`, { method: 'POST', body: {} });
      let next = await api<ScanDetail>(`/api/scans/${encodeURIComponent(scan.id)}`);
      for (let attempt = 0; attempt < 5 && next.status === 'crawling'; attempt += 1) {
        await new Promise((resolve) => window.setTimeout(resolve, 700));
        next = await api<ScanDetail>(`/api/scans/${encodeURIComponent(scan.id)}`);
      }
      adoptScan(next);
      if (next.status === 'crawling') showToast('Stop requested; the worker is still finishing the current crawl step.', 'info');
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      stopping = false;
    }
  }

  async function resumeScan(): Promise<void> {
    if (!scan || resuming) return;
    resuming = true;
    try {
      await api(`/api/scans/${encodeURIComponent(scan.id)}/resume`, { method: 'POST', body: {} });
      const next = await api<ScanDetail>(`/api/scans/${encodeURIComponent(scan.id)}`);
      adoptScan(next);
      ensureActiveRows(next);
      startEvents(next);
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      resuming = false;
    }
  }

  async function rescan(): Promise<void> {
    if (!scan || rescanning) return;
    rescanning = true;
    try {
      await api(`/api/scans/${encodeURIComponent(scan.id)}/rescan`, { method: 'POST', body: {} });
      const next = await api<ScanDetail>(`/api/scans/${encodeURIComponent(scan.id)}`);
      adoptScan(next);
      ensureActiveRows(next);
      startEvents(next);
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      rescanning = false;
    }
  }

  async function deleteScan(): Promise<void> {
    if (!scan) return;
    if (!(await confirmDelete())) return;
    try {
      await api(`/api/scans/${encodeURIComponent(scan.id)}`, { method: 'DELETE' });
      showToast('Scan deleted', 'info');
      window.location.hash = '#/history';
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    }
  }

  async function renderDom(): Promise<void> {
    if (!scan || rendering) return;
    const ok = window.confirm(
      "A headless browser will load up to 10 of this scan's in-scope hosts and fetch " +
        "the pages' own subresources (images, fonts, third-party scripts). That is traffic " +
        "the crawl's rate limiter never sees. Continue?",
    );
    if (!ok) return;
    rendering = true;
    try {
      const res = await api<{ browser?: string; error?: string; warnings?: string[]; hosts?: number; stored?: number }>(
        `/api/scans/${encodeURIComponent(scan.id)}/render`,
        { method: 'POST', body: {} },
      );
      if (res.browser === 'missing') {
        showToast(res.error || 'No headless browser found', 'error');
      } else {
        const warn = (res.warnings ?? []).length ? ` · ${(res.warnings ?? []).join(' · ')}` : '';
        showToast(`Render: ${res.hosts ?? 0} host(s), ${res.stored ?? 0} URL row(s)${warn}`, 'info');
      }
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      rendering = false;
    }
  }

  async function excludeHosts(current: ScanDetail, text: string, clear = false): Promise<void> {
    try {
      const next = clear
        ? await api<ScanDetail>(`/api/scans/${encodeURIComponent(current.id)}/exclude`, { method: 'DELETE' })
        : await api<ScanDetail>(`/api/scans/${encodeURIComponent(current.id)}/exclude`, {
            method: 'POST',
            body: { text },
          });
      hostFilter = clear ? 'all' : 'in_scope';
      adoptScan(next);
      if (clear) showToast('Exclusions cleared', 'info');
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
      throw err;
    }
  }

  function openReplay(target: { label: string; payload: Record<string, unknown> }): void {
    replayTarget = target;
    replayOpen = true;
  }

  function onVerifiedSecrets(next?: ScanDetail): void {
    const targetScan = next ?? scan;
    if (!targetScan) return;
    scanRows.reset(targetScan.id);
    adoptScan(targetScan);
    void scanRows.ensure(targetScan.id, 'secrets', true);
  }

  onMount(() => {
    hostFilter = 'all';
    scanWarnings = [];
    evidenceTotal = null;
    activeTab = 'hosts';
    scanRows.reset(id);
    void loadScan();
  });

  onDestroy(() => {
    closeEvents?.();
  });

  $effect(() => {
    if (mountedForId && mountedForId !== id) {
      scan = null;
      loading = true;
      error = '';
      activeTab = 'hosts';
      hostFilter = 'all';
      scanWarnings = [];
      evidenceTotal = null;
      scanRows.reset(id);
      void loadScan();
    }
  });
</script>

{#if loading && !scan}
  <section class="panel"><h2>Scan</h2><div class="muted">Loading…</div></section>
{:else if error && !scan}
  <section class="panel"><h2>Scan</h2><p class="err">{error}</p></section>
{:else if scan}
  <section class="panel">
    <h2>
      {scan.domain}
      {#if schedule.mins > 0}
        <span class="badge schedule{ schedule.paused ? ' paused' : ''}" title={schedule.paused ? 'Monitoring paused — the interval and history are kept, nothing fires until you resume' : `A fresh scan runs every ${schedule.mins} minute(s); a webhook alert fires when a run adds hosts, secrets, nuclei findings or changed JS`}>
          {schedule.paused ? '⏸ Paused' : `⏱ Every ${schedule.mins}m`}
        </span>
      {/if}
    </h2>
    <div class="muted">status: <strong>{scan.status}</strong> · id {scan.id}{#if scan.stopped_stage} · stopped at {scan.stopped_stage}{/if}</div>

    <ScheduleControl {scan} onScan={adoptScan} />

    <div class={progressClass}><i id="bar" style="width:{progressPct}%"></i></div>
    <div id="progress-msg" class="muted">{progressMessage}</div>
    {#if showStall}
      <p class="err">No progress for {Math.round(stallAge)} minute(s) — the {scan.status} worker may have been lost, for example by a server restart. Stop the run, then Resume; hosts and URLs are kept.</p>
    {/if}
    {#if scan.error && scan.error !== progressMessage}<p class="err">{scan.error}</p>{/if}

    <div class="counts">
      <span>unique <strong>{enumCounts.unique ?? scan.name_count ?? (scan.names ?? []).length}</strong></span>
      {#if enumCounts.confirmed !== undefined}<span>confirmed <strong>{enumCounts.confirmed}</strong></span>{/if}
      {#if enumCounts.sole !== undefined}<span>sole <strong>{enumCounts.sole}</strong></span>{/if}
      {#if enumCounts.resolves !== undefined}<span>resolve <strong>{enumCounts.resolves}</strong>{#if enumCounts.not_resolves} ({enumCounts.not_resolves} do not){/if}</span>{/if}
      {#if enumCounts.in_scope !== undefined}<span>in scope <strong>{enumCounts.in_scope}</strong></span>{/if}
      {#if enumCounts.out_of_scope}<span>out of scope <strong>{enumCounts.out_of_scope}</strong></span>{/if}
      {#if enumCounts.confirmed_in_scope !== undefined}<span>confirmed in scope <strong>{enumCounts.confirmed_in_scope}</strong></span>{/if}
      {#if enumCounts.sole_in_scope !== undefined}<span>sole in scope <strong>{enumCounts.sole_in_scope}</strong></span>{/if}
      {#if enumCounts.dropped_unresolvable}<span>dropped <strong>{enumCounts.dropped_unresolvable}</strong></span>{/if}
      <span>alive <strong>{liveCounts.alive ?? (scan.hosts ?? []).filter((host) => host.status === 'alive').length}</strong></span>
      <span>in-scope <strong>{scope.alive_in_scope ?? '—'}</strong></span>
      <span>oos alive <strong>{scope.alive_out_of_scope ?? 0}</strong></span>
      <span>dead <strong>{liveCounts.dead ?? (scan.hosts ?? []).filter((host) => host.status === 'dead').length}</strong></span>
      <span>no_http <strong>{liveCounts.no_http ?? (scan.hosts ?? []).filter((host) => host.status === 'no_http').length}</strong></span>
      <span>dangling <strong>{liveCounts.dangling ?? (scan.hosts ?? []).filter((host) => host.status === 'dangling').length}</strong></span>
      <span>dns_only <strong>{liveCounts.dns_only ?? (scan.hosts ?? []).filter((host) => host.status === 'dns_only').length}</strong></span>
    </div>

    <div class="actions">
      {#if canOpenURI}<a class="btn" href="#/scan/{scan.id}/urls">URI crawl →</a>{/if}
      {#if running}<button type="button" class="secondary" id="stop-btn" disabled={stopping} onclick={() => void stopScan()}>{stopping ? 'Stopping…' : 'Stop'}</button>{/if}
      {#if canResume}<button type="button" id="resume-btn" disabled={resuming} onclick={() => void resumeScan()}>{resuming ? 'Resuming…' : 'Resume'}</button>{/if}
      {#if canRescan}<button type="button" id="rescan-btn" class="secondary" title="Re-run subdomain + URI scan and merge new data" disabled={rescanning} onclick={() => void rescan()}>{rescanning ? 'Rescanning…' : 'Scan again'}</button>{/if}
      <a class="btn secondary" href="/api/scans/{scan.id}/stream">Stream</a>
      <a class="btn secondary" href="#/scan/{scan.id}/authdiff" title="Opt-in differential replay results (potential broken access control)">Auth diff</a>
      <a class="btn secondary" href="#/scan/{scan.id}/signals" title="Passive findings — headers, cookies, DOM sinks, exposed files, API specs — plus anything the opt-in confirmation pass proved.">Signals</a>
      <button type="button" class="secondary" id="replay-btn" title="Send verified routes and request skeletons through a local HTTP proxy you control (httpx, Burp, mitmproxy…). Loopback addresses only." onclick={() => { replayTarget = null; replayOpen = true; }}>Proxy replay</button>
      <button
        type="button"
        class="secondary"
        id="render-btn"
        disabled={!inScopeAlive || rendering}
        title={inScopeAlive ? "Build the DOM a headless browser would build for up to 10 in-scope hosts and store the URLs it names. The browser fetches the page's own subresources at a rate the crawl's limiter never sees, so this is a manual action." : 'No in-scope alive host to render'}
        onclick={() => void renderDom()}
      >{rendering ? 'Rendering…' : 'Render DOM'}</button>

      {#if compareOptions.length}
        <label class="export-picker">
          <span class="muted">Compare…</span>
          <select id="compare-select" aria-label="Compare with another scan of this domain" bind:value={compareValue} onchange={(event) => {
            const other = (event.currentTarget as HTMLSelectElement).value;
            if (other) window.location.hash = `#/scan/${currentScanId}/diff?other=${other}`;
          }}>
            <option value="">pick a run</option>
            {#each compareOptions as option (option.id)}
              <option value={option.id}>{fmtTime(option.created_at)} · {option.status}</option>
            {/each}
          </select>
        </label>
      {/if}

      <label class="export-picker">
        <span class="muted">Export</span>
        <select
          id="export-select"
          aria-label="Export scan data"
          value={exporting}
          onchange={(event) => {
            const format = (event.currentTarget as HTMLSelectElement).value;
            if (!format) return;
            exporting = format;
            window.location.href = `/api/scans/${currentScanId}/export?format=${format}`;
            showToast(`Exporting ${format}...`, 'info');
            window.setTimeout(() => { exporting = ''; compareValue = compareValue; }, 0);
            (event.currentTarget as HTMLSelectElement).value = '';
          }}
        >
          <option value="">Choose format…</option>
          <option value="json">JSON</option>
          <option value="names">Names</option>
          <option value="alive">In-scope alive</option>
          <option value="alive-all">All alive</option>
          <option value="excluded">Excluded</option>
          <option value="urls">In-scope URLs</option>
          <option value="urls-all">All URLs</option>
          <option value="js">In-scope JS</option>
          <option value="routes">JS route candidates</option>
          <option value="takeovers">Subdomain takeovers</option>
          <option value="cnames">CNAME records</option>
          <option value="params">All parameters</option>
          <option value="params-wordlist">Parameter wordlist</option>
          <option value="skeletons">Request skeletons</option>
          <option value="openapi">OpenAPI 3.0</option>
          <option value="postman">Postman collection (v2.1)</option>
          <option value="routes-verified">Verified routes</option>
          <option value="secrets">All secrets (plain text, unmasked)</option>
          <option value="secrets-high">High-severity secrets</option>
          <option value="secrets-signal">Signal secrets (typed, non-noise)</option>
        </select>
      </label>

      {#if canRescan}<button type="button" class="danger" id="delete-btn" title="Delete scan and all its data" onclick={() => void deleteScan()}>Delete</button>{/if}
    </div>

    {#if arr(scan.warnings).length}<p class="muted">{arr(scan.warnings).join(' · ')}</p>{/if}
    {#each persistedWarnings as warning (warning)}<div class="scan-banner" role="alert"><span aria-hidden="true">⚠</span> {warning}</div>{/each}
    {#if droppedNote}<div class="scan-banner" role="alert"><span aria-hidden="true">⚠</span> {droppedNote}</div>{/if}

    <div class="tabs" id="scan-tabs">
      <button type="button" data-tab="hosts" class:active={activeTab === 'hosts'} onclick={() => selectTab('hosts')}>Hosts <span class="badge count">{hostsBadge}</span></button>
      <button type="button" data-tab="params" class:active={activeTab === 'params'} disabled={!hasStoredRows} title={!hasStoredRows ? 'No stored rows yet' : undefined} onmouseenter={() => warmTab('params')} onfocus={() => warmTab('params')} onclick={() => selectTab('params')}>Parameters <span class="badge count">{paramsBadge}</span></button>
      <button type="button" data-tab="secrets" class:active={activeTab === 'secrets'} disabled={!hasStoredRows} title={!hasStoredRows ? 'No stored rows yet' : undefined} onmouseenter={() => warmTab('secrets')} onfocus={() => warmTab('secrets')} onclick={() => selectTab('secrets')}>Secrets <span class="badge count">{secretsBadge}</span></button>
      <button type="button" data-tab="tls" class:active={activeTab === 'tls'} onmouseenter={() => warmTab('tls')} onfocus={() => warmTab('tls')} onclick={() => selectTab('tls')}>TLS</button>
      <button type="button" data-tab="nuclei" class:active={activeTab === 'nuclei'} onmouseenter={() => warmTab('nuclei')} onfocus={() => warmTab('nuclei')} onclick={() => selectTab('nuclei')}>Nuclei</button>
      <button type="button" data-tab="auth" class:active={activeTab === 'auth'} title="What authorises testing this domain: security.txt, platform scope dumps, disclose.io registry, own-site disclosure pages" onmouseenter={() => warmTab('auth')} onfocus={() => warmTab('auth')} onclick={() => selectTab('auth')}>Authorization</button>
      <button type="button" data-tab="evidence" class:active={activeTab === 'evidence'} title="Independent evidence: OpenAPI/Swagger operations and targeted Wayback historical URLs, with an explicit gated verifier" onmouseenter={() => warmTab('evidence')} onfocus={() => warmTab('evidence')} onclick={() => selectTab('evidence')}>Evidence <span class="badge count">{evidenceTotal ?? scan.evidence_count ?? 0}</span></button>
      <button type="button" data-tab="modules" class:active={activeTab === 'modules'} title="Source-map original identifiers and one-hop webpack export/import bindings" onmouseenter={() => warmTab('modules')} onfocus={() => warmTab('modules')} onclick={() => selectTab('modules')}>Modules</button>
    </div>

    <div id="tab-content">
      {#if activeTab === 'hosts'}
        <HostsTab
          {scan}
          hosts={scanRows.rows('hosts')}
          loading={scanRows.loading('hosts')}
          filter={hostFilter}
          onFilter={(value) => (hostFilter = value)}
          onExclude={excludeHosts}
        />
      {:else if activeTab === 'params'}
        <RouteView spec={ParamsTabLazy as LazySpec<Record<string, unknown>>} props={{
          scan,
          params: scanRows.rows('params'),
          loading: scanRows.loading('params'),
          typeFilter: paramTypeFilter,
          boundFilter: paramBound,
          kindFilter: paramKind,
          verifiedMethodsOnly: paramVerifiedMethods,
          groupByHost: paramGroup === 'host',
          onTypeFilter: (value: string) => (paramTypeFilter = value),
          onBoundFilter: (value: string) => (paramBound = value),
          onKindFilter: (value: string) => (paramKind = value),
          onVerifiedMethods: () => (paramVerifiedMethods = !paramVerifiedMethods),
          onGroup: (value: string) => (paramGroup = value),
          openTarget: openReplay,
        }} />
      {:else if activeTab === 'secrets'}
        <RouteView spec={SecretsTabLazy as LazySpec<Record<string, unknown>>} props={{
          scan,
          secrets: scanRows.rows('secrets'),
          loading: scanRows.loading('secrets'),
          severity: secretSeverity,
          groupByValue: secretGroup === 'value',
          onSeverity: (value: string) => (secretSeverity = secretSeverityToggle(secretSeverity, value)),
          onGroup: (value: string) => (secretGroup = value === 'value' ? 'value' : 'row'),
          onVerified: onVerifiedSecrets,
        }} />
      {:else if activeTab === 'tls'}
        <RouteView spec={TlsTabLazy as LazySpec<Record<string, unknown>>} props={{ hosts: scanRows.rows('hosts'), loading: scanRows.loading('hosts') }} />
      {:else if activeTab === 'nuclei'}
        <RouteView spec={NucleiTabLazy as LazySpec<Record<string, unknown>>} props={{ scan, severity: nucleiSeverity, onSeverity: (value: string) => (nucleiSeverity = value) }} />
      {:else if activeTab === 'auth'}
        <RouteView spec={AuthTabLazy as LazySpec<Record<string, unknown>>} props={{ domain: scan.domain }} />
      {:else if activeTab === 'evidence'}
        <RouteView spec={EvidenceTabLazy as LazySpec<Record<string, unknown>>} props={{ scanId: scan.id, onTotal: (total: number) => (evidenceTotal = total) }} />
      {:else if activeTab === 'modules'}
        <RouteView spec={ModulesTabLazy as LazySpec<Record<string, unknown>>} props={{
          maps: scanRows.rows('sourcenames'),
          bindings: scanRows.rows('moduleexports'),
          mapsLoading: scanRows.loading('sourcenames'),
          bindingsLoading: scanRows.loading('moduleexports'),
        }} />
      {/if}
    </div>
  </section>
{/if}

{#if replayOpen}<RouteView spec={ReplayModalLazy as LazySpec<Record<string, unknown>>} props={{ open: replayOpen, scanId: id, target: replayTarget }} />{/if}
<ConfirmDialog bind:options={confirmOptions} {resolveConfirm} />
