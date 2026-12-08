<script lang="ts">
  import { onDestroy, onMount, tick } from 'svelte';
  import { api } from '../lib/api';
  import { ACTIVE_STATUS, arr, fmtNum, isTerminal, progressAgeMin, progressMode, progressWidth } from '../lib/format';
  import { replayThroughProxy } from '../lib/replay';
  import { sseViewMatches, watchEvents } from '../lib/scan-events';
  import { showToast } from '../lib/toast';
  import type { ProgressFrame } from '../lib/types';
  import type { ScanDetail, UrlPage, UrlRow } from '../lib/scan-types';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';
  import ReplayModal from '../components/ReplayModal.svelte';

  const URL_FILTERS = [
    ['in_scope', 'in_scope'],
    ['out_of_scope', 'out_of_scope'],
    ['all', 'all'],
    ['page', 'page'],
    ['js', 'js'],
    ['other', 'other'],
    ['route', 'JS route candidates'],
    ['verified', 'Verified routes'],
    ['unverified', 'Unverified routes'],
    ['config-probe', 'Config probes'],
    ['ws-discovery', 'WS / realtime'],
  ] as const;

  let { id }: { id: string } = $props();

  let scan = $state<ScanDetail | null>(null);
  let pageData = $state<UrlPage | null>(null);
  let loading = $state(true);
  let error = $state('');
  let urlFilter = $state('in_scope');
  let urlSort = $state('count_desc');
  let urlSearch = $state('');
  let draftSearch = $state('');
  let urlPage = $state(0);
  let urlPageSize = $state(100);
  // Off = the server's per-host cap (200 rows); on = every URL of a host.
  let showAllPerHost = $state(false);
  let liveEvent = $state<ProgressFrame | null>(null);
  let urlExcludeText = $state('');
  let applyingExclusions = $state(false);
  let clearingCrawl = $state(false);
  let startingCrawl = $state(false);
  let stopping = $state(false);
  let resuming = $state(false);
  let busyReplayUrl = $state('');
  let replayOpen = $state(false);
  let replayTarget: { label: string; payload: Record<string, unknown> } | null = $state(null);
  let confirmOptions: { title: string; detail?: string; confirmLabel?: string } | null = $state(null);
  let confirmResolver: ((value: boolean) => void) | null = null;
  let closeEvents: (() => void) | null = null;
  let searchTimer: number | undefined;
  let mountedForId = $state('');
  let searchInput: HTMLInputElement | undefined = $state(undefined);
  let suppressSearchInput = $state(false);
  // Monotonic refresh stamp: rapid filter/page/search changes race;
  // only the newest response may paint (older ones are dropped).
  let refreshSeq = 0;

  let crawlUnlimited = $state(false);
  let crawlNuclei = $state(true);
  let crawlIgnoreRobots = $state(false);
  let crawlExternalScripts = $state(false);
  let crawlArchivedBundles = $state(false);
  let crawlAuthDiff = $state(false);
  let crawlVerifySecrets = $state(false);
  let crawlProbeWs = $state(false);
  let crawlConfirmSignals = $state(false);
  let togglesInitializedFor = $state('');

  const urls = $derived(pageData?.items ?? []);
  const crawlCounts = $derived(scan?.crawl?.counts ?? {});
  const urlScope = $derived(scan?.url_scope ?? {});
  const hosts = $derived(scan?.hosts ?? []);
  const hostExcluded = $derived(arr(scan?.excluded));
  const urlExcluded = $derived(arr(scan?.url_excluded));
  const inScopeAlive = $derived(scan?.scope?.alive_in_scope ?? hosts.filter((host) => host.status === 'alive' && !host.out_of_scope).length);
  const sourceFilterActive = $derived(urlFilter === 'config-probe' || urlFilter === 'ws-discovery');
  const urlsByHost = $derived.by(() => {
    const map = new Map<string, UrlRow[]>();
    for (const url of urls) {
      const host = url.host || hostFromUrl(url.url);
      map.set(host, [...(map.get(host) ?? []), url]);
    }
    return map;
  });
  const grouped = $derived(pageData?.group_by === 'host');
  const hostOffset = $derived(pageData?.offset ?? 0);
  const pageHosts = $derived(urlsByHost.size);
  const hostTotal = $derived(grouped ? (pageData?.total ?? 0) : 0);
  const lastHostPage = $derived(grouped && hostOffset + pageHosts >= hostTotal);
  const crawling = $derived(scan?.status === 'crawling');
  const canCrawl = $derived(Boolean(scan && inScopeAlive > 0 && (scan.status === 'done' || scan.status === 'error' || scan.status === 'stopped' || scan.status === 'cancelled')));
  const canResumeCrawl = $derived(Boolean(scan && (scan.status === 'stopped' || scan.status === 'cancelled') && (scan.stopped_stage === 'crawling' || (urlScope.total ?? 0) > 0)));
  const canClear = $derived(Boolean(scan && !crawling && ((urlScope.total ?? 0) > 0 || urlExcluded.length > 0 || Boolean(scan.crawl))));
  const progressPct = $derived(liveEvent?.pct ?? scan?.progress?.pct ?? progressWidth(scan?.status ?? ''));
  const progressMessage = $derived(liveEvent?.message ?? scan?.progress?.message ?? '');
  const progressClass = $derived(`progress ${progressMode(liveEvent?.stage ?? scan?.status ?? '')}${scan && ACTIVE_STATUS.has(scan.status) && progressAgeMin(scan) > 1 ? ' progress-stalled' : ''}`);
  const stallAge = $derived(scan ? progressAgeMin(scan) : 0);
  const showStall = $derived(Boolean(scan && ACTIVE_STATUS.has(scan.status) && stallAge >= 3));
  const sortLabel = $derived(urlSort === 'count_asc' ? 'fewest URIs' : 'most URIs');

  function hostFromUrl(value: string): string {
    try {
      return new URL(value).host;
    } catch {
      return 'unknown host';
    }
  }

  function confirmClear(): Promise<boolean> {
    return new Promise((resolve) => {
      confirmResolver = resolve;
      confirmOptions = {
        title: 'Clear crawl data?',
        detail: 'All crawled URLs, route candidates and URI exclusions for this scan are removed.',
        confirmLabel: 'Delete',
      };
    });
  }

  function resolveConfirm(value: boolean): void {
    const resolve = confirmResolver;
    confirmResolver = null;
    resolve?.(value);
  }

  async function loadScan(): Promise<void> {
    // Capture the scan id at request start: the `id` prop is re-read live
    // after each await, so gating on it alone would let a slow response
    // for scan A paint (or error) over scan B after a hash switch.
    const loadId = id;
    try {
      const next = await api<ScanDetail>(`/api/scans/${encodeURIComponent(loadId)}`);
      if (!sseViewMatches(loadId, 'urls') || id !== loadId) return;
      scan = next;
      mountedForId = loadId;
      urlExcludeText = arr(next.url_excluded).join('\n');
      initToggles(next);
      await refreshUris(next, urlPage);
      if (!sseViewMatches(loadId, 'urls') || id !== loadId) return;
      loading = false;
      error = '';
      // Subscribe for every non-terminal scan, not only `crawling`:
      // opening the URI page during enumerate/probe must still stream
      // progress and refresh into the crawl when it starts. (Terminal
      // scans get no stream — nothing will ever arrive.)
      if (!isTerminal(next.status)) startEvents();
    } catch (err) {
      if (sseViewMatches(loadId, 'urls') && id === loadId) {
        loading = false;
        error = err instanceof Error ? err.message : String(err);
      }
    }
  }

  function initToggles(current: ScanDetail): void {
    const key = `${current.id}:${current.status}:${current.options?.unlimited}:${current.options?.skip_nuclei}`;
    if (togglesInitializedFor === key) return;
    togglesInitializedFor = key;
    crawlUnlimited = current.options?.unlimited === true;
    crawlNuclei = current.options?.skip_nuclei !== true;
    crawlIgnoreRobots = current.options?.ignore_robots === true;
    crawlExternalScripts = current.options?.fetch_external_scripts === true;
    crawlArchivedBundles = current.options?.archived_bundles === true;
    crawlAuthDiff = current.options?.auth_diff === true;
    crawlVerifySecrets = current.options?.verify_secrets === true;
    crawlProbeWs = current.options?.probe_websockets === true;
    crawlConfirmSignals = current.options?.confirm_signals === true;
  }

  async function refreshUris(current: ScanDetail, page = urlPage): Promise<void> {
    urlPage = page;
    // Capture the scan id at request start, like loadScan: the seq stamp
    // still arbitrates same-scan races, and this snapshot arbitrates
    // scan switches (refreshUris is also called with a stale `current`
    // scan object straight after an id change).
    const loadId = current.id;
    const seq = ++refreshSeq;
    const params = new URLSearchParams({
      offset: String(page * urlPageSize),
      limit: String(urlPageSize),
      filter: urlFilter,
      q: urlSearch,
      group: 'host',
      sort: urlSort,
    });
    if (showAllPerHost) params.set('per_host', '0');
    try {
      const next = await api<UrlPage>(`/api/scans/${encodeURIComponent(loadId)}/urls?${params.toString()}`);
      if (seq !== refreshSeq || !sseViewMatches(loadId, 'urls') || id !== loadId) return; // superseded or navigated away
      pageData = next;
      await tick();
      if (!suppressSearchInput && searchInput && document.activeElement === searchInput) {
        // Restore the caret where the user left it, not always the end of
        // the (possibly re-rendered) value.
        const savedStart = searchInput.selectionStart ?? searchInput.value.length;
        const savedEnd = searchInput.selectionEnd ?? savedStart;
        searchInput.focus();
        searchInput.setSelectionRange(savedStart, savedEnd);
      }
    } finally {
      // Runs on the dropped-response early return too: a stale suppress
      // flag would otherwise block caret restore on the next refresh.
      suppressSearchInput = false;
    }
  }

  async function refreshCurrent(page = urlPage): Promise<void> {
    if (!scan) return;
    // Snapshot which scan this refresh belongs to: a failure that lands
    // after the user switched scans must not paint its error over the
    // new scan (refreshUris already drops the paint; this drops the
    // error state too).
    const loadId = scan.id;
    try {
      await refreshUris(scan, page);
      if (id === loadId) error = '';
    } catch (err) {
      if (id === loadId) error = err instanceof Error ? err.message : String(err);
    }
  }

  function startEvents(): void {
    closeEvents?.();
    // Capture the scan id at subscription start: the stream belongs to
    // that scan even if onUpdate fires after the user switched scans
    // (watchEvents itself also gates on its captured id via
    // sseViewMatches; the snapshot check below keeps this handler's own
    // paints gated on the same id).
    const loadId = id;
    closeEvents = watchEvents(loadId, 'urls', {
      onProgress: (event) => {
        if (id !== loadId) return;
        liveEvent = event;
      },
      onUpdate: async () => {
        const next = await api<ScanDetail>(`/api/scans/${encodeURIComponent(loadId)}`);
        if (!sseViewMatches(loadId, 'urls') || id !== loadId) return;
        scan = next;
        liveEvent = null;
        initToggles(next);
        await refreshUris(next, urlPage);
      },
    });
  }

  function setFilter(value: string): void {
    urlFilter = value;
    void refreshCurrent(0);
  }

  function setSort(value: string): void {
    urlSort = value;
    void refreshCurrent(0);
  }

  function setPageSize(value: number): void {
    urlPageSize = value;
    void refreshCurrent(0);
  }

  function previousPage(): void {
    if (urlPage > 0) void refreshCurrent(urlPage - 1);
  }

  function nextPage(): void {
    void refreshCurrent(urlPage + 1);
  }

  function onSearchInput(): void {
    if (searchTimer) window.clearTimeout(searchTimer);
    searchTimer = window.setTimeout(() => {
      urlSearch = draftSearch.trim();
      suppressSearchInput = true;
      void refreshCurrent(0);
    }, 300);
  }

  function onSearchSubmit(event: SubmitEvent): void {
    event.preventDefault();
    if (searchTimer) window.clearTimeout(searchTimer);
    urlSearch = draftSearch.trim();
    suppressSearchInput = true;
    void refreshCurrent(0);
  }

  async function adopt(next: ScanDetail): Promise<void> {
    scan = next;
    urlExcludeText = arr(next.url_excluded).join('\n');
    initToggles(next);
    await refreshUris(next, 0);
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
      scan = next;
      liveEvent = null;
      initToggles(next);
      await refreshUris(next, urlPage);
      if (next.status === 'crawling') showToast('Stop requested; the worker is still finishing the current crawl step.', 'info');
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      stopping = false;
    }
  }

  async function resumeCrawl(): Promise<void> {
    if (!scan || resuming) return;
    resuming = true;
    try {
      await api(`/api/scans/${encodeURIComponent(scan.id)}/resume`, { method: 'POST', body: {} });
      startEvents();
      const next = await api<ScanDetail>(`/api/scans/${encodeURIComponent(scan.id)}`);
      scan = next;
      liveEvent = null;
      initToggles(next);
      await refreshUris(next, urlPage);
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      resuming = false;
    }
  }

  async function clearCrawl(): Promise<void> {
    if (!scan || clearingCrawl) return;
    if (!(await confirmClear())) return;
    clearingCrawl = true;
    try {
      const next = await api<ScanDetail>(`/api/scans/${encodeURIComponent(scan.id)}/crawl`, { method: 'DELETE' });
      urlFilter = 'in_scope';
      await adopt(next);
      showToast('Crawl data cleared', 'info');
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      clearingCrawl = false;
    }
  }

  async function applyUrlExclusions(): Promise<void> {
    if (!scan || applyingExclusions) return;
    applyingExclusions = true;
    try {
      const next = await api<ScanDetail>(`/api/scans/${encodeURIComponent(scan.id)}/exclude-urls`, {
        method: 'POST',
        body: { text: urlExcludeText },
      });
      urlFilter = 'in_scope';
      await adopt(next);
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      applyingExclusions = false;
    }
  }

  async function clearUrlExclusions(): Promise<void> {
    if (!scan || applyingExclusions) return;
    applyingExclusions = true;
    try {
      const next = await api<ScanDetail>(`/api/scans/${encodeURIComponent(scan.id)}/exclude-urls`, { method: 'DELETE' });
      urlFilter = 'in_scope';
      urlExcludeText = '';
      await adopt(next);
      showToast('URI exclusions cleared', 'info');
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      applyingExclusions = false;
    }
  }

  async function startCrawl(): Promise<void> {
    if (!scan || startingCrawl) return;
    startingCrawl = true;
    try {
      await api(`/api/scans/${encodeURIComponent(scan.id)}/crawl`, {
        method: 'POST',
        body: {
          unlimited: crawlUnlimited,
          ignore_robots: crawlIgnoreRobots,
          fetch_external_scripts: crawlExternalScripts,
          archived_bundles: crawlArchivedBundles,
          auth_diff: crawlAuthDiff,
          verify_secrets: crawlVerifySecrets,
          probe_websockets: crawlProbeWs,
          confirm_signals: crawlConfirmSignals,
          nuclei: crawlNuclei,
        },
      });
      urlFilter = 'in_scope';
      startEvents();
      const next = await api<ScanDetail>(`/api/scans/${encodeURIComponent(scan.id)}`);
      scan = next;
      liveEvent = null;
      initToggles(next);
      await refreshUris(next, 0);
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      startingCrawl = false;
    }
  }

  async function replayUrl(event: MouseEvent, url: string): Promise<void> {
    if (event.shiftKey || event.altKey) {
      replayTarget = { payload: { urls: [url] }, label: url };
      replayOpen = true;
      return;
    }
    busyReplayUrl = url;
    try {
      await replayThroughProxy(scan?.id ?? id, { urls: [url] });
    } finally {
      busyReplayUrl = '';
    }
  }

  onMount(() => {
    mountedForId = id;
    urlFilter = 'in_scope';
    urlPage = 0;
    void loadScan();
  });

  onDestroy(() => {
    closeEvents?.();
    if (searchTimer) window.clearTimeout(searchTimer);
  });

  $effect(() => {
    if (mountedForId && mountedForId !== id) {
      // Close the prior scan's stream even when the new scan is terminal
      // (loadScan then subscribes nothing): a left-open EventSource would
      // keep refreshing against the old scan id indefinitely. Also cancel
      // a pending search debounce — it would otherwise fire against the
      // new scan with the old scan's draft text.
      closeEvents?.();
      closeEvents = null;
      if (searchTimer) window.clearTimeout(searchTimer);
      searchTimer = undefined;
      scan = null;
      pageData = null;
      loading = true;
      error = '';
      liveEvent = null;
      urlSearch = '';
      draftSearch = '';
      urlFilter = 'in_scope';
      urlPage = 0;
      togglesInitializedFor = '';
      // Stamp before loading (mirroring DiffView): if the hash bounces
      // A→B→A while B's load is still pending, mountedForId already reads
      // B, so returning to A refetches instead of sticking on Loading…
      // (without the stamp it still read A and the effect no-oped).
      mountedForId = id;
      void loadScan();
    }
  });
</script>

{#snippet toggleButton(label: string, value: boolean, onToggle: () => void, title: string)}
  <button
    type="button"
    class="secondary"
    class:active={value}
    data-on={value ? '1' : '0'}
    {title}
    onclick={onToggle}
  >{label}: {value ? 'on' : 'off'}</button>
{/snippet}

{#if loading && !scan}
  <section class="panel"><h2>URI crawl</h2><div class="muted">Loading…</div></section>
{:else if error && !scan}
  <section class="panel"><h2>URI crawl</h2><p class="err">{error}</p></section>
{:else if scan}
  <section class="panel">
    <div class="actions" style="margin-bottom:0.75rem">
      <a class="btn secondary" href="#/scan/{scan.id}">← Hosts</a>
    </div>
    <h2>URI crawl — {scan.domain}</h2>
    <div class="muted">status: <strong>{scan.status}</strong> · id {scan.id}{#if scan.crawl?.mode} · mode {scan.crawl.mode}{/if}{#if scan.stopped_stage} · stopped at {scan.stopped_stage}{/if}</div>
    <div class={progressClass}><i id="bar" style="width:{progressPct}%"></i></div>
    <div id="progress-msg" class="muted">{progressMessage}</div>
    {#if showStall}
      <p class="err">No progress for {Math.round(stallAge)} minute(s) — the {scan.status} worker may have been lost, for example by a server restart. Stop the run, then Resume; hosts and URLs are kept.</p>
    {/if}
    {#if scan.error && scan.error !== progressMessage}<p class="err">{scan.error}</p>{/if}
    {#if error && pageData}<p class="err">{error}</p>{/if}

    <div class="counts">
      <span>targets <strong>{inScopeAlive}</strong></span>
      <span>urls <strong>{crawlCounts.urls ?? urlScope.total ?? 0}</strong></span>
      <span>in-scope <strong>{urlScope.in_scope ?? urls.filter((url) => !url.out_of_scope).length}</strong></span>
      <span>oos <strong>{urlScope.excluded_count ?? 0}</strong></span>
      <span>js in-scope <strong>{urlScope.js_in_scope ?? 0}</strong></span>
      <span>JS endpoints <strong>{urlScope.route_candidates ?? 0}</strong>{#if urlScope.route_candidate_rows && urlScope.route_candidate_rows !== urlScope.route_candidates} <span class="muted">({fmtNum(urlScope.route_candidate_rows)} sightings)</span>{/if}</span>
    </div>

    <div class="scope-box crawl-box">
      <div class="field">URI crawl ({inScopeAlive} in-scope alive host(s))</div>
      <div class="actions" id="crawl-actions">
        <button type="button" id="crawl-start" disabled={!canCrawl || startingCrawl} onclick={() => void startCrawl()}>{startingCrawl ? 'Starting…' : 'Crawl (unlimited)'}</button>
        {@render toggleButton('Unlimited nuclei + enum', crawlUnlimited, () => (crawlUnlimited = !crawlUnlimited), "Lift the nuclei target cap, the nuclei stage timeout and the enumeration's per-source timeout. The crawl itself is always unlimited.")}
        {@render toggleButton('Run nuclei', crawlNuclei, () => (crawlNuclei = !crawlNuclei), 'Run the nuclei vulnerability pass after the crawl. Off skips it — URLs, parameters and secrets from the crawl are unaffected.')}
        {@render toggleButton('Ignore robots', crawlIgnoreRobots, () => (crawlIgnoreRobots = !crawlIgnoreRobots), 'Fetch paths robots.txt disallows. Off by default — only turn this on for a target you are authorised to test. Saved on the scan when you start a crawl.')}
        {@render toggleButton('Third-party JS', crawlExternalScripts, () => (crawlExternalScripts = !crawlExternalScripts), "Fetch the cross-host scripts pages reference and analyse them for routes, params and secrets. Off by default: it sends requests to hosts outside your target's scope. Saved on the scan when you start a crawl.")}
        {@render toggleButton('Archived bundles', crawlArchivedBundles, () => (crawlArchivedBundles = !crawlArchivedBundles), "Fetch the domain's archived JS/JSON captures from the Wayback Machine and analyse them — slower, but it finds credentials rotated out of the live bundles. Saved on the scan when you start a crawl.")}
        {@render toggleButton('Auth diff', crawlAuthDiff, () => (crawlAuthDiff = !crawlAuthDiff), "After route verification, replay every verified route with the scan's auth config and a second identity — the secondary (low-priv) role when the scan has one, an unauthenticated client otherwise. Endpoints answering both identically are flagged potential_bac (admin-rated review, never auto-confirmed). Off by default.")}
        {@render toggleButton('Verify secrets', crawlVerifySecrets, () => (crawlVerifySecrets = !crawlVerifySecrets), 'After the crawl, run safe read-only live checks against high-signal credentials found in JS (GitHub, Slack, Stripe, Google keys). Off by default — the tool never uses a found key unless you ask. Saved on the scan when you start a crawl.')}
        {@render toggleButton('Probe WS', crawlProbeWs, () => (crawlProbeWs = !crawlProbeWs), 'After the crawl, open the WebSocket handshake at each ws-discovery endpoint and record the verdict (connected / auth_required / refused / tls_error). No frame is ever sent. Off by default — opening a socket is active probing.')}
        {@render toggleButton('Confirm signals', crawlConfirmSignals, () => (crawlConfirmSignals = !crawlConfirmSignals), 'Passive signal findings are always collected from responses already fetched. This adds the active requests: each collected query parameter and a sample of alive in-scope URLs are replayed once with a harmless canary (GET only, jsscan + 8 hex chars) to confirm reflection, open redirect, CORS and cache behaviour. Capped at 40 params / 20 redirect / 1 CORS per host / 15 cache probes. Off by default.')}
        <button type="button" class="secondary" id="clear-crawl-btn" disabled={!canClear || clearingCrawl} onclick={() => void clearCrawl()}>{clearingCrawl ? 'Clearing…' : 'Clear crawl'}</button>
        {#if crawling}<button type="button" class="secondary" id="stop-btn" disabled={stopping} onclick={() => void stopScan()}>{stopping ? 'Stopping…' : 'Stop'}</button>{/if}
        {#if canResumeCrawl}<button type="button" id="resume-btn" disabled={resuming} onclick={() => void resumeCrawl()}>{resuming ? 'Resuming…' : 'Resume'}</button>{/if}
        <span class="muted">{crawling ? 'Crawling…' : canCrawl ? 'Same-host spider, no caps' : 'Need in-scope alive hosts'}</span>
      </div>
    </div>

    <div class="actions">
      <a class="btn secondary" href="/api/scans/{scan.id}/export?format=urls">Export in-scope urls</a>
      <a class="btn secondary" href="/api/scans/{scan.id}/export?format=urls-all">Export all urls</a>
      <a class="btn secondary" href="/api/scans/{scan.id}/export?format=js">Export in-scope js</a>
      <a class="btn secondary" href="/api/scans/{scan.id}/export?format=routes">Export JS route candidates</a>
      <a class="btn secondary" href="/api/scans/{scan.id}/export?format=routes-verified">Export verified routes</a>
      <a class="btn secondary" href="/api/scans/{scan.id}/export?format=params">Export all params</a>
      <a class="btn secondary" href="/api/scans/{scan.id}/export?format=params-wordlist">Export param wordlist</a>
      <a class="btn secondary" href="/api/scans/{scan.id}/export?format=secrets-high" title="Critical and high severity rows only — verbatim values, for triage. For typed signal findings use “Export signal secrets”; for the full forensic dump use the export picker.">Export high-severity secrets</a>
    </div>

    <div class="scope-box">
      <div class="field">Out of scope from hosts page</div>
      <p class="muted" style="margin:0.35rem 0 0.75rem">
        {#if hostExcluded.length}
          {hostExcluded.length} host(s) excluded on the Hosts tab — their URLs are hidden from the in-scope list here.
        {:else}
          None — set host OOS on the Hosts tab first.
        {/if}
      </p>
      {#if hostExcluded.length}<div style="margin:0 0 0.75rem">{#each hostExcluded as host (host)}<span class="tag">{host}</span> {/each}</div>{/if}
      <div class="counts" style="margin:0 0 0.75rem">
        <span>urls total <strong>{urlScope.total ?? 0}</strong></span>
        <span>in scope <strong>{urlScope.in_scope ?? 0}</strong></span>
        <span>hidden by scope <strong>{urlScope.excluded_count ?? 0}</strong></span>
      </div>
      <label class="field">Extra URI / host exclusions
        <textarea id="url-exclude-text" rows="5" placeholder={"Full URLs or bare hostnames, one per line\nhttps://app.example.com/logout\nold.example.com"} bind:value={urlExcludeText}></textarea>
      </label>
      <div class="actions">
        <button type="button" class="secondary" id="url-exclude-btn" disabled={applyingExclusions} onclick={() => void applyUrlExclusions()}>{applyingExclusions ? 'Applying…' : 'Remove out of scope'}</button>
        <button type="button" class="secondary" id="clear-url-exclude-btn" disabled={!urlExcluded.length || applyingExclusions} onclick={() => void clearUrlExclusions()}>Clear URI exclusions</button>
        <span class="muted">{urlExcluded.length ? `${urlExcluded.length} extra URI exclusion(s)` : 'Host OOS above is already applied; a bare hostname works here too'}</span>
      </div>
    </div>

    <div class="filters" id="url-filters">
      {#each URL_FILTERS as [value, label] (value)}
        <button type="button" data-uf={value} class:active={urlFilter === value} onclick={() => setFilter(value)}>{label}</button>
      {/each}
    </div>
    {#if sourceFilterActive}
      <p class="muted">Source filter — {urlFilter === 'config-probe' ? 'paths the crawl probed from its built-in config list' : 'WebSocket / EventSource endpoints found in scripts'}, filtered on the server before paging.</p>
    {/if}

    <div class="filters" id="url-sort">
      <span class="muted" style="align-self: center;">Sort</span>
      <button type="button" data-usort="count_desc" class:active={urlSort === 'count_desc'} onclick={() => setSort('count_desc')}>Most URIs</button>
      <button type="button" data-usort="count_asc" class:active={urlSort === 'count_asc'} onclick={() => setSort('count_asc')}>Fewest URIs</button>
    </div>

    {#if urlFilter === 'route' || (crawlCounts.route ?? 0) > 0}
      <p class="muted">JS route candidates are unverified strings extracted from in-scope scripts. Relative paths stay unresolved; the source column identifies the script. Review scope and API base before testing.</p>
    {/if}

    <form class="uri-search" id="url-search-form" onsubmit={onSearchSubmit}>
      <input type="search" name="q" placeholder="Search URI, host, or title" bind:this={searchInput} bind:value={draftSearch} oninput={onSearchInput} />
      <button type="submit" class="secondary">Search</button>
    </form>

    <label class="muted" style="display:flex;gap:.4rem;align-items:center;margin:.25rem 0">
      <input type="checkbox" bind:checked={showAllPerHost} onchange={() => void refreshCurrent(0)} />
      Show all URLs per host (the default page caps each host at 200 rows)
    </label>

    <div class="uri-groups">
      {#if urlsByHost.size}
        {#each [...urlsByHost.entries()] as [host, hostUrls] (host)}
          <details class="uri-host">
            <summary><strong>{host}</strong><span class="muted">{hostUrls.length} URI{hostUrls.length === 1 ? '' : 's'}</span></summary>
            {#if pageData?.truncated_hosts?.includes(host)}
              <p class="muted" style="margin:.25rem 0 .5rem">
                Showing the first {hostUrls.length} of {pageData.host_totals?.[host] ?? '?'} URIs for this host.
                <button
                  type="button"
                  class="secondary"
                  onclick={() => {
                    showAllPerHost = true;
                    void refreshCurrent(0);
                  }}>Show all</button>
              </p>
            {/if}
            <div style="overflow:auto">
              <table>
                <thead><tr><th>URI</th><th>kind</th><th class="hide-sm">status / method</th><th class="hide-sm">source</th><th class="hide-sm">verified</th><th class="hide-sm">parent</th><th class="hide-sm">body hash</th><th class="hide-sm">type / title</th><th></th></tr></thead>
                <tbody>
                  {#each hostUrls as url, urlIndex (`${url.url}-${urlIndex}`)}
                    <tr class:oos={url.out_of_scope}>
                      <td>{#if url.unverified}<code>{url.url}</code>{:else}<a class="url" href={url.url} target="_blank" rel="noopener">{url.url}</a>{/if}</td>
                      <td>{url.unverified ? 'route candidate · unverified' : url.kind}</td>
                      <td class="hide-sm">{url.method || url.status_code ? url.method || String(url.status_code) : ''}</td>
                      <td class="hide-sm">
                        {url.source || ''}
                        {#if url.source === 'wayback-archive'} <span class="badge" title="This URL came from a Wayback Machine snapshot, not the live site">archived</span>{/if}
                        {#if url.ws_status} <span class="badge {url.ws_status === 'connected' ? 'ok' : url.ws_status === 'auth_required' ? 'warn' : 'danger'}" title="WebSocket handshake verdict">{url.ws_status}</span>{/if}
                      </td>
                      <td class="hide-sm">{#if url.unverified}<span class="badge warn">unverified</span>{:else}<span class="badge ok">verified</span>{/if}</td>
                      <td class="hide-sm">{url.parent_url || ''}</td>
                      <td class="hide-sm"><code>{url.body_hash ? `${url.body_hash.substring(0, 16)}…` : ''}</code></td>
                      <td class="hide-sm">{url.candidate_type || url.title || ''}</td>
                      <td class="curl-col">
                        <button
                          type="button"
                          class="secondary replay-url"
                          data-scan={scan.id}
                          data-url={url.url}
                          disabled={busyReplayUrl === url.url}
                          title="Send just this URI through the proxy saved in the replay dialog (Shift-click to open the dialog aimed at this URI only)"
                          onclick={(event) => void replayUrl(event, url.url)}
                        >{busyReplayUrl === url.url ? 'Sending…' : 'Replay ↗'}</button>
                      </td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          </details>
        {/each}
      {:else}
        <p class="muted">{urls.length ? 'No URLs in this filter' : 'No crawl results yet — start the crawl above'}</p>
      {/if}
    </div>

    <div class="uri-pagination" id="url-pagination">
      <span class="muted">
        {#if grouped && hostTotal > 0 && (hostOffset >= hostTotal || pageHosts === 0)}
          No matching URIs on this page — {hostTotal} subdomain{hostTotal === 1 ? '' : 's'} total · sorted by {sortLabel}
        {:else if grouped && hostTotal > 0}
          <!-- Clamp both bounds: after the list shrinks, hostOffset can sit
               past hostTotal (e.g. 100 of 95), and an unclamped end would
               render an inverted "101–100 of 95" range. -->
          Showing subdomains {Math.min(hostOffset + 1, hostTotal)}–{Math.min(hostOffset + pageHosts, hostTotal)} of {hostTotal} · {urls.length} URL(s) on this page · sorted by {sortLabel}
        {:else if grouped}
          No matching URIs
        {:else if pageData?.total}
          Showing {(pageData.offset ?? 0) + 1}–{Math.min((pageData.offset ?? 0) + urls.length, pageData.total)} of {pageData.total}
        {:else}
          No matching URIs
        {/if}
      </span>
      <div class="actions">
        <span class="muted">Subdomains per page</span>
        <div class="filters" style="margin:0">
          {#each [10, 20, 50, 100, 200, 500, 1000] as size (size)}
            <button type="button" data-psize={size} class:active={urlPageSize === size} onclick={() => setPageSize(size)}>{size}</button>
          {/each}
        </div>
        <button type="button" class="secondary" data-page="prev" disabled={urlPage <= 0} onclick={previousPage}>Previous</button>
        <button
          type="button"
          class="secondary"
          data-page="next"
          disabled={grouped ? lastHostPage : (pageData?.offset ?? 0) + urls.length >= (pageData?.total ?? 0)}
          onclick={nextPage}
        >Next</button>
      </div>
    </div>
  </section>
{/if}

<ReplayModal bind:open={replayOpen} scanId={id} target={replayTarget} />
<ConfirmDialog bind:options={confirmOptions} {resolveConfirm} />
