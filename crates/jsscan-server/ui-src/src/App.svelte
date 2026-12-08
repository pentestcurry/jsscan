<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import { api } from './lib/api';
  import { currentModuleId, hashParts, parseRoute, routeTitle, type Route } from './lib/router';
  import { dismissToast, showToast, toasts } from './lib/toast';
  import type { AgentState, BuildResponse, ModuleDescriptor, ModulesResponse } from './lib/types';
  import { defineLazy, preload, type LazySpec } from './components/RouteView.svelte';
  import RouteView from './components/RouteView.svelte';

  // Every route crosses the one lazy seam (RouteView). Nothing view-sized
  // ships in the entry bundle: the tools home and the launch form are
  // chunks like the rest, warmed on hover/focus intent via preload().
  const HomeViewLazy = defineLazy(() => import('./views/HomeView.svelte'));
  const HistoryViewLazy = defineLazy(() => import('./views/HistoryView.svelte'));
  const AgentViewLazy = defineLazy(() => import('./views/AgentView.svelte'));
  const ScanViewLazy = defineLazy(() => import('./views/ScanView.svelte'));
  const UriViewLazy = defineLazy(() => import('./views/UriView.svelte'));
  const DiffViewLazy = defineLazy(() => import('./views/DiffView.svelte'));
  const SignalsViewLazy = defineLazy(() => import('./views/SignalsView.svelte'));
  const AuthDiffViewLazy = defineLazy(() => import('./views/AuthDiffView.svelte'));
  const TlsViewLazy = defineLazy(() => import('./views/TlsView.svelte'));
  const NucleiViewLazy = defineLazy(() => import('./views/NucleiView.svelte'));
  const NetReconViewLazy = defineLazy(() => import('./views/NetReconView.svelte'), '/assets/netvapt.css');
  const NetRunViewLazy = defineLazy(() => import('./views/NetRunView.svelte'), '/assets/netvapt.css');
  const NetEngagementsViewLazy = defineLazy(() => import('./views/NetEngagementsView.svelte'), '/assets/netvapt.css');
  const NetEngagementViewLazy = defineLazy(() => import('./views/NetEngagementView.svelte'), '/assets/netvapt.css');
  const CommandPaletteLazy = defineLazy(() => import('./components/CommandPalette.svelte'));
  const ToolBlueprintLazy = defineLazy(() => import('./components/ToolBlueprint.svelte'));
  const ShortcutHelpLazy = defineLazy(() => import('./components/ShortcutHelp.svelte'));

  let route: Route = $state(parseRoute());
  let modules: ModuleDescriptor[] = $state([]);
  let brand = $state('');
  let agentState: AgentState | null = $state<AgentState | null>(null);
  let showShortcuts = $state(false);
  let showBlueprint = $state(false);
  let paletteOpen = $state(false);
  let buildDrift = $state(false);
  let pageBuildStamp = $state('');
  let agentTimer: number | undefined;
  let buildTimer: number | undefined;
  let shortcutRequested = $state(false);
  let blueprintRequested = $state(false);
  let paletteRequested = $state(false);

  const agentPillLabel = $derived.by(() => {
    const st = agentState;
    if (!st) return 'Agent: —';
    if (st.connected) {
      let label = st.busy ? 'Agent: working…' : 'Agent: active';
      if (st.armed && (st.armed_seconds_left ?? 0) > 0) {
        label += ` · armed ${Math.max(1, Math.ceil((st.armed_seconds_left ?? 0) / 60))}m`;
      } else if (!st.policy_loaded) {
        label += ' · no policy';
      } else if (!st.allow_scan_start) {
        label += ' · read-only';
      }
      return label;
    }
    return st.last_seen ? 'Agent: offline' : 'Agent: no session';
  });

  const agentPillTitle = $derived.by(() => {
    const st = agentState;
    if (!st) return 'Agent activity — click for the live log';
    const bits: string[] = [];
    if (st.session_id) bits.push(`session ${st.session_id}`);
    bits.push(st.policy_loaded ? `policy ${st.policy_hash ?? '?'} (${st.policy_domain ?? '?'})` : 'no policy loaded');
    if (st.last_seen) bits.push(`last heartbeat ${st.last_seen_sec_ago ?? 0}s ago`);
    bits.push('click for the live agent log');
    return bits.join(' · ');
  });

  const agentConnected = $derived(agentState?.connected ?? false);
  const agentBusy = $derived(agentState?.busy ?? false);
  const agentPillClass = $derived(
    `top-status agent-pill${agentConnected ? (agentBusy ? ' on busy' : ' on') : ''}`,
  );
  const inScanChrome = $derived(
    ['launch', 'history', 'agent', 'scan', 'urls', 'tls', 'nuclei', 'authdiff', 'signals', 'diff'].includes(route.name),
  );
  const currentModule = $derived(currentModuleId(route));
  const groupedModules = $derived.by(() => {
    const groups = new Map<string, ModuleDescriptor[]>();
    for (const mod of modules) {
      const category = mod.category || 'Other';
      groups.set(category, [...(groups.get(category) ?? []), mod]);
    }
    return [...groups.entries()];
  });

  function syncHash(): void {
    route = parseRoute();
    document.title = routeTitle(route, brand);
  }

  function lazyForRoute(current: Route): { spec: LazySpec<Record<string, unknown>>; props: Record<string, unknown> } | null {
    switch (current.name) {
      case 'launch': return { spec: HomeViewLazy as LazySpec<Record<string, unknown>>, props: {} };
      case 'history': return { spec: HistoryViewLazy as LazySpec<Record<string, unknown>>, props: {} };
      case 'agent': return { spec: AgentViewLazy as LazySpec<Record<string, unknown>>, props: {} };
      case 'scan': return { spec: ScanViewLazy as LazySpec<Record<string, unknown>>, props: { id: current.id } };
      case 'urls': return { spec: UriViewLazy as LazySpec<Record<string, unknown>>, props: { id: current.id } };
      case 'diff': return { spec: DiffViewLazy as LazySpec<Record<string, unknown>>, props: { id: current.id, otherId: current.other } };
      case 'signals': return { spec: SignalsViewLazy as LazySpec<Record<string, unknown>>, props: { id: current.id } };
      case 'authdiff': return { spec: AuthDiffViewLazy as LazySpec<Record<string, unknown>>, props: { id: current.id } };
      case 'tls': return { spec: TlsViewLazy as LazySpec<Record<string, unknown>>, props: { id: current.id } };
      case 'nuclei': return { spec: NucleiViewLazy as LazySpec<Record<string, unknown>>, props: { id: current.id } };
      case 'net-recon': return { spec: NetReconViewLazy as LazySpec<Record<string, unknown>>, props: {} };
      case 'net-engagements': return { spec: NetEngagementsViewLazy as LazySpec<Record<string, unknown>>, props: {} };
      case 'net-engagement': return { spec: NetEngagementViewLazy as LazySpec<Record<string, unknown>>, props: { id: current.id } };
      case 'net-run': return { spec: NetRunViewLazy as LazySpec<Record<string, unknown>>, props: { id: current.id } };
      default: return null;
    }
  }

  /** Warm a route chunk on hover/focus so the click itself never waits. */
  function warm(href: string): void {
    const target = parseRoute(href.startsWith('#') ? href : `#${href}`);
    lazyForRoute(target)?.spec && preload(lazyForRoute(target)!.spec);
  }

  const lazyRoute = $derived.by(() => lazyForRoute(route));

  $effect(() => {
    if (showShortcuts) shortcutRequested = true;
    if (showBlueprint) blueprintRequested = true;
    if (paletteOpen) paletteRequested = true;
  });

  function pageBuild(): string {
    return document.querySelector<HTMLMetaElement>('meta[name="jsscan-build"]')?.content ?? '';
  }

  async function checkBuildDrift(): Promise<void> {
    const mine = pageBuild();
    if (!mine) return;
    try {
      const res = await api<BuildResponse>('/api/build');
      if (res.build && res.build !== mine) buildDrift = true;
    } catch {
      // A down dashboard has nothing useful to say about drift.
    }
  }

  async function loadModules(): Promise<void> {
    try {
      const res = await api<ModulesResponse>('/api/modules');
      modules = Array.isArray(res.modules) ? res.modules : [];
      brand = typeof res.brand === 'string' ? res.brand : '';
      document.title = routeTitle(route, brand);
    } catch {
      modules = [];
    }
  }

  async function refreshAgentPill(): Promise<void> {
    try {
      agentState = await api<AgentState>('/api/agent/state');
    } catch {
      // The pill is ambient telemetry; a failed poll must not break navigation.
    }
  }

  function onKeydown(event: KeyboardEvent): void {
    const target = event.target as HTMLElement | null;
    const typing = Boolean(
      target &&
      (target.tagName === 'INPUT' ||
        target.tagName === 'TEXTAREA' ||
        target.tagName === 'SELECT' ||
        target.isContentEditable),
    );

    if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
      event.preventDefault();
      paletteOpen = !paletteOpen;
      return;
    }
    if (typing) return;

    const hash = window.location.hash;
    if (event.key.toLowerCase() === 't') {
      event.preventDefault();
      toggleTheme();
    } else if (event.key.toLowerCase() === 'n' && hash === '#/scan') {
      event.preventDefault();
      document.querySelector<HTMLInputElement>('input[name=domain]')?.focus();
    } else if (event.key.toLowerCase() === 'h' && hash !== '#/history') {
      event.preventDefault();
      window.location.hash = '#/history';
    } else if (event.key === '/' && hash.includes('/scan/') && hash.includes('/urls')) {
      event.preventDefault();
      document.querySelector<HTMLInputElement>('#url-search-form input[name=q]')?.focus();
    } else if (event.key === '?') {
      event.preventDefault();
      showShortcuts = true;
    } else if (event.key === 'Escape') {
      showShortcuts = false;
      paletteOpen = false;
    }
  }

  function toggleTheme(): void {
    const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
    document.documentElement.dataset.theme = next;
    localStorage.setItem('theme', next);
  }

  function onGlobalError(event: ErrorEvent): void {
    const detail = event.error instanceof Error ? event.error.message : event.message;
    console.error('jsscan: uncaught error', event.error ?? detail);
    showToast(`Dashboard error: ${String(detail).split('\n')[0].slice(0, 160)}`, 'error');
  }

  function onUnhandledRejection(event: PromiseRejectionEvent): void {
    const reason = event.reason;
    const detail = reason instanceof Error ? reason.message : String(reason ?? 'unknown rejection');
    console.error('jsscan: unhandled rejection', reason);
    showToast(`Dashboard error: ${String(detail).split('\n')[0].slice(0, 160)}`, 'error');
  }

  function onVisibilityChange(): void {
    if (!document.hidden) void checkBuildDrift();
  }

  onMount(() => {
    pageBuildStamp = pageBuild();
    const savedTheme = localStorage.getItem('theme') || 'light';
    document.documentElement.dataset.theme = savedTheme;
    syncHash();
    window.addEventListener('hashchange', syncHash);
    window.addEventListener('keydown', onKeydown);
    window.addEventListener('error', onGlobalError);
    window.addEventListener('unhandledrejection', onUnhandledRejection);
    window.addEventListener('focus', checkBuildDrift);
    document.addEventListener('visibilitychange', onVisibilityChange);
    void loadModules();
    void refreshAgentPill();
    agentTimer = window.setInterval(() => void refreshAgentPill(), 15000);
    buildTimer = window.setInterval(() => void checkBuildDrift(), 60000);
  });

  onDestroy(() => {
    window.removeEventListener('hashchange', syncHash);
    window.removeEventListener('keydown', onKeydown);
    window.removeEventListener('error', onGlobalError);
    window.removeEventListener('unhandledrejection', onUnhandledRejection);
    window.removeEventListener('focus', checkBuildDrift);
    document.removeEventListener('visibilitychange', onVisibilityChange);
    if (agentTimer) window.clearInterval(agentTimer);
    if (buildTimer) window.clearInterval(buildTimer);
  });
</script>

<a href="#app" class="skip-link">Skip to main content</a>
<div class="noise" aria-hidden="true"></div>

<header class="top">
  <a class="brand-mini" href="#/" aria-label="Attack Surface Platform — home">
    <span class="brand-mark" aria-hidden="true">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">
        <path d="M12 3.2 4.8 6v5.6c0 4.1 3 7.6 7.2 8.9 4.2-1.3 7.2-4.8 7.2-8.9V6L12 3.2Z" />
        <circle cx="12" cy="10.8" r="2.4" />
        <path d="M12 6.4v1.9M12 13.3v1.9M7.6 10.8h1.9M14.5 10.8h1.9" />
      </svg>
    </span>
    <span class="brand-label">{brand || 'Attack Surface Platform'}</span>
  </a>
  <span class="crumb-slash">/</span>
  <span class="crumb-current">
    {route.name === 'tools' ? 'Tools'
      : route.name === 'history' ? 'Run history'
      : route.name === 'agent' ? 'Agent activity'
      : route.name === 'scan' || route.name === 'urls' || route.name === 'tls' || route.name === 'nuclei' || route.name === 'authdiff' || route.name === 'signals' || route.name === 'diff' ? 'Scan'
      : route.name.startsWith('net-') ? 'Network VAPT'
      : 'Tools'}
  </span>

  {#if modules.length > 1}
    <select
      class="tool-switcher"
      aria-label="Switch tool"
      title="Registered tools"
      value={currentModule || modules.find((mod) => mod.default)?.id || modules[0]?.id || ''}
      onchange={(event) => {
        const chosen = modules.find((mod) => mod.id === (event.currentTarget as HTMLSelectElement).value);
        if (chosen?.home_href) window.location.hash = chosen.home_href;
      }}
    >
      {#each groupedModules as [category, items] (category)}
        <optgroup label={category}>
          {#each items as mod (mod.id)}
            <option value={mod.id}>{mod.name || mod.id}</option>
          {/each}
        </optgroup>
      {/each}
    </select>
  {/if}

  {#if !inScanChrome}
    <nav id="module-nav">
      <a href="#/" aria-current={route.name === 'tools' ? 'page' : undefined}>Tools</a>
      <a href="#/m/netvapt/engagements" data-module-link="netvapt" aria-current={currentModule === 'netvapt' ? 'page' : undefined}>VAPT Assistant</a>
    </nav>
  {:else}
    <nav id="scan-nav">
      <a href="#/scan" aria-current={route.name === 'launch' ? 'page' : undefined} onmouseenter={() => warm('#/scan')} onfocus={() => warm('#/scan')}>Launch scan</a>
      <a href="#/history" aria-current={route.name === 'history' ? 'page' : undefined} onmouseenter={() => warm('#/history')} onfocus={() => warm('#/history')}>Run history</a>
      <a href="#/agent" aria-current={route.name === 'agent' ? 'page' : undefined} onmouseenter={() => warm('#/agent')} onfocus={() => warm('#/agent')}>Agent</a>
    </nav>
  {/if}

  <a class={agentPillClass} href="#/agent" title={agentPillTitle}>
    <span class="agent-dot" aria-hidden="true"></span><span>{agentPillLabel}</span>
  </a>
  <div class="top-status"><span class="live-dot" aria-hidden="true"></span>Local</div>
  <button class="theme-toggle" type="button" onclick={toggleTheme} aria-label="Toggle dark/light mode" title="Toggle theme (T)">
    <span class="theme-icon" aria-hidden="true">🌙</span>
    <span class="theme-text">Dark</span>
  </button>
</header>

<main id="app">
  {#if route.name === 'tools'}
    <section class="tool-picker" id="tool-picker">
      <header class="tool-picker-head">
        <h1>Tools</h1>
        <p>One local site for every scanner in this build. Each tool runs on loopback against the same data directory.</p>
      </header>
      <div class="tool-catalog" id="tool-grid">
        {#if modules.length === 0}
          <p class="muted" style="margin:0 0 18px">Loading registered tools…</p>
        {:else}
          {#each groupedModules as [category, items] (category)}
            <section class="tool-group" data-category={category}>
              <h2 class="tool-group-title">{category}</h2>
              <div class="tool-grid">
                {#each items as mod (mod.id)}
                  {#if mod.home_href}
                    <a class="tool-card" href={mod.home_href} data-tool-id={mod.id}>
                      <span class="tool-card-top"><span class="tool-card-name">{mod.name || mod.id}</span>{#if mod.default}<span class="badge">default</span>{/if}</span>
                      <span class="tool-card-summary">{mod.summary || ''}</span>
                      <span class="tool-card-go">Open →</span>
                    </a>
                  {:else}
                    <div class="tool-card is-api" data-tool-id={mod.id}>
                      <span class="tool-card-top"><span class="tool-card-name">{mod.name || mod.id}</span><span class="badge">API only</span></span>
                      <span class="tool-card-summary">{mod.summary || ''}</span>
                      <span class="tool-card-go muted">No dashboard view</span>
                    </div>
                  {/if}
                {/each}
              </div>
            </section>
          {/each}
          <section class="tool-group tool-add-group">
            <h2 class="tool-group-title">Extend</h2>
            <button type="button" class="tool-card add-tool" onclick={() => (showBlueprint = true)}>
              <span class="add-tool-mark" aria-hidden="true">+</span>
              <span class="add-tool-copy">
                <span class="tool-card-name">Add a tool</span>
                <span class="tool-card-summary">Compose a module descriptor, copy the registration contract, and plug a new scanner into this dashboard.</span>
              </span>
              <span class="tool-card-go">Blueprint →</span>
            </button>
          </section>
        {/if}
      </div>
    </section>
  {:else if lazyRoute}
    {#key lazyRoute.spec}
      <RouteView spec={lazyRoute.spec} props={lazyRoute.props} />
    {/key}
  {/if}
</main>

<footer class="foot">
  <span>{brand || 'Attack Surface Platform'}</span>
  <span class="muted">Loopback only · Data under <code>data/</code> is sensitive</span>
  <span class="muted" title="Build stamp — if this differs from the server, reload">build {pageBuildStamp}</span>
</footer>

<div class="toast-container" aria-live="polite" aria-atomic="true">
  {#each $toasts as toast (toast.id)}
    <button type="button" class={`toast ${toast.type}`} onclick={() => dismissToast(toast.id)}>{toast.message}</button>
  {/each}
</div>

{#if buildDrift}
  <div class="build-drift" role="status">
    <span>⚠ The dashboard was rebuilt while this tab was open — the numbers on screen may be stale.</span>
    <button type="button" class="btn" onclick={() => window.location.reload()}>Reload</button>
    <button type="button" class="btn secondary" onclick={() => (buildDrift = false)}>Dismiss</button>
  </div>
{/if}

{#if shortcutRequested}<RouteView spec={ShortcutHelpLazy as LazySpec<Record<string, unknown>>} props={{ open: showShortcuts }} />{/if}
{#if blueprintRequested}<RouteView spec={ToolBlueprintLazy as LazySpec<Record<string, unknown>>} props={{ open: showBlueprint }} />{/if}
{#if paletteRequested}<RouteView spec={CommandPaletteLazy as LazySpec<Record<string, unknown>>} props={{ open: paletteOpen }} />{/if}
