<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import { arr, fmtNum, fmtTime } from '../lib/format';
  import { netStatusBadge } from '../lib/net-helpers';
  import { createEngagement, type EngagementTab } from '../lib/engagement-store.svelte';
  import { defineLazy, preload, type LazySpec } from '../components/RouteView.svelte';
  import RouteView from '../components/RouteView.svelte';
  // Emits netvapt.css as this chunk's stylesheet asset (named in
  // vite.config.ts); RouteView ALSO injects /assets/netvapt.css on
  // first net-route use — belt and braces so direct deep links style
  // correctly even before the chunk's own CSS lands.
  import '../netvapt.css';

  /**
   * Engagement shell — deep module boundary.
   *
   * Everything stateful lives behind the engagement-store interface;
   * each tab is its own lazy module crossing the RouteView seam, so a
   * Findings visit never parses Hypotheses/Assessment/Activity code.
   * Panels mount on first visit and stay mounted (hidden), preserving
   * scroll/DOM state exactly as the monolith's hidden panels did.
   */
  let { id }: { id: string } = $props();

  // svelte-ignore state_referenced_locally -- store tracks id changes via resetForId()
  const store = createEngagement(id);
  let mountedForId = $state('');

  const OverviewPanelLazy = defineLazy(() => import('../components/engagement/EngagementOverviewPanel.svelte'));
  const FindingsPanelLazy = defineLazy(() => import('../components/engagement/EngagementFindingsPanel.svelte'));
  const AssessmentPanelLazy = defineLazy(() => import('../components/engagement/EngagementAssessmentPanel.svelte'));
  const HypothesesPanelLazy = defineLazy(() => import('../components/engagement/EngagementHypothesesPanel.svelte'));
  const ActivityPanelLazy = defineLazy(() => import('../components/engagement/EngagementActivityPanel.svelte'));

  const TABS: Array<{ key: EngagementTab; label: string }> = [
    { key: 'overview', label: 'Overview' },
    { key: 'findings', label: 'Findings' },
    { key: 'assessment', label: 'Assessment' },
    { key: 'hypotheses', label: 'Hypotheses' },
    { key: 'activity', label: 'Activity' },
  ];

  const visited = $state<Record<EngagementTab, boolean>>({
    overview: true,
    findings: false,
    assessment: false,
    hypotheses: false,
    activity: false,
  });

  function panelFor(tab: EngagementTab) {
    if (tab === 'overview') return OverviewPanelLazy;
    if (tab === 'findings') return FindingsPanelLazy;
    if (tab === 'assessment') return AssessmentPanelLazy;
    if (tab === 'hypotheses') return HypothesesPanelLazy;
    return ActivityPanelLazy;
  }

  function warmTab(tab: EngagementTab): void {
    preload(panelFor(tab) as Parameters<typeof preload>[0]);
  }

  onMount(() => {
    mountedForId = id;
    void store.start();
  });

  onDestroy(() => {
    store.destroy();
  });

  $effect(() => {
    if (mountedForId && mountedForId !== id) {
      visited.overview = true;
      visited.findings = false;
      visited.assessment = false;
      visited.hypotheses = false;
      visited.activity = false;
      store.resetForId(id);
    }
  });

  $effect(() => {
    visited[store.activeTab] = true; // mount-on-first-visit, then keep mounted
  });
</script>

{#snippet statusBadge(status: string | undefined)}
  {@const badge = netStatusBadge(status)}
  <span class="badge {badge.className}">{badge.label}</span>
{/snippet}

{#if store.loading && !store.data}
  <section class="netvapt"><p class="muted">Loading engagement…</p></section>
{:else if store.error && !store.data}
  <section class="netvapt">
    <p class="empty">{store.error}</p>
    <a class="btn ghost" href="#/m/netvapt">All runs</a>
  </section>
{:else if store.data}
  <section class="netvapt" id="vapt-engagement">
    <p><a class="btn secondary" href="#/m/netvapt/engagements">← VAPT Assistant</a></p>
    <header class="netvapt-head">
      <div class="netvapt-title">
        <h1>{store.engagement.name || id}</h1>
        <span class="badge">VAPT engagement</span>
        {@render statusBadge(store.engagement.status)}
      </div>
      <p class="muted">{store.engagement.cidr || ''} · {store.engagement.iface || ''} · {store.runs.length} linked run(s) · authorization: {store.engagement.authorization || 'not recorded'} · opened {fmtTime(store.engagement.created_at)}</p>
      <p class="muted">
        Scope:
        {#if store.scope.defaulted}
          the engagement network {store.engagement.cidr || ''} (no scope recorded)
        {:else}
          {#each arr(store.scope.cidrs) as cidr (cidr)}<code>{cidr}</code> {/each}
          {#each arr(store.scope.hosts) as host (host)}<code>{host}</code> {/each}
          {#if arr(store.scope.excluded).length}excluded: {#each arr(store.scope.excluded) as host (host)}<code>{host}</code> {/each}{/if}
        {/if}
        · <a href="/api/m/netvapt/engagements/{encodeURIComponent(id)}/audit.csv" class="muted">download audit trail (CSV)</a>
      </p>
      <form class="vapt-auth-form" id="eng-auth-form" onsubmit={(event) => void store.recordAuthorization(event)}>
        <label>Authorization
          <input type="text" id="eng-auth-text" bind:value={store.authorizationText} placeholder="Written authorization for this engagement" />
        </label>
        <label>Authorized by
          <input type="text" id="eng-auth-actor" bind:value={store.authorizedBy} placeholder="operator" />
        </label>
        <label>Scope (JSON, or a scope file — ! lines are excluded)
          <textarea id="eng-scope-text" rows="3" spellcheck="false" bind:value={store.scopeText}></textarea>
        </label>
        <button type="submit" class="btn small" disabled={store.recordingAuth}>{store.recordingAuth ? 'Recording…' : 'Record authorization and scope'}</button>
        <span class="muted" id="eng-auth-status">{store.authStatus}</span>
      </form>
    </header>

    <div class="vapt-budget">
      <div class="vapt-budget-top">
        <span class="vapt-budget-amount"><strong>{fmtNum(store.used)}</strong> <span class="muted">of {fmtNum(store.total)} tokens</span></span>
        <span class="badge {store.budgetPct >= 90 ? 'bad' : store.budgetPct > 0 ? 'count' : 'ok'}">{store.budgetPct}% used</span>
        <span class="badge count">{store.budget.mode || 'rules'} mode</span>
        <span class="muted">{fmtNum(store.remaining)} remaining</span>
      </div>
      {#if store.used > 0}
        <div class="progress vapt-budget-bar" role="progressbar" aria-label="Token budget used" aria-valuemin="0" aria-valuemax={store.total} aria-valuenow={store.used}><i style="width:{store.budgetPct}%"></i></div>
      {/if}
      <dl class="vapt-budget-stats">
        <div><dt>Input</dt><dd>{fmtNum(store.budget.input_tokens || 0)}</dd></div>
        <div><dt>Output</dt><dd>{fmtNum(store.budget.output_tokens || 0)}</dd></div>
        <div><dt>Analyze runs</dt><dd title="Ledger entries for analyze passes; rules runs make no model call.">{fmtNum(store.budget.calls || 0)}</dd></div>
        <div><dt>Template cache hits</dt><dd title="Reused local hypothesis templates, not model prompt-cache hits.">{fmtNum(store.budget.cache_hits || 0)}</dd></div>
        <div><dt>Context compiled</dt><dd title="Freshly compiled now; sum across recorded analyze runs: {fmtNum(store.budget.context_total || 0)}">{fmtNum(store.budget.context_tokens || 0)} est.</dd></div>
      </dl>
      {#if store.used === 0}
        <p class="vapt-budget-note">Rules mode compiles the evidence locally and makes no model calls, so the budget stays at 0. Enable a model to spend tokens.</p>
      {/if}
    </div>

    <div class="actions">
      <button type="button" class="btn" id="eng-refresh" title="Recompile hypotheses from the linked runs. This does not scan the network or execute checks." disabled={store.recompiling || store.queueRunning} onclick={() => void store.recompile()}>{store.recompiling ? 'Analyzing…' : 'Recompile hypotheses'}</button>
      <button type="button" class="btn secondary" id="eng-assess" title="Dismiss hypotheses the evidence no longer supports, then run every safe unchecked check and record confirmations as findings." disabled={store.assessing !== ''} onclick={() => void store.startAssess(false)}>{store.assessing === 'normal' ? 'Assessing…' : 'Assess automatically'}</button>
      <button type="button" class="btn ghost small" id="eng-deep-assess" title="Full TCP 1–65535 plus top-100 UDP discovery, then the safe chain. Slower; rate-limited." disabled={store.assessing !== ''} onclick={() => void store.startAssess(true)}>{store.assessing === 'deep' ? 'Deep scanning…' : 'Deep assess'}</button>
      <span class="muted" id="eng-assess-status">{store.assessStatus}</span>
      <span class="muted" id="eng-queue-status">{store.queueStatusText}</span>
      {#if store.queueRunning}
        <button type="button" class="btn ghost small" id="eng-queue-stop" disabled={store.stoppingQueue} onclick={() => void store.stopQueue()}>{store.stoppingQueue ? 'Stopping…' : 'Stop after current'}</button>
      {/if}
      <a class="btn secondary" href="/api/m/netvapt/engagements/{encodeURIComponent(id)}/report?mode=findings" title="Scope, identified ports and confirmed findings only">Report: findings</a>
      <a class="btn ghost small" href="/api/m/netvapt/engagements/{encodeURIComponent(id)}/report?mode=full" title="Scope, inventory, findings, coverage, test cases and check audit">Report: findings + tests</a>
      <a class="btn ghost small" href="/api/m/netvapt/engagements/{encodeURIComponent(id)}/report?mode=tests" title="Scope, inventory, coverage, test cases and check audit; no findings section">Report: test cases</a>
      <a class="btn ghost small" href="/api/m/netvapt/engagements/{encodeURIComponent(id)}/summary">Export JSON summary</a>
      <a class="btn ghost small" href="/api/m/netvapt/engagements/{encodeURIComponent(id)}/summary.csv">Export CSV</a>
      {#each store.runs as run (run.id)}
        <a class="btn ghost small" href="#/m/netvapt/{run.id}">{run.profile} · {run.engine} · {run.status}</a>
      {/each}
      <a class="btn ghost small" href="#/m/netvapt">Discovery runs</a>
    </div>

    <div class="vapt-tabs" role="tablist" aria-label="Engagement sections">
      {#each TABS as tab (tab.key)}
        <button
          type="button"
          class="vapt-tab"
          class:active={store.activeTab === tab.key}
          data-vapt-tab={tab.key}
          role="tab"
          aria-selected={store.activeTab === tab.key}
          aria-controls="vapt-panel-{tab.key}"
          onmouseenter={() => warmTab(tab.key)}
          onfocus={() => warmTab(tab.key)}
          onclick={() => (store.activeTab = tab.key)}
        >{tab.label}<span class="badge count">{store.tabCount(tab.key)}</span></button>
      {/each}
    </div>

    {#each TABS as tab (tab.key)}
      {#if visited[tab.key]}
        <div hidden={store.activeTab !== tab.key}>
          <RouteView spec={panelFor(tab.key) as LazySpec<Record<string, unknown>>} props={{ store }} />
        </div>
      {/if}
    {/each}
  </section>
{/if}
