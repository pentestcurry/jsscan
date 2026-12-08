<script lang="ts">
  import { onMount } from 'svelte';
  import { api } from '../lib/api';
  import { arr } from '../lib/format';
  import type { ScanDetail } from '../lib/scan-types';

  interface SignalFinding {
    score?: number;
    kind?: string;
    severity?: string;
    host?: string;
    url?: string;
    evidence?: string;
    detail?: string;
    param?: string;
    [key: string]: unknown;
  }

  interface SignalRollup {
    kind?: string;
    severity?: string;
    evidence?: string;
    detail?: string;
    hosts?: string[] | null;
    urls?: number;
    [key: string]: unknown;
  }

  interface FindingsResponse {
    findings?: SignalFinding[];
    rollup?: SignalRollup[];
    domain?: string;
    [key: string]: unknown;
  }

  let { id }: { id: string } = $props();

  let domain = $state('');
  let rows = $state<SignalFinding[]>([]);
  let rollup = $state<SignalRollup[]>([]);
  let loading = $state(true);
  let error = $state('');
  let filter = $state('all');
  // Render cap mirroring ParamsTab: each section shows at most ROW_CAP rows
  // until the user expands it (unbounded findings lists froze the tab).
  const ROW_CAP = 500;
  let showAllFindings = $state(false);
  let showAllHygiene = $state(false);
  let showAllChanges = $state(false);
  let showAllEstate = $state(false);
  let mountedForId = $state('');
  // Monotonic load stamp: capture `id` at load() start; only the newest
  // load may touch state (rapid A->B->A hash edits must be last-write-wins).
  let loadSeq = 0;

  const counts = $derived.by(() => {
    const map = new Map<string, number>();
    for (const row of rows) map.set(row.kind ?? '', (map.get(row.kind ?? '') ?? 0) + 1);
    return map;
  });
  const kinds = $derived([...counts.keys()].sort());
  const shown = $derived(filter === 'all' ? rows : rows.filter((row) => row.kind === filter));
  const shownFindings = $derived(shown.filter((row) => row.kind !== 'delta' && (row.score ?? 0) >= 50));
  const shownHygiene = $derived(shown.filter((row) => row.kind !== 'delta' && (row.score ?? 0) < 50));
  const shownChanges = $derived(shown.filter((row) => row.kind === 'delta'));
  const shownEstate = $derived(filter === 'all' ? rollup : rollup.filter((entry) => entry.kind === filter));
  // Visible slices (ParamsTab pattern): capped at ROW_CAP unless expanded.
  const visibleFindings = $derived(showAllFindings ? shownFindings : shownFindings.slice(0, ROW_CAP));
  const visibleHygiene = $derived(showAllHygiene ? shownHygiene : shownHygiene.slice(0, ROW_CAP));
  const visibleChanges = $derived(showAllChanges ? shownChanges : shownChanges.slice(0, ROW_CAP));
  const visibleEstate = $derived(showAllEstate ? shownEstate : shownEstate.slice(0, ROW_CAP));

  function sevClass(severity: string | undefined): string {
    if (severity === 'high') return 'sev-critical';
    if (severity === 'medium') return 'sev-high';
    if (severity === 'low') return 'sev-low';
    return 'sev-info';
  }

  async function load(): Promise<void> {
    // Snapshot `id` at load start; props are re-read live after awaits, so
    // gate every state touch on this load still being the current one.
    const loadId = id;
    const seq = ++loadSeq;
    const isCurrent = () => seq === loadSeq && id === loadId;
    loading = true;
    error = '';
    // The scan fetch degrades to null (never throws), so no try/catch is
    // needed around it: a failed detail read just leaves domain '' until
    // the findings response supplies it below.
    const scanRes = await api<ScanDetail>(`/api/scans/${encodeURIComponent(loadId)}`).catch(() => null);
    if (!isCurrent()) return;
    domain = scanRes?.domain ?? '';
    try {
      const res = await api<FindingsResponse>(`/api/scans/${encodeURIComponent(loadId)}/findings`);
      if (!isCurrent()) return;
      rows = [...(res.findings ?? [])].sort((a, b) => (b.score ?? 0) - (a.score ?? 0));
      rollup = res.rollup ?? [];
      domain = res.domain || domain;
    } catch (err) {
      if (!isCurrent()) return;
      error = err instanceof Error ? err.message : String(err);
    } finally {
      if (isCurrent()) loading = false;
    }
  }

  onMount(() => {
    mountedForId = id;
    void load();
  });

  // Direct hash edits (#/scan/A/signals -> #/scan/B/signals) reuse this
  // component without remounting: refetch when the scan id changes
  // (previously mount-only load kept showing the first scan's findings).
  $effect(() => {
    if (mountedForId && mountedForId !== id) {
      mountedForId = id;
      filter = 'all';
      showAllFindings = false;
      showAllHygiene = false;
      showAllChanges = false;
      showAllEstate = false;
      void load();
    }
  });
</script>

{#snippet findingsTable(items: SignalFinding[])}
  {#if items.length}
    <div style="overflow:auto">
      <table>
        <thead><tr><th>Score</th><th>Kind</th><th>Severity</th><th class="hide-sm">Host</th><th>URL / evidence</th><th class="hide-sm">Detail</th></tr></thead>
        <tbody>
          {#each items as row, index (`${row.kind ?? ''}-${row.url ?? ''}-${row.score ?? ''}-${index}`)}
            <tr>
              <td><strong>{row.score}</strong></td>
              <td>{row.kind}{#if row.param} <span class="muted">({row.param})</span>{/if}</td>
              <td><span class="badge {sevClass(row.severity)}">{row.severity}</span></td>
              <td class="hide-sm">{row.host || ''}</td>
              <td class="url-col">
                {#if row.url}<a class="url" href={row.url} target="_blank" rel="noopener">{row.url}</a>{/if}
                {#if row.evidence}<div class="muted">{row.evidence}</div>{/if}
              </td>
              <td class="hide-sm muted">{row.detail || ''}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
{/snippet}

{#snippet capNotice(total: number, expand: () => void)}
  <div class="muted" style="margin:0.5rem 0">Showing the first {ROW_CAP} row(s) of {total} — <button type="button" class="secondary" onclick={expand}>Show all rows</button></div>
{/snippet}

{#if loading}
  <section class="panel"><h2>Signals</h2><div class="muted">Loading…</div></section>
{:else if error}
  <section class="panel"><h2>Signals</h2><p class="err">{error}</p></section>
{:else}
  <section class="panel">
    <div class="actions" style="margin-bottom:0.75rem">
      <a class="btn secondary" href="#/scan/{id}">← Scan</a>
      {#if rows.length}<a class="btn secondary" href="/api/scans/{id}/report" target="_blank" rel="noopener">Markdown report</a>{/if}
    </div>
    <h2>Signals — {domain}</h2>
    <div class="muted" style="margin-bottom:1rem;">
      {#if rows.length}
        {rows.length} finding(s) across {kinds.length} kind(s). Passive findings were read from responses already fetched; confirmed findings carry the exact GET that proved them.
      {:else}
        No findings recorded for this scan. Passive findings appear after a crawl — turn <strong>confirm signals (active)</strong> on in Advanced Options to add the confirmation requests.
      {/if}
    </div>

    {#if rows.length}
      <div class="filters" id="signal-filters">
        <button type="button" data-sig="all" class:active={filter === 'all'} onclick={() => (filter = 'all')}>All <span class="badge count">{rows.length}</span></button>
        {#each kinds as kind (kind)}
          <button type="button" data-sig={kind} class:active={filter === kind} onclick={() => (filter = kind)}>{kind} <span class="badge count">{counts.get(kind) ?? 0}</span></button>
        {/each}
      </div>

      {#if shownEstate.length}
        <div style="margin:1.4rem 0 0.5rem">
          <strong>Estate-wide</strong>
          <span class="muted" style="font-size:0.85em"> — same finding across ≥3 hosts · {shownEstate.length} pattern(s)</span>
        </div>
        <div style="overflow:auto">
          <table>
            <thead><tr><th>Hosts</th><th>Kind</th><th>Severity</th><th>Evidence</th><th class="hide-sm">Detail</th></tr></thead>
            <tbody>
              {#each visibleEstate as entry, index (`${entry.kind ?? ''}-${entry.evidence ?? ''}-${index}`)}
                <tr>
                  <td><strong title={arr(entry.hosts).join(', ')}>x{arr(entry.hosts).length}</strong>{#if (entry.urls ?? 0) > 0} <span class="muted">· {entry.urls} URL(s)</span>{/if}</td>
                  <td>{entry.kind}</td>
                  <td><span class="badge {sevClass(entry.severity)}">{entry.severity}</span></td>
                  <td class="muted">{entry.evidence}</td>
                  <td class="hide-sm muted">{entry.detail || ''}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
        {#if !showAllEstate && shownEstate.length > ROW_CAP}
          {@render capNotice(shownEstate.length, () => (showAllEstate = true))}
        {/if}
      {/if}

      {#if shownFindings.length}
        <div style="margin:1.4rem 0 0.4rem"><strong>Findings</strong><span class="muted" style="font-size:0.85em"> — score ≥ 50 · {shownFindings.length} row(s)</span></div>
        {@render findingsTable(visibleFindings)}
        {#if !showAllFindings && shownFindings.length > ROW_CAP}
          {@render capNotice(shownFindings.length, () => (showAllFindings = true))}
        {/if}
      {/if}

      {#if shownHygiene.length}
        <div style="margin:1.4rem 0 0.4rem"><strong>Hygiene</strong><span class="muted" style="font-size:0.85em"> — score &lt; 50 · {shownHygiene.length} row(s) · low/info baseline</span></div>
        {@render findingsTable(visibleHygiene)}
        {#if !showAllHygiene && shownHygiene.length > ROW_CAP}
          {@render capNotice(shownHygiene.length, () => (showAllHygiene = true))}
        {/if}
      {/if}

      {#if shownChanges.length}
        <div style="margin:1.4rem 0 0.4rem"><strong>Changes</strong><span class="muted" style="font-size:0.85em"> — delta rows · new since the previous completed scan · {shownChanges.length} row(s)</span></div>
        {@render findingsTable(visibleChanges)}
        {#if !showAllChanges && shownChanges.length > ROW_CAP}
          {@render capNotice(shownChanges.length, () => (showAllChanges = true))}
        {/if}
      {/if}

      {#if !shown.length}
        <p class="muted">No findings of this kind — switch back to "All".</p>
      {/if}
    {/if}
  </section>
{/if}
