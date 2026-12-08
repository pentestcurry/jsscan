<script lang="ts">
  import { arr, isTerminal } from '../lib/format';
  import { scanRows } from '../lib/scan-rows.svelte';
  import type { HostRow, ScanDetail } from '../lib/scan-types';

  let {
    scan,
    hosts,
    loading,
    filter,
    onFilter,
    onExclude,
  }: {
    scan: ScanDetail;
    hosts: HostRow[] | null;
    loading: boolean;
    filter: string;
    onFilter: (value: string) => void;
    onExclude: (scan: ScanDetail, text: string, clear?: boolean) => Promise<void>;
  } = $props();

  let excludeText = $state('');
  let applying = $state(false);
  let lastScanId = $state('');

  $effect(() => {
    if (scan.id !== lastScanId) {
      lastScanId = scan.id;
      excludeText = arr(scan.excluded).join('\n');
    }
  });

  const enumData = $derived(scan.enum ?? {});
  const sources = $derived(
    [...new Set([
      ...Object.keys(enumData.source_counts ?? {}),
      ...Object.keys(enumData.source_name_counts ?? {}),
    ])].sort(),
  );
  const drops = $derived(enumData.source_drops ?? []);
  const dropFor = $derived(new Map(drops.map((drop) => [drop.source, drop])));
  const excluded = $derived(arr(scan.excluded));

  const filtered = $derived.by(() => {
    const rows = hosts ?? [];
    return rows.filter((host) => {
      if (filter === 'all') return true;
      if (filter === 'in_scope') return host.status === 'alive' && !host.out_of_scope;
      if (filter === 'out_of_scope') return Boolean(host.out_of_scope);
      if (filter === 'takeover') return Boolean(host.takeover_vulnerable);
      return host.status === filter;
    });
  });

  const renderedHosts = $derived(scanRows.showAll('hosts') ? filtered : filtered.slice(0, 500));

  function fmtMs(ms: number | undefined): string {
    if (!ms) return '—';
    if (ms < 1000) return `${ms}ms`;
    if (ms < 60000) return `${(ms / 1000).toFixed(1)}s`;
    return `${Math.floor(ms / 60000)}m${Math.round((ms % 60000) / 1000)}s`;
  }

  async function applyExclusions(): Promise<void> {
    applying = true;
    try {
      await onExclude(scan, excludeText);
    } finally {
      applying = false;
    }
  }

  async function clearExclusions(): Promise<void> {
    applying = true;
    try {
      await onExclude(scan, '', true);
      excludeText = '';
    } finally {
      applying = false;
    }
  }
</script>

{#if sources.length}
  <details class="param-section" style="margin-bottom:16px">
    <summary><strong>Enumeration sources</strong> <span class="muted">{sources.length} source(s)</span></summary>
    <div style="overflow:auto">
      <table>
        <thead><tr><th>source</th><th>records</th><th>names</th><th>sole</th><th>resolves</th><th>vs earlier</th><th class="hide-sm">time</th></tr></thead>
        <tbody>
          {#each sources as source (source)}
            {@const drop = dropFor.get(source)}
            {@const got = enumData.source_resolves?.[source]}
            {@const want = enumData.source_totals?.[source]}
            <tr class:row-warn={Boolean(drop)}>
              <td>{source}</td>
              <td>{enumData.source_counts?.[source] ?? 0}</td>
              <td>{enumData.source_name_counts?.[source] ?? '—'}</td>
              <td>{enumData.source_sole_counts?.[source] ?? '—'}</td>
              <td>{want ? got === undefined ? '—' : `${got} of ${want}` : '—'}</td>
              <td>
                {#if drop}
                  <span title="contributed {drop.current} names, against {drop.baseline} in the best of {drop.runs} earlier runs">{drop.current} / {drop.baseline} ▼</span>
                {:else}—{/if}
              </td>
              <td class="hide-sm">{fmtMs(enumData.source_durations?.[source])}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
    <p class="muted" style="margin:.5rem 0 0">names = final names this source contributed · sole = names no other source confirmed · resolves = of those names, how many exist in DNS · time = how long the source took</p>
    {#if drops.length}
      <div class="scan-banner" role="alert" style="margin-top:.75rem">
        <span aria-hidden="true">⚠</span>
        {#each drops as drop, index (drop.source)}
          {#if index > 0}<br />{/if}{`source "${drop.source}" contributed ${drop.current} names, against ${drop.baseline} in the best of ${drop.runs} earlier runs — its upstream looks degraded`}
        {/each}
      </div>
    {/if}
  </details>
{/if}

{#if loading && !hosts}
  <div class="muted">Loading host rows…</div>
{:else}
  <div class="scope-box">
    <label class="field">Out of scope hosts
      <textarea id="exclude-text" rows="5" placeholder={"Paste numbered hosts to remove from the alive list\n1. staging.example.com\n2. old.example.com"} bind:value={excludeText}></textarea>
    </label>
    <div class="actions">
      <button type="button" id="exclude-btn" disabled={applying} onclick={() => void applyExclusions()}>{applying ? 'Applying…' : 'Remove out of scope'}</button>
      <button type="button" class="secondary" id="clear-exclude-btn" disabled={!excluded.length || applying} onclick={() => void clearExclusions()}>Clear exclusions</button>
      <span class="muted">{excluded.length ? `${excluded.length} exclusion(s) saved` : 'Exact hostname match after strip of 1. / bullets'}</span>
    </div>
  </div>

  <div class="filters" id="filters">
    {#each ['all', 'alive', 'in_scope', 'out_of_scope', 'dangling', 'dns_only', 'dead', 'no_http', 'takeover'] as value (value)}
      <button type="button" data-f={value} class:active={filter === value} onclick={() => onFilter(value)}>{value === 'takeover' ? 'Takeover' : value}</button>
    {/each}
  </div>

  {#if filtered.length > 500 && !scanRows.showAll('hosts')}
    <div class="muted" style="margin:0.5rem 0">
      Showing the first 500 host row(s) of {filtered.length} —
      <button type="button" class="secondary" onclick={() => scanRows.expand('hosts')}>Show all ({filtered.length - 500} remaining)</button>
    </div>
  {/if}

  <div style="overflow:auto">
    <table>
      <thead><tr><th>host</th><th>status</th><th class="hide-sm">scope</th><th class="hide-sm">code</th><th class="hide-sm">cname</th><th class="hide-sm">takeover</th><th class="hide-sm">tech hints</th><th class="hide-sm">ips</th><th class="hide-sm">reason</th></tr></thead>
      <tbody>
        {#if renderedHosts.length}
          {#each renderedHosts as host (host.host)}
            <tr class:oos={host.out_of_scope}>
              <td>{host.host}</td>
              <td class="status-{host.status ?? ''}">{host.status}</td>
              <td class="hide-sm">{host.out_of_scope ? 'out' : 'in'}</td>
              <td class="hide-sm">{host.code ?? ''}</td>
              <td class="hide-sm">{host.cname ?? ''}</td>
              <td class="hide-sm">{#if host.takeover_vulnerable}<span class="badge takeover">{host.takeover_provider}</span>{/if}</td>
              <td class="hide-sm">{#each arr(host.tech_hints) as hint (hint)}<span class="tag">{hint}</span> {/each}</td>
              <td class="hide-sm">{arr(host.ips).join(', ')}</td>
              <td class="hide-sm">{host.reason ?? ''}</td>
            </tr>
          {/each}
        {:else}
          <tr><td colspan="9" class="muted">{hosts?.length ? 'No hosts in this filter' : isTerminal(scan.status) ? 'No live results' : 'Waiting for results…'}</td></tr>
        {/if}
      </tbody>
    </table>
  </div>
{/if}
