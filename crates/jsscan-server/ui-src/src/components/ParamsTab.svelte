<script lang="ts">
  import { scanRows } from '../lib/scan-rows.svelte';
  import type { ParamRow, ScanDetail } from '../lib/scan-types';
  import type { ReplayTarget } from './ReplayModal.svelte';
  import RowActions from './RowActions.svelte';

  let {
    scan,
    params,
    loading,
    typeFilter,
    boundFilter,
    kindFilter,
    verifiedMethodsOnly,
    groupByHost,
    onTypeFilter,
    onBoundFilter,
    onKindFilter,
    onVerifiedMethods,
    onGroup,
    openTarget,
  }: {
    scan: ScanDetail;
    params: ParamRow[] | null;
    loading: boolean;
    typeFilter: string;
    boundFilter: string;
    kindFilter: string;
    verifiedMethodsOnly: boolean;
    groupByHost: boolean;
    onTypeFilter: (value: string) => void;
    onBoundFilter: (value: string) => void;
    onKindFilter: (value: string) => void;
    onVerifiedMethods: () => void;
    onGroup: (value: string) => void;
    openTarget: (target: ReplayTarget) => void;
  } = $props();

  const showAll = $derived(scanRows.showAll('params'));

  const typeOrder = ['query', 'body_json', 'graphql', 'path'] as const;
  const typeLabels: Record<string, string> = {
    query: 'Query Parameters',
    body_json: 'Body JSON Parameters',
    graphql: 'GraphQL Fields',
    path: 'Path Parameters',
  };

  const rows = $derived(params ?? []);
  const crawledUrls = $derived(scan.url_scope?.total ?? scan.urls?.length ?? 0);
  const graphQlParams = $derived(rows.filter((row) => row.param_type === 'graphql').length);
  const graphQlEndpoints = $derived(
    (scan.urls ?? []).filter((url) => url.source?.includes('graphql')).map((url) => url.url),
  );

  const paramsByType = $derived.by(() => {
    const map = new Map<string, ParamRow[]>();
    for (const row of rows) {
      const type = row.param_type ?? '';
      map.set(type, [...(map.get(type) ?? []), row]);
    }
    return map;
  });
  const boundCount = $derived(rows.filter((row) => row.bound).length);
  const kindCounts = $derived.by(() => {
    const counts = new Map<string, number>();
    for (const row of rows) {
      const kind = (row.value_kind ?? '').trim();
      if (kind) counts.set(kind, (counts.get(kind) ?? 0) + 1);
    }
    return counts;
  });
  const kinds = $derived([...kindCounts.keys()].sort());
  const visible = $derived(
    rows.filter(
      (row) =>
        (typeFilter === 'all' || row.param_type === typeFilter) &&
        (!verifiedMethodsOnly || (row.http_method && row.http_method !== '?')) &&
        (boundFilter === 'all' || (boundFilter === 'bound' ? row.bound : !row.bound)) &&
        (kindFilter === 'all' || (row.value_kind ?? '') === kindFilter),
    ),
  );
  const rendered = $derived(showAll ? visible : visible.slice(0, 500));
  const paramsByHost = $derived.by(() => {
    const map = new Map<string, ParamRow[]>();
    for (const row of rendered) {
      const host = row.host || '(unknown host)';
      map.set(host, [...(map.get(host) ?? []), row]);
    }
    return map;
  });
  const hostKeys = $derived([...paramsByHost.keys()].sort());
  // Type sections group the FILTERED rows (visible), not every row by
  // type: bound/type/kind/method filters must narrow the type view too,
  // exactly like the host view does via `rendered`.
  const visibleByType = $derived.by(() => {
    const map = new Map<string, ParamRow[]>();
    for (const row of visible) {
      const type = row.param_type ?? '';
      map.set(type, [...(map.get(type) ?? []), row]);
    }
    return map;
  });
  const typeSections = $derived(
    typeOrder.filter((type) => visibleByType.has(type) && (typeFilter === 'all' || typeFilter === type)),
  );
  const needsCapButton = $derived(!showAll && (visible.length > 500 || typeSections.some((type) => (visibleByType.get(type)?.length ?? 0) > 500)));

  function expandAll(): void {
    scanRows.expand('params');
  }
</script>

{#if loading && !params}
  <div class="muted">Loading parameter rows…</div>
{:else}
  <div class="muted" style="margin-bottom: 1rem;">
    {rows.length} parameter(s) extracted from {crawledUrls} URL(s)
    {#if graphQlParams}
      · <strong>{graphQlParams}</strong> GraphQL field(s) extracted
    {:else if graphQlEndpoints.length}
      · <strong>{graphQlEndpoints.length}</strong> GraphQL endpoint(s) detected
    {/if}
  </div>

  {#if rows.length}
    <div class="filters" style="margin-bottom: 0.75rem;">
      <span class="muted" style="align-self: center;">Group by</span>
      <button type="button" data-pgroup="type" class:active={!groupByHost} onclick={() => onGroup('type')}>Type</button>
      <button type="button" data-pgroup="host" class:active={groupByHost} onclick={() => onGroup('host')}>Subdomain <span class="badge count">{hostKeys.length}</span></button>
    </div>
    <div class="filters" style="margin-bottom: 0.75rem;">
      {#each typeOrder.filter((type) => paramsByType.has(type)) as type (type)}
        <button type="button" data-ptype={type} class="param-type-filter" class:active={typeFilter === type} onclick={() => onTypeFilter(type)}>{typeLabels[type] || type} <span class="badge count">{visibleByType.get(type)?.length ?? 0}</span></button>
      {/each}
      <button type="button" data-ptype="all" class="param-type-filter" class:active={typeFilter === 'all'} onclick={() => onTypeFilter('all')}>All <span class="badge count">{rows.length}</span></button>
      <button type="button" id="param-method-filter" class="param-type-filter" class:active={verifiedMethodsOnly} title="Hide rows whose HTTP method was never determined (? unknown)" onclick={onVerifiedMethods}>Verified Methods Only</button>
    </div>
    <div class="filters" style="margin-bottom: 0.75rem;">
      <span class="muted" style="align-self: center;">Binding</span>
      <button type="button" data-pbound="all" class="param-type-filter" class:active={boundFilter === 'all'} onclick={() => onBoundFilter('all')}>All <span class="badge count">{rows.length}</span></button>
      <button type="button" data-pbound="bound" class="param-bound-filter" class:active={boundFilter === 'bound'} onclick={() => onBoundFilter('bound')}>Bound <span class="badge count">{boundCount}</span></button>
      <button type="button" data-pbound="unbound" class="param-bound-filter" class:active={boundFilter === 'unbound'} onclick={() => onBoundFilter('unbound')}>Unbound <span class="badge count">{rows.length - boundCount}</span></button>
      {#if kinds.length}<span class="muted" style="align-self: center; margin-left: 0.75rem;">Value kind</span>{/if}
      {#each kinds as kind (kind)}
        <button type="button" data-pkind={kind} class="param-kind-filter" class:active={kindFilter === kind} onclick={() => onKindFilter(kind)}>{kind} <span class="badge count">{kindCounts.get(kind) ?? 0}</span></button>
      {/each}
      {#if kindFilter !== 'all'}<button type="button" data-pkind="all" class="param-kind-filter" onclick={() => onKindFilter('all')}>Clear kind</button>{/if}
    </div>
  {/if}

  {#if needsCapButton}
    <div class="muted" style="margin:0.5rem 0">Showing the first 500 row(s) per list — <button type="button" class="secondary" onclick={expandAll}>Show all rows</button></div>
  {/if}

  <div class="actions" style="margin-bottom: 0.75rem;">
    <a class="btn secondary" href="/api/scans/{scan.id}/export?format=params">Export all params</a>
    <a class="btn secondary" href="/api/scans/{scan.id}/export?format=params-wordlist">Export param wordlist</a>
    <a class="btn secondary" href="/api/scans/{scan.id}/export?format=secrets-high" title="Critical and high severity rows only — verbatim values, for triage. For typed signal findings use “Export signal secrets”; for the full forensic dump use the export picker.">Export high-severity secrets</a>
  </div>

  {#if !rows.length}
    <p class="muted">No parameters extracted yet. Run a URI crawl to discover parameters from JavaScript files.</p>
  {:else if !visible.length}
    <p class="muted">No parameters of this type.</p>
  {:else if groupByHost}
    {#each hostKeys as host (host)}
      {@const hostRows = paramsByHost.get(host) ?? []}
      <details class="param-section">
        <summary><strong>{host}</strong> <span class="muted">({hostRows.length} parameter{hostRows.length === 1 ? '' : 's'})</span></summary>
        <div style="overflow:auto; margin-top: 0.5rem;">
          <table>
            <thead><tr><th>Parameter</th><th>Type</th><th>Method</th><th>Endpoint</th><th>Skeleton</th><th>Bound</th><th>Kind</th><th>Places</th><th>Source URL</th><th></th></tr></thead>
            <tbody>
              {#each hostRows as row, rowIndex (`${host} ${row.param_type ?? ''} ${row.param_name} ${row.source_url ?? ''} ${row.endpoint ?? ''} ${row.skeleton ?? ''} ${rowIndex}`)}
                <tr>
                  <td><code>{row.param_name}</code></td>
                  <td>{typeLabels[row.param_type ?? ''] || row.param_type}</td>
                  <td>{row.http_method ?? ''}</td>
                  <td class="url-col">{#if row.endpoint}<code>{row.endpoint}</code>{:else}<span class="muted">—</span>{/if}</td>
                  <td class="skel-col">{#if row.skeleton}<code>{row.skeleton}</code>{:else}<span class="muted">—</span>{/if}</td>
                  <td>{row.bound ? 'yes' : '—'}</td>
                  <td>{row.value_kind || '—'}</td>
                  <td>{row.occurrences ?? 1}</td>
                  <td class="url-col"><a class="url" href={row.source_url} target="_blank" rel="noopener">{row.source_url}</a></td>
                  <td class="curl-col"><RowActions scanId={scan.id} request={row} {openTarget} /></td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      </details>
    {/each}
  {:else}
    {#each typeSections as type (type)}
      <details class="param-section">
        <summary><strong>{typeLabels[type] || type}</strong> <span class="muted">({visibleByType.get(type)?.length ?? 0})</span></summary>
        <div style="overflow:auto; margin-top: 0.5rem;">
          <table>
            <thead><tr><th>Host</th><th>Parameter</th><th>Method</th><th>Endpoint</th><th>Skeleton</th><th>Bound</th><th>Kind</th><th>Places</th><th>Source URL</th><th></th></tr></thead>
            <tbody>
              {#each (showAll ? (visibleByType.get(type) ?? []) : (visibleByType.get(type) ?? []).slice(0, 500)) as row, rowIndex (`${type} ${row.host ?? ''} ${row.param_name} ${row.source_url ?? ''} ${row.endpoint ?? ''} ${row.skeleton ?? ''} ${rowIndex}`)}
                <tr>
                  <td>{row.host}</td>
                  <td><code>{row.param_name}</code></td>
                  <td>{row.http_method ?? ''}</td>
                  <td class="url-col">{#if row.endpoint}<code>{row.endpoint}</code>{:else}<span class="muted">—</span>{/if}</td>
                  <td class="skel-col">{#if row.skeleton}<code>{row.skeleton}</code>{:else}<span class="muted">—</span>{/if}</td>
                  <td>{row.bound ? 'yes' : '—'}</td>
                  <td>{row.value_kind || '—'}</td>
                  <td>{row.occurrences ?? 1}</td>
                  <td class="url-col"><a class="url" href={row.source_url} target="_blank" rel="noopener">{row.source_url}</a></td>
                  <td class="curl-col"><RowActions scanId={scan.id} request={row} {openTarget} /></td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      </details>
    {/each}
  {/if}

  {#if graphQlEndpoints.length}
    <details class="param-section">
      <summary><strong>GraphQL Endpoints</strong> <span class="muted">({graphQlEndpoints.length})</span></summary>
      <div style="overflow:auto; margin-top: 0.5rem;">
        <table>
          <thead><tr><th>Endpoint</th></tr></thead>
          <tbody>{#each graphQlEndpoints as url (url)}<tr><td><a class="url" href={url} target="_blank" rel="noopener">{url}</a></td></tr>{/each}</tbody>
        </table>
      </div>
    </details>
  {/if}
{/if}
