<script lang="ts">
  import { scanRows } from '../lib/scan-rows.svelte';
  import type { ModuleBindingRow, SourceMapRow } from '../lib/scan-store';

  let {
    maps,
    bindings,
    mapsLoading,
    bindingsLoading,
  }: {
    maps: SourceMapRow[] | null;
    bindings: ModuleBindingRow[] | null;
    mapsLoading: boolean;
    bindingsLoading: boolean;
  } = $props();


  const mapRows = $derived(maps ?? []);
  const bindingRows = $derived(bindings ?? []);
  const listedMaps = $derived(scanRows.showAll('sourcenames') ? mapRows : mapRows.slice(0, 500));
  const listedBindings = $derived(scanRows.showAll('moduleexports') ? bindingRows : bindingRows.slice(0, 500));
</script>

<section>
  <h3>Source-map identifiers</h3>
  <div class="muted" style="margin-bottom: 0.5rem;">The identifiers the pre-bundled code used — where a map names them, the bundle's minified labels have originals.</div>
  {#if mapsLoading && !maps}
    <div class="muted">Loading source-map names…</div>
  {:else if mapRows.length === 0}
    <div class="muted">No source-map identifiers recorded — no crawled map carried a names[] array.</div>
  {:else}
    {#each listedMaps as map (map.source_url)}
      <details class="tls-host">
        <summary><strong>{map.source_url}</strong> — {map.count} name(s)</summary>
        <div class="muted" style="word-break: break-word;">{(map.names ?? []).join(', ')}</div>
      </details>
    {/each}
    {#if !scanRows.showAll('sourcenames') && mapRows.length > 500}
      <div class="muted" style="margin:0.5rem 0">Showing 500 of {mapRows.length} source map(s) — <button type="button" class="secondary" onclick={() => scanRows.expand('sourcenames')}>Show all</button></div>
    {/if}
  {/if}

  <h3 style="margin-top: 1.5rem;">Module bindings (one hop)</h3>
  <div class="muted" style="margin-bottom: 0.5rem;">Symbols a module exports and the module that imports them — same-host, one hop, no taint analysis.</div>
  {#if bindingsLoading && !bindings}
    <div class="muted">Loading module bindings…</div>
  {:else if bindingRows.length === 0}
    <div class="muted">No module bindings recorded — the crawl did not resolve a webpack/vite module map on this estate.</div>
  {:else}
    <div style="overflow:auto">
      <table>
        <thead><tr><th>Symbol</th><th>Defined in</th><th>Module</th><th>Imported by</th></tr></thead>
        <tbody>
          {#each listedBindings as binding, index (`${binding.exported_symbol ?? ''}-${binding.source_url ?? ''}-${binding.ref_url ?? ''}-${index}`)}
            <tr>
              <td><code>{binding.exported_symbol}</code></td>
              <td><a class="url" href={binding.source_url} target="_blank" rel="noopener">{binding.source_url}</a></td>
              <td>{binding.module_id ?? ''}</td>
              <td><a class="url" href={binding.ref_url} target="_blank" rel="noopener">{binding.ref_url}</a></td>
            </tr>
          {/each}
        </tbody>
      </table>
      {#if !scanRows.showAll('moduleexports') && bindingRows.length > 500}
        <div class="muted">Showing 500 of {bindingRows.length} binding(s) — <button type="button" class="secondary" onclick={() => scanRows.expand('moduleexports')}>Show all</button></div>
      {/if}
    </div>
  {/if}
</section>
