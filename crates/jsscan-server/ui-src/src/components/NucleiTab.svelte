<script lang="ts">
  import type { ScanDetail } from '../lib/scan-types';

  let {
    scan,
    severity,
    onSeverity,
  }: {
    scan: ScanDetail;
    severity: string;
    onSeverity: (value: string) => void;
  } = $props();

  const results = $derived(scan.nuclei_results ?? []);
  const nuclei = $derived(scan.nuclei ?? null);
  const progress = $derived(scan.progress ?? {});
  const running = $derived(scan.status === 'crawling' && progress.stage === 'nuclei' && results.length === 0);
  const nucleiOptions = $derived(scan.options?.nuclei ?? null);
  const skipped = $derived(scan.options?.skip_nuclei === true);
  const cutShort = $derived((scan.warnings ?? []).find((warning) => /nuclei stage cut short/i.test(warning)));
  const visible = $derived(results.filter((result) => severity === 'all' || result.severity === severity));
</script>

{#if nucleiOptions}
  <div class="muted" style="margin-bottom:0.5rem">Configured: {JSON.stringify(nucleiOptions)}</div>
{/if}
{#if skipped}
  <p class="muted" style="margin-bottom:0.75rem">Nuclei was skipped for this scan (opted out at start or on the URI page). Crawl data, URLs, parameters and secrets are unaffected.</p>
{/if}
{#if running}
  <p class="muted" style="margin-bottom:0.75rem"><strong>Nuclei running.</strong> {progress.message || 'Scanning prioritized URLs…'} Results appear here when the pass finishes (batch save — nothing streams into this tab mid-run). Default cap: 8 prioritised URLs unless the scan is unlimited; stage timeout ~15 minutes.</p>
{/if}
{#if cutShort}
  <div class="scan-banner" role="alert" style="margin-bottom:0.75rem"><span aria-hidden="true">⚠</span> {cutShort} — an unfinished pass is not evidence that there is nothing to find.</div>
{/if}

<div class="muted" style="margin-bottom: 1rem;">
  {results.length} finding(s) — {nuclei ? JSON.stringify(nuclei.severities ?? {}) : 'N/A'}{nuclei?.matches && nuclei.matches > results.length ? ` · ${nuclei.matches} raw match(es)` : ''}
</div>

{#if results.length}
  <div class="filters">
    {#each ['all', 'critical', 'high', 'medium', 'low', 'info'] as item (item)}
      <button type="button" data-sev={item} class:active={severity === item} onclick={() => onSeverity(item)}>{item}</button>
    {/each}
  </div>
  <div style="overflow:auto">
    <table>
      <thead><tr><th>Severity</th><th>Template</th><th>Host</th><th>Matched At</th><th>Matcher</th><th>Type</th></tr></thead>
      <tbody>
        {#each visible as result, index (`${result.template_id ?? result.template ?? ''}-${result.host ?? ''}-${result.matched_at ?? ''}-${index}`)}
          <tr class="sev-{result.severity ?? 'info'}">
            <td><span class="sev-badge sev-{result.severity ?? 'info'}">{result.severity || 'info'}</span></td>
            <td>{result.template_id || result.template}</td>
            <td>{result.host}</td>
            <td>{result.matched_at}</td>
            <td>{result.matcher_name}</td>
            <td>{result.type}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{:else}
  <p class="muted">{cutShort ? 'The pass was cut short before it finished, so this list is empty because the scan did not complete — not because the target is clean.' : 'No Nuclei findings. Run a scan with live check and crawl to trigger Nuclei scanning.'}</p>
{/if}
