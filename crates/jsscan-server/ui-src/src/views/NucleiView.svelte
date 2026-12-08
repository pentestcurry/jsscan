<script lang="ts">
  import { onMount } from 'svelte';
  import { api } from '../lib/api';
  import type { ScanDetail } from '../lib/scan-types';
  import NucleiTab from '../components/NucleiTab.svelte';

  let { id }: { id: string } = $props();

  let scan = $state<ScanDetail | null>(null);
  let loading = $state(true);
  let error = $state('');
  let severity = $state('all');

  onMount(() => {
    void (async () => {
      try {
        scan = await api<ScanDetail>(`/api/scans/${encodeURIComponent(id)}/nuclei`);
      } catch (err) {
        error = err instanceof Error ? err.message : String(err);
      } finally {
        loading = false;
      }
    })();
  });
</script>

{#if loading}
  <section class="panel"><h2>Nuclei</h2><div class="muted">Loading…</div></section>
{:else if error}
  <section class="panel"><h2>Nuclei</h2><p class="err">{error}</p></section>
{:else if scan}
  <section class="panel">
    <div class="actions" style="margin-bottom:0.75rem">
      <a class="btn secondary" href="#/scan/{id}">← Scan</a>
    </div>
    <h2>Nuclei Findings — {scan.domain}</h2>
    <NucleiTab {scan} {severity} onSeverity={(value) => (severity = value)} />
  </section>
{/if}
