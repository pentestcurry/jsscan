<script lang="ts">
  import { onMount } from 'svelte';
  import { api } from '../lib/api';
  import type { HostRow, ScanDetail } from '../lib/scan-types';
  import TlsTab from '../components/TlsTab.svelte';

  interface TlsResponse {
    domain: string;
    count?: number;
    tls_hosts?: HostRow[];
    hosts?: HostRow[];
    scan_id?: string;
    [key: string]: unknown;
  }

  let { id }: { id: string } = $props();

  let scan = $state<TlsResponse | null>(null);
  let loading = $state(true);
  let error = $state('');

  onMount(() => {
    void (async () => {
      try {
        scan = await api<TlsResponse>(`/api/scans/${encodeURIComponent(id)}/tls`);
      } catch (err) {
        error = err instanceof Error ? err.message : String(err);
      } finally {
        loading = false;
      }
    })();
  });
</script>

{#if loading}
  <section class="panel"><h2>TLS</h2><div class="muted">Loading…</div></section>
{:else if error}
  <section class="panel"><h2>TLS</h2><p class="err">{error}</p></section>
{:else if scan}
  <section class="panel">
    <div class="actions" style="margin-bottom:0.75rem">
      <a class="btn secondary" href="#/scan/{id}">← Scan</a>
    </div>
    <h2>TLS Analysis — {scan.domain}</h2>
    <TlsTab hosts={scan.tls_hosts ?? scan.hosts ?? []} loading={false} />
  </section>
{/if}
