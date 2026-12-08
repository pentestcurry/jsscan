<script lang="ts">
  import type { Snippet } from 'svelte';
  import type { ScanDetail } from '../lib/scan-types';

  let {
    scan,
    liveEvent,
    children,
  }: {
    scan: ScanDetail;
    liveEvent?: { pct?: number; message?: string; stage?: string } | null;
    children: Snippet;
  } = $props();

  const pct = $derived(liveEvent?.pct ?? scan.progress?.pct ?? progressWidth(scan.status));
  const mode = $derived(progressMode(liveEvent?.stage ?? scan.status));
  const stalled = $derived(['queued', 'enumerating', 'probing', 'crawling'].includes(scan.status) && progressAgeMin(scan) > 1);
  const age = $derived(progressAgeMin(scan));
  const stall = $derived(age >= 3 && ['queued', 'enumerating', 'probing', 'crawling'].includes(scan.status));

  function progressWidth(status: string): number {
    switch (status) {
      case 'queued': return 2;
      case 'enumerating': return 35;
      case 'probing': return 70;
      case 'crawling': return 85;
      case 'stopped':
      case 'cancelled':
      case 'done':
      case 'error': return 100;
      default: return 5;
    }
  }

  function progressMode(status: string): string {
    return ['queued', 'enumerating', 'probing', 'crawling'].includes(status) ? `active ${status}` : '';
  }

  function progressAgeMin(item: ScanDetail): number {
    if (!item.progress_at) return 0;
    const t = Date.parse(item.progress_at);
    return Number.isFinite(t) ? (Date.now() - t) / 60000 : 0;
  }
</script>

{#snippet progressBar()}
  <div class="progress {mode}{stalled ? ' progress-stalled' : ''}"><i id="bar" style="width:{pct}%"></i></div>
{/snippet}

{@render progressBar()}
<div id="progress-msg" class="muted">{liveEvent?.message ?? scan.progress?.message ?? ''}</div>
{#if stall}
  <p class="err">No progress for {Math.round(age)} minute(s) — the {scan.status} worker may have been lost, for example by a server restart. Stop the run, then Resume; hosts and URLs are kept.</p>
{/if}
{#if scan.error}<p class="err">{scan.error}</p>{/if}
{@render children()}
