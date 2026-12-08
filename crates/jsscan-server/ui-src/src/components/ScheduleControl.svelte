<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import { api } from '../lib/api';
  import { scheduleInfo } from '../lib/dashboard';
  import { showToast } from '../lib/toast';
  import type { ScanDetail } from '../lib/scan-types';

  let {
    scan,
    onScan,
  }: {
    scan: ScanDetail;
    onScan: (scan: ScanDetail) => void;
  } = $props();

  const info = $derived(scheduleInfo(scan as unknown as Record<string, unknown>));
  let intervalValue = $state('');
  let webhookValue = $state('');
  let busy = $state(false);
  let lastScanId = $state('');

  $effect(() => {
    if (scan.id !== lastScanId) {
      lastScanId = scan.id;
      intervalValue = info.mins > 0 ? String(info.mins) : '';
      webhookValue = info.webhook;
    }
  });

  async function patch(payload: Record<string, unknown>): Promise<void> {
    busy = true;
    try {
      const next = await api<ScanDetail>(`/api/scans/${encodeURIComponent(scan.id)}/schedule`, {
        method: 'PATCH',
        body: payload,
      });
      onScan(next);
      const nextInfo = scheduleInfo(next as unknown as Record<string, unknown>);
      showToast(
        nextInfo.mins > 0
          ? nextInfo.paused
            ? `Monitoring paused (every ${nextInfo.mins}m)`
            : `Monitoring every ${nextInfo.mins} minute(s)`
          : 'Monitoring cleared',
        'info',
      );
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      busy = false;
    }
  }

  function apply(): void {
    const mins = Number.parseInt(intervalValue, 10) || 0;
    if (mins <= 0) {
      showToast('Enter an interval in minutes', 'error');
      return;
    }
    void patch({
      schedule_interval_min: mins,
      schedule_paused: false,
      webhook_url: webhookValue.trim(),
    });
  }
</script>

<div class="actions schedule-control" id="schedule-actions" data-scan={scan.id}>
  <span class="muted">Monitor</span>
  <input type="number" id="schedule-interval" min="1" placeholder="minutes" bind:value={intervalValue} aria-label="Schedule interval in minutes" />
  <button type="button" class="secondary" id="schedule-apply" disabled={busy} onclick={apply}>{info.mins > 0 ? 'Update' : 'Schedule'}</button>
  {#if info.mins > 0}
    <button type="button" class="secondary" id="schedule-pause" disabled={busy} onclick={() => void patch({ schedule_paused: !info.paused })}>{info.paused ? 'Resume' : 'Pause'}</button>
    <button type="button" class="secondary" id="schedule-clear" disabled={busy} onclick={() => void patch({ schedule_interval_min: 0 })}>Clear</button>
  {/if}
  <input type="text" id="schedule-webhook" placeholder="webhook URL (optional)" bind:value={webhookValue} aria-label="Webhook URL for diff alerts" />
</div>
