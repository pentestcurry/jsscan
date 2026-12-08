<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import { api } from '../lib/api';
  import { scheduleInfo } from '../lib/dashboard';
  import { ACTIVE_STATUS, fmtNum, fmtTime, statusText } from '../lib/format';
  import { showToast } from '../lib/toast';
  import type { ScanSummary } from '../lib/types';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';

  interface DeleteResponse {
    deleted?: string[];
    skipped?: Record<string, unknown>;
    [key: string]: unknown;
  }

  let scans = $state<ScanSummary[]>([]);
  let loaded = $state(false);
  let error = $state('');
  let selectedIds = $state<Set<string>>(new Set());
  let busyIds = $state<Set<string>>(new Set());
  let deletingSelected = $state(false);
  let confirmOptions: { title: string; detail?: string; confirmLabel?: string } | null = $state(null);
  let confirmResolver: ((value: boolean) => void) | null = null;
  let pollTimer: number | undefined;

  const selectedRows = $derived(scans.filter((scan) => selectedIds.has(scan.id)));
  const comparablePair = $derived(
    selectedRows.length === 2 && selectedRows[0].domain === selectedRows[1].domain ? selectedRows : null,
  );
  const compareTitle = $derived(
    selectedRows.length !== 2
      ? 'Select exactly two runs to diff them (newer against older)'
      : comparablePair
        ? 'Diff these two runs (newer against older)'
        : 'Both runs must be for the same domain',
  );
  const allSelected = $derived(scans.length > 0 && selectedIds.size === scans.length);

  function scheduleBadge(scan: ScanSummary): { label: string; title: string; paused: boolean } | null {
    const info = scheduleInfo(scan as unknown as Record<string, unknown>);
    if (!(info.mins > 0)) return null;
    return info.paused
      ? {
          label: '⏸ Paused',
          title: 'Monitoring paused — the interval and history are kept, nothing fires until you resume',
          paused: true,
        }
      : {
          label: `⏱ Every ${info.mins}m`,
          title: `A fresh scan runs every ${info.mins} minute(s); a webhook alert fires when a run adds hosts, secrets, nuclei findings or changed JS`,
          paused: false,
        };
  }

  function confirm(title: string, detail?: string): Promise<boolean> {
    return new Promise((resolve) => {
      confirmResolver = resolve;
      confirmOptions = { title, detail, confirmLabel: 'Delete' };
    });
  }

  function resolveConfirm(value: boolean): void {
    const resolve = confirmResolver;
    confirmResolver = null;
    resolve?.(value);
  }

  async function loadScans(): Promise<void> {
    try {
      const list = await api<ScanSummary[]>('/api/scans');
      scans = Array.isArray(list) ? list : [];
      const live = new Set(scans.map((scan) => scan.id));
      selectedIds = new Set([...selectedIds].filter((id) => live.has(id)));
      error = '';
      loaded = true;
      restartPoll();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
      loaded = true;
    }
  }

  function restartPoll(): void {
    if (pollTimer) window.clearInterval(pollTimer);
    pollTimer = undefined;
    const activeIds = new Set(scans.filter((scan) => ACTIVE_STATUS.has(scan.status)).map((scan) => scan.id));
    if (!activeIds.size) return;

    pollTimer = window.setInterval(async () => {
      if (document.hidden) return;
      try {
        const fresh = await api<ScanSummary[]>('/api/scans');
        const next = Array.isArray(fresh) ? fresh : [];
        const freshActive = new Set(next.filter((scan) => ACTIVE_STATUS.has(scan.status)).map((scan) => scan.id));
        if (freshActive.size !== activeIds.size || [...activeIds].some((id) => !freshActive.has(id))) {
          scans = next;
          const live = new Set(scans.map((scan) => scan.id));
          selectedIds = new Set([...selectedIds].filter((id) => live.has(id)));
          restartPoll();
          return;
        }

        const byId = new Map(next.map((scan) => [scan.id, scan]));
        scans = scans.map((scan) => {
          const updated = byId.get(scan.id);
          return updated ? { ...scan, progress: updated.progress, progress_at: updated.progress_at, status: updated.status } : scan;
        });
      } catch {
        // The next tick retries; a transient dashboard restart must not blank History.
      }
    }, 5000);
  }

  function toggleScan(id: string, checked: boolean): void {
    const next = new Set(selectedIds);
    if (checked) next.add(id);
    else next.delete(id);
    selectedIds = next;
  }

  function toggleAll(checked: boolean): void {
    selectedIds = checked ? new Set(scans.map((scan) => scan.id)) : new Set();
  }

  function compareSelected(): void {
    if (selectedRows.length !== 2) {
      showToast('Select exactly two runs to compare', 'error');
      return;
    }
    if (!comparablePair) {
      showToast('Both runs must be for the same domain', 'error');
      return;
    }
    const sorted = [...comparablePair].sort(
      (a, b) => new Date(a.created_at ?? '').getTime() - new Date(b.created_at ?? '').getTime(),
    );
    const older = sorted[0];
    const newer = sorted[1];
    window.location.hash = `#/scan/${newer.id}/diff?other=${older.id}`;
  }

  async function deleteSelected(): Promise<void> {
    const ids = [...selectedIds];
    if (!ids.length || deletingSelected) return;
    if (!(await confirm(`Delete ${ids.length} scan(s)?`, 'Every host, URL, secret and finding stored for the selected run(s) is removed permanently.'))) return;

    deletingSelected = true;
    try {
      const res = await api<DeleteResponse>('/api/scans/delete', {
        method: 'POST',
        body: { ids },
      });
      const deleted = res.deleted ?? [];
      for (const id of deleted) selectedIds.delete(id);
      selectedIds = new Set(selectedIds);
      const skipped = Object.keys(res.skipped ?? {});
      if (skipped.length) {
        showToast(`Deleted ${deleted.length}, skipped ${skipped.length} (${skipped.join(', ')})`, 'error');
      } else {
        showToast(`Deleted ${deleted.length} scan(s)`, 'info');
      }
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      deletingSelected = false;
      await loadScans();
    }
  }

  async function rescan(id: string): Promise<void> {
    if (busyIds.has(id)) return;
    const next = new Set(busyIds);
    next.add(id);
    busyIds = next;
    try {
      await api(`/api/scans/${encodeURIComponent(id)}/rescan`, { method: 'POST', body: {} });
      showToast('Rescan started', 'info');
      await loadScans();
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
      const cleared = new Set(busyIds);
      cleared.delete(id);
      busyIds = cleared;
    }
  }

  async function deleteOne(id: string): Promise<void> {
    if (!(await confirm('Delete this scan?', 'Every host, URL, secret and finding stored for this run is removed permanently.'))) return;
    const next = new Set(busyIds);
    next.add(id);
    busyIds = next;
    try {
      await api(`/api/scans/${encodeURIComponent(id)}`, { method: 'DELETE' });
      showToast('Scan deleted', 'info');
      selectedIds.delete(id);
      selectedIds = new Set(selectedIds);
      await loadScans();
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
      const cleared = new Set(busyIds);
      cleared.delete(id);
      busyIds = cleared;
    }
  }

  onMount(() => {
    void loadScans();
  });

  onDestroy(() => {
    if (pollTimer) window.clearInterval(pollTimer);
  });
</script>

<section class="panel">
  <h2>History</h2>

  {#if !loaded}
    <div class="muted">Loading…</div>
  {:else if error}
    <p class="err">{error}</p>
  {:else if scans.length === 0}
    <p class="muted">No scans yet.</p>
    <a class="btn" href="#/scan">New scan</a>
  {:else}
    <div class="actions" style="margin-bottom:0.75rem">
      <label class="check">
        <input type="checkbox" id="select-all-scans" checked={allSelected} onchange={(event) => toggleAll((event.currentTarget as HTMLInputElement).checked)} />
        Select all
      </label>
      <button type="button" class="secondary" id="compare-selected" disabled={!comparablePair} title={compareTitle} onclick={compareSelected}>Compare (2)</button>
      <button type="button" class="danger" id="delete-selected" disabled={selectedIds.size === 0 || deletingSelected} onclick={() => void deleteSelected()}>
        {deletingSelected ? 'Deleting…' : selectedIds.size ? `Delete selected (${selectedIds.size})` : 'Delete selected'}
      </button>
      <span class="muted">{scans.length} scan(s)</span>
    </div>

    <div class="list">
      {#each scans as scan (scan.id)}
        {@const badge = scheduleBadge(scan)}
        <div class="history-row">
          <input
            type="checkbox"
            class="scan-check"
            checked={selectedIds.has(scan.id)}
            aria-label="Select scan {scan.domain}"
            onchange={(event) => toggleScan(scan.id, (event.currentTarget as HTMLInputElement).checked)}
          />
          <a href="#/scan/{scan.id}">
            <div>
              <div class="domain">{scan.domain}</div>
              <div class="meta">
                <span class="scan-status" data-scan={scan.id} title={scan.progress?.message ?? ''}>{statusText(scan)}</span>
                · names {fmtNum(scan.name_count)} · alive {fmtNum(scan.alive_count)}
                {#if badge}<span class="badge schedule{ badge.paused ? ' paused' : ''}" title={badge.title}>{badge.label}</span>{/if}
              </div>
            </div>
            <div class="meta">{fmtTime(scan.created_at)}</div>
          </a>
          <button
            type="button"
            class="btn secondary rescan-btn"
            disabled={busyIds.has(scan.id)}
            title="Re-run subdomain + URI scan and merge new data"
            onclick={() => void rescan(scan.id)}
          >
            {busyIds.has(scan.id) ? 'Rescanning…' : 'Scan again'}
          </button>
          <button
            type="button"
            class="btn danger delete-btn"
            disabled={busyIds.has(scan.id)}
            title="Delete scan and all its data"
            onclick={() => void deleteOne(scan.id)}
          >
            {busyIds.has(scan.id) ? 'Deleting…' : 'Delete'}
          </button>
        </div>
      {/each}
    </div>
  {/if}
</section>

<ConfirmDialog bind:options={confirmOptions} {resolveConfirm} />
