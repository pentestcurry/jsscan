<script lang="ts">
  import { onMount } from 'svelte';
  import { api } from '../lib/api';
  import { methodFor } from '../lib/replay';
  import type { ScanDetail } from '../lib/scan-types';
  import ReplayModal from '../components/ReplayModal.svelte';
  import RowActions from '../components/RowActions.svelte';

  interface AuthDiffRow {
    verdict?: string;
    method?: string;
    url?: string;
    host?: string;
    auth_status?: number | string;
    unauth_status?: number | string;
    note?: string;
    second_id?: string;
    [key: string]: unknown;
  }

  let { id }: { id: string } = $props();

  let domain = $state('');
  let rows = $state<AuthDiffRow[]>([]);
  let hasSecondary = $state(false);
  let loading = $state(true);
  let error = $state('');
  let filter = $state<'all' | 'confirmed_idor' | 'potential_bac'>('all');
  let replayOpen = $state(false);
  let replayTarget: { label: string; payload: Record<string, unknown> } | null = $state(null);

  const flagged = $derived(rows.filter((row) => row.verdict === 'potential_bac').length);
  const confirmed = $derived(rows.filter((row) => row.verdict === 'confirmed_idor').length);
  const walled = $derived(rows.filter((row) => row.verdict === 'auth_walls').length);
  const secondId = $derived(rows.find((row) => row.second_id)?.second_id || 'unauthenticated');
  const twoRoles = $derived(secondId === 'secondary_auth');
  const shown = $derived(
    filter === 'confirmed_idor'
      ? rows.filter((row) => row.verdict === 'confirmed_idor')
      : filter === 'potential_bac'
        ? rows.filter((row) => row.verdict === 'potential_bac')
        : rows,
  );

  function verdictClass(verdict: string | undefined): string {
    if (verdict === 'confirmed_idor') return 'sev-critical';
    if (verdict === 'potential_bac') return 'sev-high';
    if (verdict === 'auth_walls') return 'sev-low';
    return 'sev-info';
  }

  function openReplay(target: { label: string; payload: Record<string, unknown> }): void {
    replayTarget = target;
    replayOpen = true;
  }

  onMount(() => {
    void (async () => {
      try {
        const res = await api<ScanDetail>(`/api/scans/${encodeURIComponent(id)}`).catch(() => null);
        domain = res?.domain ?? '';
        hasSecondary = Boolean(res?.options?.secondary_auth);
      } catch {
        domain = '';
      }
      try {
        const loaded = await api<AuthDiffRow[]>(`/api/scans/${encodeURIComponent(id)}/authdiff`);
        const order: Record<string, number> = { confirmed_idor: 0, potential_bac: 1, auth_walls: 2 };
        rows = [...(Array.isArray(loaded) ? loaded : [])].sort(
          (a, b) =>
            (order[a.verdict ?? ''] ?? 2) - (order[b.verdict ?? ''] ?? 2) ||
            String(a.host ?? '').localeCompare(String(b.host ?? '')) ||
            String(a.url ?? '').localeCompare(String(b.url ?? '')),
        );
      } catch (err) {
        error = err instanceof Error ? err.message : String(err);
      } finally {
        loading = false;
      }
    })();
  });
</script>

{#if loading}
  <section class="panel"><h2>Auth diff</h2><div class="muted">Loading…</div></section>
{:else if error}
  <section class="panel"><h2>Auth diff</h2><p class="err">{error}</p></section>
{:else}
  <section class="panel">
    <div class="actions" style="margin-bottom:0.75rem">
      <a class="btn secondary" href="#/scan/{id}">← Scan</a>
      {#if rows.length}<a class="btn secondary" href="/api/scans/{id}/export?format=routes-verified">Export verified routes</a>{/if}
    </div>
    <h2>Auth Differential Replay — {domain}</h2>
    <div class="muted" style="margin-bottom:1rem;">
      {#if rows.length}
        {rows.length} endpoint(s) replayed — {confirmed} <strong>confirmed_idor</strong>, {flagged} potential_bac, {walled} behind a wall.
        {#if confirmed}
          Confirmed means a different identifier still returned a matching object; review those first.
        {:else if flagged}
          These say "look here", not "confirmed": only you can decide whether the second identity may see this data.
        {/if}
        <br />Compared: the scan's auth config against <strong>{twoRoles ? 'the secondary (low-priv) identity' : 'an unauthenticated client'}</strong>.
        {#if twoRoles}Two real roles answering identically is the IDOR case.{:else}Add a secondary identity to turn this into a role-versus-role IDOR test.{/if}
      {:else}
        No differential replay has run. Turn <strong>Auth diff: on</strong> on the URI page and start a crawl — verified routes are then replayed with the scan's auth config and {twoRoles ? 'the secondary identity' : 'an unauthenticated client'}.
      {/if}
    </div>

    {#if flagged > 0 && !hasSecondary}
      <p class="warn" style="border-left:3px solid var(--warn);padding:.4rem .7rem;background:var(--warn-soft);border-radius:var(--r-md)">Potential BAC rows were found but no second identity was supplied. The replay compared against an anonymous client — this finds missing auth checks, not one user reaching another's data. Supply a Secondary Auth credential to run the two-real-roles check.</p>
    {/if}

    {#if rows.length}
      <div class="filters" id="authdiff-filters">
        <button type="button" data-adf="all" class:active={filter === 'all'} onclick={() => (filter = 'all')}>All <span class="badge count">{rows.length}</span></button>
        <button type="button" data-adf="confirmed_idor" class:active={filter === 'confirmed_idor'} onclick={() => (filter = 'confirmed_idor')}>confirmed_idor <span class="badge count">{confirmed}</span></button>
        <button type="button" data-adf="potential_bac" class:active={filter === 'potential_bac'} onclick={() => (filter = 'potential_bac')}>potential_bac <span class="badge count">{flagged}</span></button>
      </div>

      {#if shown.length}
        <div style="overflow:auto">
          <table>
            <thead><tr><th>Verdict</th><th>Method</th><th>Endpoint</th><th class="hide-sm">Auth</th><th class="hide-sm">{twoRoles ? 'Low-priv' : 'Unauth'}</th><th class="hide-sm">Note</th><th></th></tr></thead>
            <tbody>
              {#each shown as row, index (`${row.verdict ?? ''}-${row.url ?? ''}-${index}`)}
                {@const request = { http_method: row.method, endpoint: row.url, host: row.host }}
                <tr>
                  <td><span class="badge {verdictClass(row.verdict)}">{row.verdict || '—'}</span></td>
                  <td>{methodFor(request)}</td>
                  <td class="url-col"><a class="url" href={row.url} target="_blank" rel="noopener">{row.url}</a></td>
                  <td class="hide-sm">{row.auth_status}</td>
                  <td class="hide-sm">{row.unauth_status}</td>
                  <td class="hide-sm muted">{row.note || ''}</td>
                  <td class="curl-col"><RowActions scanId={id} request={request} openTarget={openReplay} /></td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {:else}
        <p class="muted">No endpoints with this verdict — switch back to “All”.</p>
      {/if}
    {/if}
  </section>
{/if}

<ReplayModal bind:open={replayOpen} scanId={id} target={replayTarget} />
