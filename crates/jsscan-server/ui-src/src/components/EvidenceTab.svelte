<script lang="ts">
  import { onMount } from 'svelte';
  import { api } from '../lib/api';
  import { showToast } from '../lib/toast';
  import ConfirmDialog from './ConfirmDialog.svelte';

  interface EvidenceRow {
    source?: string;
    kind?: string;
    method?: string;
    host?: string;
    path?: string;
    url?: string;
    status_code?: number;
    verified?: boolean | null;
    title?: string;
    note?: string;
    [key: string]: unknown;
  }

  interface EvidenceSummary {
    total?: number;
    by_source?: Record<string, number>;
    paths?: number;
    unique_operations?: number | string;
    specs?: number;
    unique_specs?: number;
    historical?: number;
    verified?: number;
    unverified?: number;
    pending?: number;
    collected_at?: string;
    collection_runs?: number;
    last_run_rows?: number;
    last_run_hosts?: number;
    [key: string]: unknown;
  }

  interface EvidenceResponse {
    scan_id: string;
    rows?: EvidenceRow[];
    summary?: EvidenceSummary;
    auth_configured?: boolean;
    [key: string]: unknown;
  }

  const SOURCE_LABELS: Record<string, string> = {
    openapi: 'OpenAPI',
    wayback: 'Wayback',
    certspotter: 'CT (Cert Spotter)',
    rapiddns: 'RapidDNS',
    urlscan: 'urlscan',
    commoncrawl: 'Common Crawl',
  };

  let { scanId, onTotal }: { scanId: string; onTotal?: (total: number) => void } = $props();

  let data = $state<EvidenceResponse | null>(null);
  let loading = $state(true);
  let error = $state('');
  let source = $state('all');
  let useAuth = $state(false);
  let bearer = $state('');
  let status = $state('');
  let busy = $state<'collect' | 'verify' | ''>('');
  let confirmOptions: { title: string; detail?: string; confirmLabel?: string } | null = $state(null);
  let confirmResolver: ((value: boolean) => void) | null = null;

  const rows = $derived(data?.rows ?? []);
  const summary = $derived(data?.summary ?? {});
  const authAvailable = $derived(data?.auth_configured === true);
  const visible = $derived(source === 'all' ? rows : rows.filter((row) => row.source === source));
  const grouped = $derived.by(() => {
    const map = new Map<string, EvidenceRow[]>();
    for (const row of visible) {
      const key = row.source || '(unknown)';
      map.set(key, [...(map.get(key) ?? []), row]);
    }
    return map;
  });
  const sources = $derived(Object.keys(summary.by_source ?? {}).sort());
  const neverCollected = $derived(!summary.collected_at);
  const noHosts = $derived(summary.last_run_hosts === 0);

  function confirmVerify(): Promise<boolean> {
    return new Promise((resolve) => {
      confirmResolver = resolve;
      confirmOptions = {
        title: 'Verify evidence with non-mutating requests?',
        detail: "Sends one GET/HEAD/OPTIONS per concrete path (up to 20), sequentially at 1 request/second, under netguard and this scan's scope. POST/PUT/PATCH/DELETE operations are probed with OPTIONS, never the mutating verb. Templates with {...} are skipped. Only run this on a target you are authorised to test.",
        confirmLabel: 'Verify',
      };
    });
  }

  function resolveConfirm(value: boolean): void {
    const resolve = confirmResolver;
    confirmResolver = null;
    resolve?.(value);
  }

  async function load(force = false): Promise<void> {
    if (!force && data?.scan_id === scanId) {
      loading = false;
      return;
    }
    loading = true;
    error = '';
    try {
      const res = await api<EvidenceResponse>(`/api/scans/${encodeURIComponent(scanId)}/evidence?limit=500`);
      data = res;
      if (!res.auth_configured) useAuth = false;
      onTotal?.(res.summary?.total ?? 0);
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      loading = false;
    }
  }

  async function collect(): Promise<void> {
    if (!data || busy) return;
    busy = 'collect';
    status = 'Collecting OpenAPI and targeted Wayback evidence; this can take several minutes.';
    try {
      const res = await api<{ collected?: number; warnings?: string[] }>(
        `/api/scans/${encodeURIComponent(data.scan_id)}/evidence/collect`,
        {
          method: 'POST',
          body: {
            sources: ['openapi', 'wayback'],
            max_hosts: 25,
            wayback_limit: 200,
            wayback_delay_ms: 3000,
            use_auth: useAuth,
            bearer_token: bearer.trim(),
          },
        },
      );
      showToast(`Collected ${res.collected ?? 0} evidence row(s)`, 'ok');
      if (res.warnings?.[0]) showToast(res.warnings[0], 'info');
      status = '';
      await load(true);
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
      status = '';
    } finally {
      busy = '';
    }
  }

  async function verify(): Promise<void> {
    if (!data || busy) return;
    if (!(await confirmVerify())) return;
    busy = 'verify';
    try {
      const res = await api<{ checked?: number; verified?: number; rejected?: number; skipped?: number }>(
        `/api/scans/${encodeURIComponent(data.scan_id)}/evidence/verify`,
        {
          method: 'POST',
          body: { limit: 20, use_auth: useAuth, bearer_token: bearer.trim() },
        },
      );
      showToast(
        `Checked ${res.checked ?? 0}: ${res.verified ?? 0} present, ${res.rejected ?? 0} not found, ${res.skipped ?? 0} skipped`,
        res.verified ? 'ok' : 'info',
      );
      await load(true);
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      busy = '';
    }
  }

  function cell(value: unknown, cap = 220): string {
    return String(value ?? '').slice(0, cap);
  }

  onMount(() => {
    void load(false);
  });

  $effect(() => {
    if (data?.scan_id && data.scan_id !== scanId) {
      data = null;
      void load(true);
    }
  });
</script>

<div id="evidence-panel" data-scan={scanId}>
  {#if loading && !data}
    <div class="muted">Loading evidence for this scan…</div>
  {:else if error}
    <p class="err">Evidence read failed: {error}</p>
  {:else if data}
    <div class="muted" style="margin-bottom:.75rem">
      Independent evidence stored verbatim. OpenAPI operations come from the host's own spec;
      Wayback rows are historical URLs, not proof they answer today. Verification is a separate,
      explicit GET/HEAD/OPTIONS pass under netguard and the scan's scope; non-GET operations use
      an OPTIONS probe, never the mutating verb.
    </div>
    <div class="counts">
      <span>total <strong>{summary.total ?? rows.length}</strong></span>
      <span>OpenAPI ops <strong>{summary.paths ?? 0}</strong> · unique <strong>{summary.unique_operations ?? '—'}</strong></span>
      <span>specs <strong>{summary.specs ?? 0}{summary.unique_specs != null ? ` (${summary.unique_specs} unique)` : ''}</strong></span>
      <span>Wayback URLs <strong>{summary.historical ?? 0}</strong></span>
      <span>verified <strong>{summary.verified ?? 0}</strong></span>
      <span>not found <strong>{summary.unverified ?? 0}</strong></span>
      <span>pending <strong>{summary.pending ?? 0}</strong></span>
    </div>

    <div class="actions" style="margin-bottom:.75rem">
      <button type="button" id="evidence-collect" disabled={busy !== ''} onclick={() => void collect()}>{busy === 'collect' ? 'Collecting… (Wayback can take minutes)' : 'Collect OpenAPI + targeted Wayback'}</button>
      <button type="button" class="secondary" id="evidence-verify" disabled={busy !== ''} title="One GET/HEAD/OPTIONS per selected concrete path, sequentially at 1 req/s. Non-GET operations use OPTIONS. Templates with {'{...}'} are skipped. Only run on an authorized target." onclick={() => void verify()}>{busy === 'verify' ? 'Verifying…' : 'Verify 20 unverified'}</button>
      <button type="button" class="secondary" id="evidence-refresh" onclick={() => void load(true)}>Refresh</button>
      <label
        class="evidence-auth"
        title={authAvailable ? "Use the scan's stored auth_config for OpenAPI discovery and verification. Form login runs if configured; public sources keep a clean client." : 'This scan has no auth_config, so only a one-shot bearer token can authenticate the probe.'}
      >
        <input type="checkbox" id="evidence-use-auth" bind:checked={useAuth} disabled={!authAvailable} />
        use scan auth{authAvailable ? '' : ' (none configured)'}
      </label>
      <label class="evidence-auth" title="One-shot bearer token: used for this request only and never stored. It takes precedence over the scan auth checkbox.">
        <input type="password" id="evidence-bearer" placeholder="one-shot bearer token (optional)" bind:value={bearer} autocomplete="off" spellcheck="false" />
      </label>
      <a class="btn secondary" href="/api/scans/{data.scan_id}/export?format=evidence">Export evidence</a>
    </div>
    <p class="muted" id="evidence-status">{status}</p>

    <div class="filters" id="evidence-filters">
      {#each ['all', ...sources] as item (item)}
        {@const label = item === 'all' ? 'All' : (SOURCE_LABELS[item] || item)}
        {@const count = item === 'all' ? (summary.total ?? rows.length) : (summary.by_source?.[item] ?? 0)}
        <button type="button" data-evsource={item} class:active={source === item} onclick={() => (source = item)}>{label} <span class="badge count">{count}</span></button>
      {/each}
    </div>

    {#if visible.length}
      {#each [...grouped.entries()] as [groupSource, groupRows] (groupSource)}
        <details class="uri-host">
          <summary><strong>{SOURCE_LABELS[groupSource] || groupSource}</strong><span class="muted">{groupRows.length} row{groupRows.length === 1 ? '' : 's'}</span></summary>
          <div style="overflow:auto">
            <table>
              <thead><tr><th>kind</th><th class="hide-sm">method</th><th class="hide-sm">host</th><th>path / URL</th><th class="hide-sm">status</th><th class="hide-sm">verified</th><th class="hide-sm">title / note</th></tr></thead>
              <tbody>
                {#each groupRows as row, rowIndex (`${row.kind ?? ''}-${row.path ?? row.url ?? ''}-${rowIndex}`)}
                  {@const target = row.url || (row.host && row.path ? `https://${row.host}${row.path}` : '')}
                  {@const label = row.kind === 'path' ? `${row.method || ''} ${row.path || ''}`.trim() : (row.path || row.url || row.host || '')}
                  <tr>
                    <td>{row.kind || ''}</td>
                    <td class="hide-sm">{row.method || ''}</td>
                    <td class="hide-sm">{row.host || ''}</td>
                    <td>{#if target}<a class="url" href={target} target="_blank" rel="noopener">{cell(label, 180)}</a>{:else}{cell(label, 180)}{/if}</td>
                    <td class="hide-sm">{row.status_code || '—'}</td>
                    <td class="hide-sm">
                      {#if row.verified === true}<span class="badge ok">verified</span>
                      {:else if row.verified === false}<span class="badge takeover">not found</span>
                      {:else}<span class="muted">—</span>{/if}
                    </td>
                    <td class="hide-sm">{cell(row.title || row.note || '', 180)}{#if row.note && row.title} <span class="muted"> · {cell(row.note, 100)}</span>{/if}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        </details>
      {/each}
    {:else if neverCollected}
      <p class="muted">Nothing collected yet. Evidence is a separate, explicit pass — the scan does not collect it, because it reaches out to the target's spec endpoints and to public archives. Press <strong>Collect OpenAPI + targeted Wayback</strong> above.</p>
    {:else if noHosts}
      <p class="muted">Collected {String(summary.collected_at).slice(0, 19).replace('T', ' ')} and there was nothing to work with: this scan has no responding in-scope host for the sources to query. That is an answer about the scan, not about the target.</p>
    {:else}
      <p class="muted">Collected {String(summary.collected_at).slice(0, 19).replace('T', ' ')} ({summary.collection_runs ?? 1} run(s), {summary.last_run_rows ?? 0} row(s) last time) and it found nothing. That is a result: the sources had no spec or archived path for this target.</p>
    {/if}
  {/if}
</div>

<ConfirmDialog bind:options={confirmOptions} {resolveConfirm} />
