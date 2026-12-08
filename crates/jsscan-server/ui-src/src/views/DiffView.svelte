<script lang="ts">
  import { onMount } from 'svelte';
  import { api } from '../lib/api';
  import type { ScanDetail } from '../lib/scan-types';

  interface DiffHost {
    host?: string;
    status?: string;
    cname?: string;
    [key: string]: unknown;
  }

  interface DiffUrl {
    url?: string;
    kind?: string;
    method?: string;
    status_code?: number | string;
    source?: string;
    [key: string]: unknown;
  }

  interface DiffSecret {
    type?: string;
    severity?: string;
    value?: string;
    source_url?: string;
    [key: string]: unknown;
  }

  interface DiffNuclei {
    template_id?: string;
    template?: string;
    severity?: string;
    matched_at?: string;
    host?: string;
    [key: string]: unknown;
  }

  interface DiffJsChange {
    url?: string;
    change_type?: string;
    similarity?: number;
    old_hash?: string;
    new_hash?: string;
    [key: string]: unknown;
  }

  interface DiffTechHint {
    host?: string;
    added?: string[] | null;
    removed?: string[] | null;
    [key: string]: unknown;
  }

  interface SignalFinding {
    score?: number;
    kind?: string;
    host?: string;
    url?: string;
    evidence?: string;
    detail?: string;
    severity?: string;
    param?: string;
    [key: string]: unknown;
  }

  interface ScanDiff {
    hosts_added?: DiffHost[];
    hosts_removed?: DiffHost[];
    urls_added?: DiffUrl[] | null;
    urls_removed?: DiffUrl[] | null;
    params_added?: null;
    params_removed?: null;
    secrets_added?: DiffSecret[] | null;
    secrets_removed?: null;
    nuclei_added?: DiffNuclei[];
    nuclei_removed?: DiffNuclei[];
    js_content_changed?: DiffJsChange[] | null;
    tech_hints_changed?: DiffTechHint[];
    // urls_*/params_*/secrets_*/js_content_changed are typed nullable
    // because the Rust diff handler always returns null for them
    // (crates/jsscan-server/src/diff.rs compute() inserts Value::Null
    // for each — the summary read does not load those tables), so
    // there are no usable rows to render. Badges/sections
    // for those fields must gate on non-null, never read null as a
    // zero count (the old "+Params 0" badge did exactly that).
    [key: string]: unknown;
  }

  const DIFF_ROW_CAP = 250;

  let { id, otherId }: { id: string; otherId: string } = $props();

  let diff = $state<ScanDiff | null>(null);
  let scan = $state<ScanDetail | null>(null);
  let deltaFindings = $state<SignalFinding[]>([]);
  let loading = $state(true);
  let error = $state('');
  let expanded = $state<Record<string, boolean>>({});
  let mountedFor = $state('');
  // Monotonic load stamp: capture the (id, otherId) snapshot at load()
  // start; only the newest load may touch state. The old
  // sseViewMatches(id, 'diff') guard could not see `otherId` (the query
  // is stripped by hashParts) and the catch/finally were unguarded, so a
  // slow 404 from a previous compare target overwrote a newer good diff.
  let loadSeq = 0;

  const hostsAdded = $derived(diff?.hosts_added ?? []);
  const hostsRemoved = $derived(diff?.hosts_removed ?? []);
  const urlsAdded = $derived(diff?.urls_added ?? []);
  const urlsRemoved = $derived(diff?.urls_removed ?? []);
  const secretsAdded = $derived(diff?.secrets_added ?? []);
  const nucleiAdded = $derived(diff?.nuclei_added ?? []);
  const jsChanges = $derived(diff?.js_content_changed ?? []);
  const techHintsChanged = $derived(diff?.tech_hints_changed ?? []);

  function rows<T>(key: string, values: T[]): T[] {
    return expanded[key] ? values : values.slice(0, DIFF_ROW_CAP);
  }

  function remaining<T>(key: string, values: T[]): number {
    return expanded[key] ? 0 : Math.max(0, values.length - DIFF_ROW_CAP);
  }

  function toggle(key: string): void {
    expanded = { ...expanded, [key]: true };
  }

  async function load(): Promise<void> {
    // Snapshot the target at load start; props are re-read live after the
    // await, so compare against this snapshot (and the seq stamp) — only
    // the newest load may paint, error, or clear `loading`.
    const loadId = id;
    const loadOther = otherId;
    const seq = ++loadSeq;
    const isCurrent = () => seq === loadSeq && id === loadId && otherId === loadOther;
    if (!loadOther) {
      diff = null;
      scan = null;
      deltaFindings = [];
      error = '';
      loading = false;
      return;
    }
    loading = true;
    error = '';
    try {
      // The scan shell only supplies the header domain, so it degrades to
      // null exactly like the findings fetch degrades to []: a detail
      // failure must not hide an otherwise-good diff. The diff fetch
      // itself stays strict — its failure still errors (below).
      const [diffRes, scanRes, findingsRes] = await Promise.all([
        api<ScanDiff>(`/api/scans/${encodeURIComponent(loadId)}/diff?other=${encodeURIComponent(loadOther)}`),
        api<ScanDetail>(`/api/scans/${encodeURIComponent(loadId)}`).catch(() => null),
        api<{ findings?: SignalFinding[] }>(`/api/scans/${encodeURIComponent(loadId)}/findings`).catch(() => ({ findings: [] })),
      ]);
      if (!isCurrent()) return; // superseded by a newer compare target
      diff = diffRes;
      scan = scanRes;
      deltaFindings = (findingsRes.findings ?? []).filter((finding) => finding.kind === 'delta');
    } catch (err) {
      if (!isCurrent()) return; // late failure from a previous target: drop
      error = err instanceof Error ? err.message : String(err);
    } finally {
      if (isCurrent()) loading = false;
    }
  }

  onMount(() => {
    mountedFor = `${id}:${otherId}`;
    void load();
  });

  // The compare picker navigates by hash without remounting: refetch
  // when either side of the diff changes (previously mount-only load
  // kept showing the first comparison forever).
  $effect(() => {
    const key = `${id}:${otherId}`;
    if (mountedFor && mountedFor !== key) {
      mountedFor = key;
      expanded = {};
      void load();
    }
  });
</script>

{#snippet moreButton(key: string, total: number)}
  {#if remaining(key, Array(total).fill(0)) > 0}
    <div class="actions diff-more">
      <button type="button" class="secondary diff-show-all" onclick={() => toggle(key)}>Show all ({remaining(key, Array(total).fill(0))} remaining)</button>
      <span class="muted">First {DIFF_ROW_CAP} of {total} rows rendered to keep the page responsive</span>
    </div>
  {/if}
{/snippet}

{#if !otherId}
  <section class="panel">
    <h2>Scan diff</h2>
    <p class="err">No comparison run selected.</p>
    <p class="muted">Pick a run from the “Compare…” dropdown on the scan page, or select exactly two scans in History and press “Compare (2)”.</p>
    <a class="btn secondary" href="#/scan/{id}">← Back to scan</a>
  </section>
{:else if loading}
  <section class="panel"><h2>Scan diff</h2><div class="muted">Loading…</div></section>
{:else if error}
  <section class="panel">
    <h2>Scan diff</h2>
    <p class="err">{error}</p>
    <a class="btn secondary" href="#/scan/{id}">← Back to scan</a>
  </section>
{:else if diff}
  <section class="panel">
    <h2>Scan diff</h2>
    {#if scan}
      <div class="muted">comparing <strong>{scan.domain}</strong> run {id} against {otherId}</div>
    {:else}
      <!-- scan-detail fetch failed; the diff itself is good, so show it
           with the ids alone rather than hiding it behind an error -->
      <div class="muted">comparing run {id} against {otherId}</div>
    {/if}
    <div class="counts" style="margin:0.75rem 0">
      <span class="badge {hostsAdded.length ? 'ok' : ''}">+Hosts <strong>{hostsAdded.length}</strong></span>
      <span class="badge {hostsRemoved.length ? 'warn' : ''}">−Hosts <strong>{hostsRemoved.length}</strong></span>
      {#if diff.urls_added}
        <span class="badge {urlsAdded.length ? 'ok' : ''}">+URLs <strong>{urlsAdded.length}</strong></span>
      {/if}
      {#if diff.urls_removed}
        <span class="badge {urlsRemoved.length ? 'warn' : ''}">−URLs <strong>{urlsRemoved.length}</strong></span>
      {/if}
      {#if diff.secrets_added}
        <span class="badge {secretsAdded.length ? 'sev-critical' : ''}">+Secrets <strong>{secretsAdded.length}</strong></span>
      {/if}
      <span class="badge {nucleiAdded.length ? 'sev-high' : ''}">+Nuclei <strong>{nucleiAdded.length}</strong></span>
      {#if diff.js_content_changed}
        <span class="badge {jsChanges.length ? 'warn' : ''}">JS changed <strong>{jsChanges.length}</strong></span>
      {/if}
      <span class="badge">Tech hints <strong>{techHintsChanged.length}</strong></span>
      <span class="badge {deltaFindings.length ? 'warn' : ''}">Δ findings <strong>{deltaFindings.length}</strong></span>
    </div>
    <div class="actions" style="margin-bottom:0.75rem">
      <a class="btn secondary" href="#/scan/{id}">← Back to scan</a>
      <a class="btn secondary" href="#/history">History</a>
    </div>

    {#if hostsAdded.length}
      <details class="param-section">
        <summary><strong>Hosts added</strong> <span class="muted">({hostsAdded.length})</span></summary>
        <div style="margin-top:0.5rem">
          <div class="diff-rows"><div style="overflow:auto"><table><thead><tr><th>Host</th><th>Status</th><th>CNAME</th></tr></thead><tbody>
            {#each rows('hostsAdded', hostsAdded) as row, index (`${row.host ?? ''}-${index}`)}<tr><td>{row.host}</td><td>{row.status || ''}</td><td>{row.cname || ''}</td></tr>{/each}
          </tbody></table></div></div>
          {@render moreButton('hostsAdded', hostsAdded.length)}
        </div>
      </details>
    {/if}

    {#if deltaFindings.length}
      <details class="param-section">
        <summary><strong>Delta findings (new since the previous completed scan)</strong> <span class="muted">({deltaFindings.length})</span></summary>
        <div style="margin-top:0.5rem">
          <div class="diff-rows"><div style="overflow:auto"><table><thead><tr><th>Score</th><th>Kind</th><th>Host</th><th>URL</th><th>Evidence</th><th>Detail</th></tr></thead><tbody>
            {#each rows('deltaFindings', deltaFindings) as row, index (`${row.kind ?? ''}-${row.url ?? ''}-${index}`)}<tr><td>{String(row.score ?? '')}</td><td>{row.kind}</td><td>{row.host || ''}</td><td>{#if row.url}<a class="url" href={row.url} target="_blank" rel="noopener">{row.url}</a>{/if}</td><td>{row.evidence || ''}</td><td>{row.detail || ''}</td></tr>{/each}
          </tbody></table></div></div>
          {@render moreButton('deltaFindings', deltaFindings.length)}
        </div>
      </details>
    {/if}

    {#if hostsRemoved.length}
      <details class="param-section">
        <summary><strong>Hosts removed</strong> <span class="muted">({hostsRemoved.length})</span></summary>
        <div style="margin-top:0.5rem">
          <div class="diff-rows"><div style="overflow:auto"><table><thead><tr><th>Host</th><th>Status</th><th>CNAME</th></tr></thead><tbody>
            {#each rows('hostsRemoved', hostsRemoved) as row, index (`${row.host ?? ''}-${index}`)}<tr><td>{row.host}</td><td>{row.status || ''}</td><td>{row.cname || ''}</td></tr>{/each}
          </tbody></table></div></div>
          {@render moreButton('hostsRemoved', hostsRemoved.length)}
        </div>
      </details>
    {/if}

    {#if urlsAdded.length}
      <details class="param-section">
        <summary><strong>URLs added</strong> <span class="muted">({urlsAdded.length})</span></summary>
        <div style="margin-top:0.5rem">
          <div class="diff-rows"><div style="overflow:auto"><table><thead><tr><th>URI</th><th>kind</th><th>status / method</th><th>source</th></tr></thead><tbody>
            {#each rows('urlsAdded', urlsAdded) as row, index (`${row.url ?? ''}-${index}`)}<tr><td><a class="url" href={row.url} target="_blank" rel="noopener">{row.url}</a></td><td>{row.kind || ''}</td><td>{row.method || String(row.status_code || '')}</td><td>{row.source || ''}</td></tr>{/each}
          </tbody></table></div></div>
          {@render moreButton('urlsAdded', urlsAdded.length)}
        </div>
      </details>
    {/if}

    {#if urlsRemoved.length}
      <details class="param-section">
        <summary><strong>URLs removed</strong> <span class="muted">({urlsRemoved.length})</span></summary>
        <div style="margin-top:0.5rem">
          <div class="diff-rows"><div style="overflow:auto"><table><thead><tr><th>URI</th><th>kind</th><th>source</th></tr></thead><tbody>
            {#each rows('urlsRemoved', urlsRemoved) as row, index (`${row.url ?? ''}-${index}`)}<tr><td>{row.url}</td><td>{row.kind || ''}</td><td>{row.source || ''}</td></tr>{/each}
          </tbody></table></div></div>
          {@render moreButton('urlsRemoved', urlsRemoved.length)}
        </div>
      </details>
    {/if}

    {#if secretsAdded.length}
      <details class="param-section">
        <summary><strong>Secrets added</strong> <span class="muted">({secretsAdded.length})</span></summary>
        <div style="margin-top:0.5rem">
          <div class="diff-rows"><div style="overflow:auto"><table><thead><tr><th>Type</th><th>Severity</th><th>Value</th><th>Source</th></tr></thead><tbody>
            {#each rows('secretsAdded', secretsAdded) as row, index (`${row.type ?? ''}-${row.value ?? ''}-${index}`)}<tr><td>{row.type}</td><td><span class="sev-{row.severity ?? ''}">{row.severity || ''}</span></td><td class="secret-value"><code>{row.value}</code></td><td><a class="url" href={row.source_url} target="_blank" rel="noopener">{row.source_url}</a></td></tr>{/each}
          </tbody></table></div></div>
          {@render moreButton('secretsAdded', secretsAdded.length)}
        </div>
      </details>
    {/if}

    {#if nucleiAdded.length}
      <details class="param-section">
        <summary><strong>Nuclei added</strong> <span class="muted">({nucleiAdded.length})</span></summary>
        <div style="margin-top:0.5rem">
          <div class="diff-rows"><div style="overflow:auto"><table><thead><tr><th>Template</th><th>Severity</th><th>Matched at</th></tr></thead><tbody>
            {#each rows('nucleiAdded', nucleiAdded) as row, index (`${row.template_id || row.template || ''}-${index}`)}<tr><td>{row.template_id || row.template || ''}</td><td>{row.severity || ''}</td><td>{row.matched_at || row.host || ''}</td></tr>{/each}
          </tbody></table></div></div>
          {@render moreButton('nucleiAdded', nucleiAdded.length)}
        </div>
      </details>
    {/if}

    {#if jsChanges.length}
      <details class="param-section">
        <summary><strong>JS content changed</strong> <span class="muted">({jsChanges.length})</span></summary>
        <div style="margin-top:0.5rem">
          <div class="diff-rows"><div style="overflow:auto"><table><thead><tr><th>URL</th><th>Change</th><th>Similarity</th><th>Old hash</th><th>New hash</th></tr></thead><tbody>
            {#each rows('jsChanges', jsChanges) as row, index (`${row.url ?? ''}-${index}`)}
              <tr>
                <td><a class="url" href={row.url} target="_blank" rel="noopener">{row.url}</a></td>
                <td>{row.change_type === 'unknown' ? 'hash missing (unknown)' : row.change_type || ''}</td>
                <td>{row.change_type === 'unknown' ? '—' : Number(row.similarity || 0) >= 1 ? '100%' : 'different'}</td>
                <td><code>{String(row.old_hash || '').slice(0, 12)}…</code></td>
                <td><code>{String(row.new_hash || '').slice(0, 12)}…</code></td>
              </tr>
            {/each}
          </tbody></table></div></div>
          {@render moreButton('jsChanges', jsChanges.length)}
        </div>
      </details>
    {/if}

    {#if techHintsChanged.length}
      <details class="param-section">
        <summary><strong>Technology hints changed</strong> <span class="muted">({techHintsChanged.length})</span></summary>
        <div style="margin-top:0.5rem">
          <div class="diff-rows"><div style="overflow:auto"><table><thead><tr><th>Host</th><th>Added</th><th>Removed</th></tr></thead><tbody>
            {#each rows('techHintsChanged', techHintsChanged) as row, index (`${row.host ?? ''}-${index}`)}<tr><td>{row.host}</td><td>{(row.added ?? []).join(', ')}</td><td>{(row.removed ?? []).join(', ')}</td></tr>{/each}
          </tbody></table></div></div>
          {@render moreButton('techHintsChanged', techHintsChanged.length)}
        </div>
      </details>
    {/if}
  </section>
{/if}
