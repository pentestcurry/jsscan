<script lang="ts">
  import { api } from '../lib/api';
  import { scanRows } from '../lib/scan-rows.svelte';
  import type { ScanDetail, SecretRow } from '../lib/scan-types';
  import { showToast } from '../lib/toast';

  interface DistinctSecret {
    type: string;
    value: string;
    severity?: string;
    verified?: boolean | null;
    verify_detail?: string;
    policy_status?: string;
    domain_count: number;
    files: Set<string>;
    sources: string[];
    occurrences: number;
    symbol: string;
    source_url?: string;
    line_number?: number;
    entropy?: number;
    confidence?: string;
    enclosing_symbol_path?: string;
    webpack_module_id?: string;
    judge_verdict?: string;
    judge_reason?: string;
  }

  let {
    scan,
    secrets,
    loading,
    severity,
    groupByValue,
    onSeverity,
    onGroup,
    onVerified,
  }: {
    scan: ScanDetail;
    secrets: SecretRow[] | null;
    loading: boolean;
    severity: string[];
    groupByValue: boolean;
    onSeverity: (value: string) => void;
    onGroup: (value: string) => void;
    onVerified: (scan?: ScanDetail) => void;
  } = $props();

  const showAll = $derived(scanRows.showAll('secrets'));
  let verifying = $state(false);

  const rows = $derived(secrets ?? []);
  const sevOrder = ['critical', 'high', 'medium', 'low', 'info'] as const;
  const sevSet = $derived(new Set(severity));
  const showAllSev = $derived(sevSet.has('all'));
  const liveOnly = $derived(sevSet.has('live') && !showAllSev);
  const noiseOnly = $derived(sevSet.has('noise') && !showAllSev);
  const sevChips = $derived(severity.filter((item) => item !== 'all' && item !== 'live' && item !== 'noise'));
  const isDefault = $derived(!showAllSev && !liveOnly && !noiseOnly && sevChips.length === 3 && sevChips.includes('critical') && sevChips.includes('high') && sevChips.includes('medium'));
  const liveCount = $derived(rows.filter((row) => row.verified === true).length);
  const noiseCount = $derived(rows.filter((row) => row.type === 'high_entropy_string').length);
  const demotedCount = $derived(rows.filter((row) => isDemoted(row)).length);

  function isDemoted(row: { policy_status?: string }): boolean {
    const policy = row.policy_status ?? '';
    return policy.startsWith('DEMOTED') || policy === 'INVALID_CHECKSUM';
  }

  const severityMatch = $derived.by(() => (row: SecretRow) => {
    if (showAllSev) return true;
    const severityOk = sevChips.length === 0 || sevChips.includes(row.severity ?? '');
    const demoted = isDemoted(row);
    if (liveOnly) return severityOk && row.verified === true && !demoted;
    if (noiseOnly) return severityOk && row.type === 'high_entropy_string';
    return severityOk && !demoted;
  });

  const visible = $derived(rows.filter(severityMatch));
  const counts = $derived.by(() => {
    const map = new Map<string, number>();
    for (const row of rows) map.set(row.severity ?? 'unknown', (map.get(row.severity ?? 'unknown') ?? 0) + 1);
    return map;
  });

  const distinctRows = $derived.by<DistinctSecret[]>(() => {
    const map = new Map<string, DistinctSecret>();
    for (const row of rows) {
      const key = `${row.type}\u0000${row.value}`;
      let entry = map.get(key);
      if (!entry) {
        entry = {
          type: row.type,
          value: row.value,
          severity: row.severity,
          verified: row.verified,
          verify_detail: row.verify_detail,
          policy_status: row.policy_status,
          domain_count: row.domain_count ?? 0,
          files: new Set<string>(),
          sources: [],
          occurrences: 0,
          symbol: '',
          source_url: row.source_url,
          line_number: row.line_number,
          entropy: row.entropy,
          confidence: row.confidence,
          enclosing_symbol_path: row.enclosing_symbol_path,
          webpack_module_id: row.webpack_module_id,
        };
        map.set(key, entry);
      }
      if (row.source_url) entry.files.add(row.source_url);
      if (row.source_url && entry.sources.length < 4) entry.sources.push(row.source_url);
      entry.occurrences += row.occurrences ?? 1;
      if (!entry.symbol && (row.enclosing_symbol_path || row.webpack_module_id)) {
        entry.symbol = row.enclosing_symbol_path || row.webpack_module_id || '';
      }
      if (entry.verified !== true && row.verified === true) entry.verified = true;
      if (!entry.verify_detail && row.verify_detail) entry.verify_detail = row.verify_detail;
      if (!entry.judge_verdict && row.judge_verdict) {
        entry.judge_verdict = row.judge_verdict;
        entry.judge_reason = row.judge_reason;
      }
      if (!entry.policy_status && row.policy_status) entry.policy_status = row.policy_status;
      entry.domain_count = Math.max(entry.domain_count, row.domain_count ?? 0);
    }
    return [...map.values()];
  });
  const visibleDistinct = $derived(distinctRows.filter((row) => severityMatch(row as unknown as SecretRow)));
  // Typed/signal findings lead; unnamed entropy strings sink to the end
  // (stable within each group). On the upstox scan that moves 477 session
  // nonces below the 9 typed rows instead of burying them.
  const listed = $derived.by(() => {
    const base = groupByValue ? visibleDistinct : visible;
    const rank = (row: { type?: string }) => (row.type === 'high_entropy_string' ? 1 : 0);
    return base
      .map((row, index) => ({ row, index }))
      .sort((a, b) => rank(a.row) - rank(b.row) || a.index - b.index)
      .map((entry) => entry.row);
  });
  const rollup = $derived(scan.secret_rollup ?? {});
  const distinct = $derived(rollup.distinct_values ?? rows.length);
  const crawledUrls = $derived(scan.url_scope?.total ?? scan.urls?.length ?? 0);

  const typeStats = $derived.by(() => {
    const map = new Map<string, { rows: number; live: number; notConfirmed: number; unchecked: number; demoted: number; unclassified: number }>();
    for (const row of rows) {
      const stat = map.get(row.type) ?? { rows: 0, live: 0, notConfirmed: 0, unchecked: 0, demoted: 0, unclassified: 0 };
      stat.rows += 1;
      if (row.verified === true) stat.live += 1;
      else if (row.verified === false) stat.notConfirmed += 1;
      else stat.unchecked += 1;
      const policy = row.policy_status ?? '';
      if (policy.startsWith('DEMOTED')) stat.demoted += 1;
      else if (!policy || policy === 'UNCLASSIFIED') stat.unclassified += 1;
      map.set(row.type, stat);
    }
    return map;
  });
  const typeStatRows = $derived([...typeStats.entries()].sort((a, b) => b[1].rows - a[1].rows).slice(0, 25));

  async function verifyNow(): Promise<void> {
    if (verifying) return;
    verifying = true;
    try {
      const res = await api<{
        checked?: number;
        verified?: number;
        not_confirmed?: number;
        rejected?: number;
        scan?: ScanDetail;
      }>(`/api/scans/${encodeURIComponent(scan.id)}/verify-secrets`, {
        method: 'POST',
        body: {},
      });
      const live = res.verified ?? 0;
      const notConfirmed = res.not_confirmed ?? res.rejected ?? 0;
      showToast(`Checked ${res.checked ?? 0} credential(s): ${live} live, ${notConfirmed} not confirmed`, live ? 'ok' : 'info');
      onVerified(res.scan);
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      verifying = false;
    }
  }

  let judging = $state(false);

  async function judgeNow(): Promise<void> {
    if (judging) return;
    judging = true;
    try {
      const res = await api<{
        judged?: number;
        credential?: number;
        publishable?: number;
        noise?: number;
        model?: string;
        scan?: ScanDetail;
      }>(`/api/scans/${encodeURIComponent(scan.id)}/judge-secrets`, {
        method: 'POST',
        body: {},
      });
      showToast(
        `Judge (${res.model ?? 'local model'}) labelled ${res.judged ?? 0} candidate(s): ${res.credential ?? 0} credential, ${res.publishable ?? 0} publishable, ${res.noise ?? 0} noise — proposals only; verify to confirm`,
        (res.credential ?? 0) ? 'info' : 'ok',
      );
      onVerified(res.scan);
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      judging = false;
    }
  }

  function expandAll(): void {
    scanRows.expand('secrets');
  }
</script>

{#if loading && !secrets}
  <div class="muted">Loading secret rows…</div>
{:else}
  {#if typeStatRows.length}
    <details class="param-section" style="margin-bottom:1rem">
      <summary><strong>Type telemetry</strong> <span class="muted">{typeStats.size} type(s) — this scan's per-detector field counts</span></summary>
      <div style="overflow:auto; margin-top: 0.5rem;">
        <table>
          <thead><tr><th>Type</th><th>Rows</th><th>live (verified)</th><th>not confirmed</th><th>never checked</th><th>triage-demoted</th><th>unclassified</th></tr></thead>
          <tbody>
            {#each typeStatRows as [type, stat] (type)}
              <tr>
                <td><code>{type}</code></td>
                <td>{stat.rows}</td>
                <td>{stat.live || '—'}</td>
                <td>{stat.notConfirmed || '—'}</td>
                <td>{stat.unchecked}</td>
                <td>{stat.demoted || '—'}</td>
                <td>{stat.unclassified || '—'}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </details>
  {/if}

  <div class="muted" style="margin-bottom:1rem;">
    {distinct} distinct value(s) extracted from crawled JavaScript and text responses, seen in
    {rollup.places ?? 0} place(s) across {crawledUrls} URL(s). Values are stored
    verbatim so they can be copied and verified — the dashboard is loopback-only, but treat <code>data/</code> as sensitive.
    {#if rollup.noise_values}
      <br /><strong>{rollup.noise_values}</strong> of those values are unnamed high-entropy strings — mostly bundled constants.
      {#if rollup.signal_values}
        <strong>{rollup.signal_values}</strong> {rollup.signal_values === 1 ? 'is' : 'are'} typed provider findings worth a look.
      {:else}
        None of the values is a typed provider finding.
      {/if}
    {/if}
    {#if demotedCount}
      <br /><strong>{demotedCount}</strong> row(s) demoted by the triage policy (bundled UI constants / provably fake) — hidden from this view; use the <strong>noise</strong> or <strong>All</strong> chip to see them.
    {/if}
  </div>

  {#if rows.length}
    <div class="filters">
      {#each sevOrder.filter((item) => counts.has(item)) as item (item)}
        <button type="button" data-ssev={item} class:active={!showAllSev && !liveOnly && !noiseOnly && sevChips.includes(item)} onclick={() => onSeverity(item)}>{item} <span class="badge count">{counts.get(item) ?? 0}</span></button>
      {/each}
      <button type="button" data-ssev="all" class:active={showAllSev} onclick={() => onSeverity('all')}>All <span class="badge count">{rows.length}</span></button>
      {#if liveCount}<button type="button" data-ssev="live" class:active={liveOnly} title="Only credentials the opt-in active verification confirmed live" onclick={() => onSeverity('live')}>live (verified) <span class="badge count">{liveCount}</span></button>{/if}
      {#if noiseCount}<button type="button" data-ssev="noise" class:active={noiseOnly} title="Only unnamed high-entropy strings — bundled constants and hashes, not typed credentials" onclick={() => onSeverity('noise')}>noise <span class="badge count">{noiseCount}</span></button>{/if}
      <button type="button" data-ssev="reset" class:active={isDefault} title="Back to the default critical/high/medium view" onclick={() => onSeverity('reset')}>reset</button>
      <button type="button" data-sgroup="value" class:active={groupByValue} title="Group by the value instead of the row: one credential found in six bundles is one finding with six locations." onclick={() => onGroup('value')}>distinct values <span class="badge count">{distinct}</span></button>
    </div>
  {/if}

  {#if !showAll && listed.length > 500}
    <div class="muted" style="margin:0.5rem 0">Showing the first 500 row(s) of {listed.length} — <button type="button" class="secondary" onclick={expandAll}>Show all ({listed.length - 500} remaining)</button></div>
  {/if}

  <div class="actions" style="margin-bottom:0.75rem">
    <button type="button" class="secondary verify-secrets-now" data-scan={scan.id} disabled={verifying} title="Run the opt-in read-only live checks against this scan's stored credentials now (GitHub, Slack, Stripe, AWS pair, Google). Nothing is created, listed or deleted at the provider." onclick={() => void verifyNow()}>{verifying ? 'Verifying…' : 'Verify Secrets Now'}</button>
    <button type="button" class="secondary judge-secrets-now" data-scan={scan.id} disabled={judging} title="Ask the local judge model (qwen2.5:7b via Ollama) to label the residue the deterministic rules did not settle — undemoted entropy strings and labelled credentials. Verdicts are proposals shown as badges; only Verify Secrets confirms anything live." onclick={() => void judgeNow()}>{judging ? 'Judging…' : 'Judge Candidates'}</button>
    <a class="btn secondary" href="/api/scans/{scan.id}/export?format=secrets">Export all secrets (plain text)</a>
    <a class="btn secondary" href="/api/scans/{scan.id}/export?format=secrets-high" title="Critical and high severity rows only — verbatim values, for triage. For typed signal findings use “Export signal secrets”; for the full forensic dump use the export picker.">Export high-severity secrets</a>
    <a class="btn secondary" href="/api/scans/{scan.id}/export?format=secrets-signal" title="Typed provider findings only — the same set the rollup counts as signal. No unnamed entropy strings, no context guesses, nothing demoted.">Export signal secrets</a>
    <a class="btn secondary" href="/api/scans/{scan.id}/export?format=secrets-values">Export distinct values</a>
  </div>

  {#if !rows.length}
    <p class="muted">No secrets found yet. Secrets are only extracted during a URI crawl — start one from the URI crawl page.</p>
  {:else if !listed.length}
    <p class="muted">{liveOnly ? 'No actively verified credentials in this scan — run a crawl with “verify secrets actively” enabled.' : noiseOnly ? 'No high-entropy noise rows in this scan.' : 'No secrets with this severity.'}</p>
  {:else}
    <div style="overflow:auto">
      <table>
        <thead><tr><th>Type</th><th>Severity</th><th>Value</th><th class="hide-sm">Verified</th><th class="hide-sm">Entropy</th><th class="hide-sm" title="How sure the value is that credential. An unnamed high-entropy string has no such judgement — its entropy is in the column beside this one.">Confidence</th><th class="hide-sm" title="The symbol or module the value was found inside (triage metadata from the crawl).">Where</th><th>Source</th></tr></thead>
        <tbody>
          {#if groupByValue}
            {#each (showAll ? listed : listed.slice(0, 500)) as secret (secret.type + secret.value)}
              <tr>
                <td>{secret.type}</td>
                <td class="sev-{secret.severity ?? ''}">{secret.severity ?? ''}</td>
                <td class="secret-value"><code>{secret.value}</code>{#if (secret.type === 'high_entropy_string' || secret.type === 'credential_in_url') && (secret.domain_count ?? 0) >= 5} <span class="badge count" title="This value appears on {secret.domain_count} distinct scanned domains">×{secret.domain_count} domains</span>{/if}</td>
                <td class="hide-sm">
                  {#if secret.verified === true}<span class="badge sev-critical">live</span>
                  {:else if secret.verified === false}<span class="badge sev-low" title={secret.verify_detail || 'the check did not confirm the credential'}>not confirmed</span>
                  {:else}<span class="muted">—</span>{/if}
                  {#if secret.judge_verdict} <span class="badge {secret.judge_verdict === 'credential' ? 'sev-critical' : secret.judge_verdict === 'publishable' ? 'sev-info' : 'sev-low'}" title="Judge proposal (not confirmed): {secret.judge_reason ?? ''}">{secret.judge_verdict}</span>{/if}
                </td>
                <td class="hide-sm">{secret.occurrences} place(s)</td>
                <td class="hide-sm"></td>
                <td class="hide-sm">{secret.symbol && secret.symbol.length > 60 ? `${secret.symbol.slice(0, 57)}...` : secret.symbol}</td>
                <td class="url-col">{#each secret.sources ?? [] as source, index (source + index)}{#if index > 0}<br />{/if}<a class="url" href={source} target="_blank" rel="noopener">{source}</a>{/each}</td>
              </tr>
            {/each}
          {:else}
            {#each (showAll ? listed : listed.slice(0, 500)) as secret (secret.type + secret.value + secret.source_url)}
              <tr>
                <td>{secret.type}</td>
                <td class="sev-{secret.severity ?? ''}">{secret.severity ?? ''}</td>
                <td class="secret-value"><code>{secret.value}</code>{#if (secret.type === 'high_entropy_string' || secret.type === 'credential_in_url') && (secret.domain_count ?? 0) >= 5} <span class="badge count" title="This value appears on {secret.domain_count} distinct scanned domains">×{secret.domain_count} domains</span>{/if}</td>
                <td class="hide-sm">
                  {#if secret.verified === true}<span class="badge sev-critical">live</span>
                  {:else if secret.verified === false}<span class="badge sev-low" title={secret.verify_detail || 'the check did not confirm the credential'}>not confirmed</span>{#if secret.verify_detail} <span class="muted">{secret.verify_detail}</span>{/if}
                  {:else}<span class="muted">—</span>{/if}
                  {#if secret.judge_verdict} <span class="badge {secret.judge_verdict === 'credential' ? 'sev-critical' : secret.judge_verdict === 'publishable' ? 'sev-info' : 'sev-low'}" title="Judge proposal (not confirmed): {secret.judge_reason ?? ''}">{secret.judge_verdict}</span>{/if}
                </td>
                <td class="hide-sm">{secret.entropy ? Number(secret.entropy).toFixed(2) : ''}</td>
                <td class="hide-sm">{secret.type === 'high_entropy_string' ? '' : secret.confidence ?? ''}</td>
                <td class="hide-sm">{secret.enclosing_symbol_path || secret.webpack_module_id || ''}</td>
                <td class="url-col"><a class="url" href={secret.source_url} target="_blank" rel="noopener">{secret.source_url}</a>{#if secret.line_number}<span class="muted"> :{secret.line_number}</span>{/if}{#if (secret.occurrences ?? 0) > 1}<span class="muted"> · seen in {secret.occurrences} place(s)</span>{/if}</td>
              </tr>
            {/each}
          {/if}
        </tbody>
      </table>
    </div>
  {/if}
{/if}
