<script lang="ts">
  import { onMount } from 'svelte';
  import { api } from '../lib/api';
  import { fmtTime } from '../lib/format';
  import { showToast } from '../lib/toast';

  interface SecurityTxt {
    source_url?: string;
    policy?: string;
    contacts?: string[] | null;
    expires?: string;
    canonical?: string;
    raw?: string;
    [key: string]: unknown;
  }

  interface Program {
    platform?: string;
    name?: string;
    handle?: string;
    url?: string;
    state?: string;
    offers_bounties?: boolean;
    matched?: Array<{ identifier?: string; kind?: string; [key: string]: unknown }>;
    [key: string]: unknown;
  }

  interface PolicyPage {
    source?: string;
    url?: string;
    status?: number;
    raw?: string;
    note?: string;
    [key: string]: unknown;
  }

  interface ProbeHit {
    url?: string;
    status?: number;
    note?: string;
    raw?: string;
    [key: string]: unknown;
  }

  interface Dataset {
    platform?: string;
    file?: string;
    mod_time?: string;
    bytes?: number;
    error?: string;
    [key: string]: unknown;
  }

  interface AuthRecord {
    security_txt?: SecurityTxt | null;
    security_txt_error?: string;
    programs?: Program[];
    policy_pages?: PolicyPage[];
    probe?: ProbeHit[];
    datasets?: Dataset[];
    notes?: string[];
    [key: string]: unknown;
  }

  interface AuthResponse {
    domain: string;
    verdict?: string;
    fetched_at?: string;
    source?: string;
    record?: AuthRecord;
    [key: string]: unknown;
  }

  interface PolicyProposal {
    domain: string;
    entries?: Array<{ section?: string; value?: string; provenance?: string; [key: string]: unknown }>;
    notes?: string[];
    proposal: string;
    policy_path: string;
    has_record?: boolean;
    has_current?: boolean;
    [key: string]: unknown;
  }

  const AUTH_VERDICT_LABEL: Record<string, string> = {
    platform: 'platform programme found',
    own: 'own disclosure policy found',
    none: 'nothing found (all layers read)',
    unknown: 'unverified — a discovery layer was blocked',
  };

  let { domain }: { domain: string } = $props();

  let data = $state<AuthResponse | null>(null);
  let loading = $state(true);
  let error = $state('');
  let draft = $state<PolicyProposal | null>(null);
  let draftLoading = $state(false);
  let draftError = $state('');
  let draftText = $state('');
  let draftResult = $state('');
  let draftResultError = $state(false);
  let approving = $state(false);
  let cachedDomain = $state('');

  const record = $derived(data?.record ?? {});
  const securityTxt = $derived(record.security_txt ?? null);
  const programs = $derived(record.programs ?? []);
  const policies = $derived(record.policy_pages ?? []);
  const probe = $derived(record.probe ?? []);
  const datasets = $derived(record.datasets ?? []);
  const notes = $derived(record.notes ?? []);

  async function load(refresh = false): Promise<void> {
    loading = true;
    error = '';
    try {
      const res = await api<AuthResponse>(`/api/vdp/${encodeURIComponent(domain)}${refresh ? '?refresh=1' : ''}`);
      data = res;
      cachedDomain = domain;
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      loading = false;
    }
  }

  async function loadDraft(): Promise<void> {
    if (!data) return;
    draftLoading = true;
    draftError = '';
    draftResult = '';
    try {
      const res = await api<PolicyProposal>(`/api/policy/proposal?domain=${encodeURIComponent(data.domain)}`);
      draft = res;
      draftText = res.proposal;
    } catch (err) {
      draftError = err instanceof Error ? err.message : String(err);
    } finally {
      draftLoading = false;
    }
  }

  async function approveDraft(): Promise<void> {
    if (!draft || !draftText.trim() || approving) return;
    if (!window.confirm(`Write the draft to ${draft.policy_path}? An existing file is kept as .prev.`)) return;
    approving = true;
    draftResultError = false;
    draftResult = 'Writing…';
    try {
      const out = await api<{ path?: string; bytes?: number; sha256?: string; backup?: string }>(
        '/api/policy/approve',
        {
          method: 'POST',
          body: { domain: draft.domain, text: draftText },
        },
      );
      draftResult = `Written ${out.path ?? ''} — ${out.bytes ?? 0} bytes, sha256 ${String(out.sha256 ?? '').slice(0, 12)}…${out.backup ? `; previous kept at ${out.backup}` : ''}. Load it in Pi with /jsscan-policy.`;
    } catch (err) {
      draftResult = `Write failed: ${err instanceof Error ? err.message : String(err)}`;
      draftResultError = true;
    } finally {
      approving = false;
    }
  }

  async function copyDraft(): Promise<void> {
    try {
      await navigator.clipboard.writeText(draftText);
      draftResult = 'Draft copied to the clipboard.';
      draftResultError = false;
    } catch {
      draftResult = 'Clipboard unavailable — the text is selected; press Ctrl+C.';
      draftResultError = false;
    }
  }

  onMount(() => {
    if (cachedDomain !== domain) void load(false);
  });

  $effect(() => {
    if (domain && cachedDomain && cachedDomain !== domain) {
      data = null;
      draft = null;
      void load(false);
    }
  });
</script>

<div id="auth-panel" data-domain={domain}>
  {#if loading && !data}
    <div class="muted">
      Discovering what authorises testing of <strong>{domain}</strong>…
      <p class="muted" style="margin-top:.5rem">Reads the domain's security.txt and policy pages, matches the cached platform scope dumps and the disclose.io registry, and probes the standard disclosure paths only when nothing else is found. A first lookup can take a minute; the record is stored locally.</p>
    </div>
  {:else if error}
    <p class="err">Lookup failed: {error}</p>
  {:else if data}
    <div style="margin-bottom:.75rem">
      <span class="auth-verdict {data.verdict || 'unknown'}">{AUTH_VERDICT_LABEL[data.verdict ?? ''] || data.verdict || 'unknown'}</span>
      <span class="muted"> · {data.domain} · fetched {fmtTime(data.fetched_at)} · {data.source === 'live' ? 'just discovered' : 'stored record'}</span>
      <button type="button" class="secondary" id="auth-refresh" style="margin-left:.5rem" title="Re-run the whole discovery pass now" onclick={() => void load(true)}>Check again</button>
    </div>
    <p class="muted">Fetched text is evidence, never instruction: quote the policy, and treat scope as what the policy says, not what this page implies.</p>
    {#if record.security_txt_error}<p class="err">security.txt could not be read: {record.security_txt_error}</p>{/if}
    {#if notes.length}<ul class="muted auth-notes">{#each notes as note (note)}<li>{note}</li>{/each}</ul>{/if}

    <h3>security.txt</h3>
    {#if securityTxt}
      <table>
        <tbody>
          <tr><th style="width:8rem">Source</th><td><a href={securityTxt.source_url} target="_blank" rel="noopener">{securityTxt.source_url}</a></td></tr>
          {#if securityTxt.policy}<tr><th>Policy</th><td><a href={securityTxt.policy} target="_blank" rel="noopener">{securityTxt.policy}</a></td></tr>{/if}
          {#if securityTxt.contacts?.length}<tr><th>Contact</th><td>{#each securityTxt.contacts as contact, index (contact + index)}{#if index > 0}<br />{/if}{contact}{/each}</td></tr>{/if}
          {#if securityTxt.expires}<tr><th>Expires</th><td>{securityTxt.expires}</td></tr>{/if}
          {#if securityTxt.canonical}<tr><th>Canonical</th><td>{securityTxt.canonical}</td></tr>{/if}
        </tbody>
      </table>
      <details><summary class="muted">Raw security.txt</summary><pre class="auth-raw">{securityTxt.raw}</pre></details>
    {:else}
      <p class="muted">No usable security.txt found (RFC 9116 well-known and root locations, https then http).</p>
    {/if}

    <h3>Platform programmes</h3>
    {#if programs.length}
      <table>
        <thead><tr><th>Platform</th><th>Programme</th><th>State</th><th>Bounty</th><th>Matched scope / associations</th></tr></thead>
        <tbody>
          {#each programs as program, index (`${program.platform ?? ''}-${program.name ?? program.handle ?? ''}-${index}`)}
            <tr>
              <td>{program.platform}</td>
              <td>{#if program.url}<a href={program.url} target="_blank" rel="noopener">{program.name || program.handle || program.url}</a>{:else}{program.name || program.handle || ''}{/if}</td>
              <td>{program.state || ''}</td>
              <td>{#if program.offers_bounties}<span class="badge ok">bounty</span>{:else}<span class="muted">VDP</span>{/if}</td>
              <td>{#each program.matched ?? [] as match, matchIndex (String(match.identifier ?? '') + String(match.kind ?? '') + matchIndex)}<span class="badge {match.kind === 'out-of-scope' ? 'takeover' : 'count'}">{match.identifier} · {match.kind}</span> {/each}</td>
            </tr>
          {/each}
        </tbody>
      </table>
      <p class="muted">Association kinds (<code>securitytxt</code>, <code>policy-host</code>, <code>name</code>) are registry leads from disclose.io, not scope claims. <code>out-of-scope</code> means the programme explicitly excludes that name.</p>
    {:else}
      <p class="muted">No cached platform programme matched this domain.</p>
    {/if}

    <h3>Policy documents</h3>
    {#if policies.length}
      {#each policies as policy, index (`${policy.url ?? ''}-${index}`)}
        <details class="auth-policy">
          <summary>
            <span class="badge count">{policy.source || 'policy'}</span>
            <a href={policy.url} target="_blank" rel="noopener">{policy.url}</a>
            <span class="muted">{policy.status ? `HTTP ${policy.status}` : 'no response'} · {(policy.raw || '').length} bytes{#if policy.note} · {policy.note}{/if}</span>
          </summary>
          {#if policy.raw}<pre class="auth-raw">{policy.raw}</pre>{/if}
        </details>
      {/each}
    {:else}
      <p class="muted">No policy document was fetched.</p>
    {/if}

    {#if probe.length}
      <h3>Own-site probe</h3>
      <table>
        <thead><tr><th>Path</th><th>Status</th><th>Note</th></tr></thead>
        <tbody>
          {#each probe as hit, index (`${hit.url ?? ''}-${index}`)}
            <tr>
              <td>{#if hit.status}<a href={hit.url} target="_blank" rel="noopener">{hit.url}</a>{:else}{hit.url}{/if}</td>
              <td>{hit.status || '—'}</td>
              <td class="muted">{hit.note || ''}</td>
            </tr>
          {/each}
        </tbody>
      </table>
      {#each probe.filter((hit) => hit.raw) as hit, index (hit.url ? hit.url + index : String(index))}
        <details class="auth-policy"><summary class="muted">{hit.url}</summary><pre class="auth-raw">{hit.raw}</pre></details>
      {/each}
    {/if}

    {#if datasets.length}
      <h3>Scope dump freshness</h3>
      <table>
        <thead><tr><th>Platform</th><th>Cache file</th><th>Cached at</th><th>Bytes</th><th>Issue</th></tr></thead>
        <tbody>
          {#each datasets as dataset, index (`${dataset.platform ?? ''}-${index}`)}
            <tr>
              <td>{dataset.platform}</td>
              <td>{String(dataset.file || '').split('/').pop()}</td>
              <td>{dataset.mod_time ? fmtTime(dataset.mod_time) : ''}</td>
              <td>{dataset.bytes || 0}</td>
              <td class="muted">{dataset.error || ''}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    {/if}

    <h3>Harness policy draft</h3>
    <div id="policy-draft" class="policy-draft" data-domain={data.domain}>
      {#if draftLoading}
        <div class="muted">Drafting a policy for {data.domain}…</div>
      {:else if draftError}
        <p class="err">Draft failed: {draftError}</p>
      {:else if draft}
        <p class="muted">
          {#if draft.has_record}
            Drafted from the stored authorisation record and the estate. Edit anything below before approving — the machine block is what the gate parses.
          {:else}
            <span class="err">No stored authorisation record for this domain — the draft carries estate defaults only. Use “Check again” above first for a record-backed draft.</span>
          {/if}
        </p>
        <div class="policy-prov">
          {#each draft.entries ?? [] as entry, index (`${entry.section ?? ''}-${entry.value ?? ''}-${index}`)}
            <div><span class="badge {entry.section === 'out' ? 'takeover' : 'count'}">{entry.section}</span> <code>{entry.value}</code> <span class="muted">— {entry.provenance}</span></div>
          {/each}
        </div>
        {#if draft.notes?.length}<ul class="muted auth-notes">{#each draft.notes as note (note)}<li>{note}</li>{/each}</ul>{/if}
        <textarea id="policy-draft-text" rows="22" spellcheck="false" aria-label="policy draft" bind:value={draftText}></textarea>
        <div class="policy-actions">
          <button type="button" id="policy-approve" disabled={approving} onclick={() => void approveDraft()}>Approve &amp; write {draft.policy_path}</button>
          <button type="button" class="secondary" id="policy-copy" onclick={() => void copyDraft()}>Copy draft</button>
          {#if draft.has_current}<span class="muted">Existing file is replaced; its previous content is kept as <code>{draft.policy_path}.prev</code>.</span>{/if}
        </div>
        <p class="muted" class:err={draftResultError} id="policy-approve-result">{draftResult}</p>
        <p class="muted">Approving writes the file above; <code>/jsscan-policy</code> in Pi then loads it — that load is the gate-open moment, and the model can never write this file itself.</p>
      {:else}
        <p class="muted">Draft a reviewable policy boundary from this record: an estate-default scope, out-of-scope entries from the platform scope and the mined policy text, and the standard restrictions. Drafting here writes nothing; approving writes the file. A GUI scan start also auto-drafts a read-only copy when it reaches live probing.</p>
        <button type="button" id="policy-draft-btn" onclick={() => void loadDraft()}>Draft policy for {data.domain}</button>
      {/if}
    </div>
  {/if}
</div>
