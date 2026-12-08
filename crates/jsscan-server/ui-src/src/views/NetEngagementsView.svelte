<script lang="ts">
  import { onMount } from 'svelte';
  import { api } from '../lib/api';
  import { arr, fmtTime } from '../lib/format';
  import { netStatusBadge } from '../lib/net-helpers';
  import { LAB_AUTHORIZATION } from '../lib/net-types';
  import type { NetEngagementSummary, NetRunSummary } from '../lib/net-types';
  import { showToast } from '../lib/toast';

  interface EngagementsResponse {
    engagements?: NetEngagementSummary[];
    [key: string]: unknown;
  }

  interface RunsResponse {
    runs?: NetRunSummary[];
    [key: string]: unknown;
  }

  let engagements = $state<NetEngagementSummary[]>([]);
  let runs = $state<NetRunSummary[]>([]);
  let loading = $state(true);
  let error = $state('');
  let creatingId = $state('');

  const active = $derived(engagements.filter((engagement) => engagement.status === 'open').length);
  const hypotheses = $derived(engagements.reduce((sum, engagement) => sum + (engagement.hypothesis_count || 0), 0));
  const confirmed = $derived(engagements.reduce((sum, engagement) => sum + (engagement.finding_count || 0), 0));
  const tokens = $derived(engagements.reduce((sum, engagement) => sum + (engagement.tokens_used || 0), 0));
  const inputTokens = $derived(engagements.reduce((sum, engagement) => sum + (engagement.input_tokens || 0), 0));
  const outputTokens = $derived(engagements.reduce((sum, engagement) => sum + (engagement.output_tokens || 0), 0));
  const contextTokens = $derived(engagements.reduce((sum, engagement) => sum + (engagement.context_tokens || 0), 0));
  const calls = $derived(engagements.reduce((sum, engagement) => sum + (engagement.assistant_calls || 0), 0));
  const cacheHits = $derived(engagements.reduce((sum, engagement) => sum + (engagement.cache_hits || 0), 0));
  const candidates = $derived(
    runs
      .filter(
        (run) =>
          !run.engagement_id &&
          run.status === 'done' &&
          (run.host_count || 0) > 0 &&
          (run.profile || 'probe') === 'probe',
      )
      .slice(0, 8),
  );

  async function createEngagement(run: NetRunSummary): Promise<void> {
    if (creatingId) return;
    creatingId = run.id;
    try {
      const res = await api<{ id: string }>('/api/m/netvapt/engagements', {
        method: 'POST',
        body: {
          run_id: run.id,
          name: run.cidr,
          authorization: LAB_AUTHORIZATION,
        },
      });
      window.location.hash = `#/m/netvapt/engagements/${res.id}`;
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
      creatingId = '';
    }
  }

  onMount(() => {
    void (async () => {
      try {
        const [engRes, runRes] = await Promise.all([
          api<EngagementsResponse>('/api/m/netvapt/engagements'),
          api<RunsResponse>('/api/m/netvapt/runs?limit=200'),
        ]);
        engagements = arr(engRes.engagements);
        runs = arr(runRes.runs);
      } catch (err) {
        error = err instanceof Error ? err.message : String(err);
      } finally {
        loading = false;
      }
    })();
  });
</script>

{#snippet statusBadge(status: string | undefined)}
  {@const badge = netStatusBadge(status)}
  <span class="badge {badge.className}">{badge.label}</span>
{/snippet}

{#if loading}
  <section class="netvapt"><p class="muted">Loading VAPT engagements…</p></section>
{:else if error}
  <section class="netvapt">
    <p class="empty">{error}</p>
    <a class="btn ghost" href="#/m/netvapt">Discovery runs</a>
  </section>
{:else}
  <section class="netvapt" id="vapt-home">
    <header class="netvapt-head">
      <div class="netvapt-title">
        <h1>VAPT Assistant</h1>
        <span class="badge">Network VAPT</span>
      </div>
      <p>Discovery → scope → advanced recon → hypotheses. Evidence is compiled locally; tokens are spent only when a model is enabled.</p>
    </header>

    <div class="stats">
      <div class="stat-card"><div class="stat-num">{engagements.length}</div><div class="stat-label">engagements</div></div>
      <div class="stat-card"><div class="stat-num{active ? ' run' : ''}">{active}</div><div class="stat-label">active</div></div>
      <div class="stat-card"><div class="stat-num">{hypotheses}</div><div class="stat-label">hypotheses</div></div>
      <div class="stat-card"><div class="stat-num">{confirmed}</div><div class="stat-label">confirmed findings</div></div>
    </div>
    <p class="muted" style="margin:-6px 0 18px">{tokens} tokens used (in {inputTokens} / out {outputTokens}) · {contextTokens} context compiled · {calls} assistant call(s) · {cacheHits} cache hit(s) across {engagements.length} engagement(s). Rules mode spends 0 tokens.</p>

    <ol class="vapt-steps">
      <li><strong>1</strong> Discover devices</li>
      <li><strong>2</strong> Set scope</li>
      <li><strong>3</strong> Advanced recon</li>
      <li><strong>4</strong> Review hypotheses</li>
    </ol>

    <div class="actions">
      <a class="btn primary" href="#/m/netvapt">Start a discovery scan</a>
      <span class="muted">Or create an engagement from a finished run below.</span>
    </div>

    <h2 class="netvapt-sub">Start from a discovery run</h2>
    {#if candidates.length}
      <table class="table netvapt-table">
        <thead><tr><th>Network</th><th>Profile / engine</th><th>Devices</th><th>Finished</th><th></th></tr></thead>
        <tbody>
          {#each candidates as run (run.id)}
            <tr>
              <td class="mono">{run.cidr}</td>
              <td>{run.profile || 'probe'} <span class="badge count">{run.engine || 'netprobe'}</span></td>
              <td>{run.host_count || 0}</td>
              <td class="muted">{fmtTime(run.created_at)}</td>
              <td><button type="button" class="btn small" data-create={run.id} data-cidr={run.cidr} disabled={creatingId === run.id} onclick={() => void createEngagement(run)}>{creatingId === run.id ? 'Creating…' : 'Create engagement'}</button></td>
            </tr>
          {/each}
        </tbody>
      </table>
    {:else}
      <p class="muted">No unlinked completed runs with devices. <a href="#/m/netvapt">Run a discovery scan</a> first.</p>
    {/if}

    <h2 class="netvapt-sub">Engagements ({engagements.length})</h2>
    {#if engagements.length}
      <table class="table netvapt-table engagements-table">
        <thead><tr><th>Name</th><th>Network</th><th>Status</th><th>Hypotheses</th><th>Findings</th><th>Budget</th><th>Started</th></tr></thead>
        <tbody>
          {#each engagements as engagement (engagement.id)}
            <tr>
              <td><a href="#/m/netvapt/engagements/{engagement.id}">{engagement.name}</a></td>
              <td class="mono netvapt-cidr" title={engagement.cidr || ''}>{engagement.cidr || '—'}</td>
              <td>{@render statusBadge(engagement.status)}</td>
              <td>{engagement.hypothesis_count || 0}</td>
              <td>{engagement.finding_count || 0}</td>
              <td class="muted netvapt-budget"><span>{engagement.tokens_used || 0}/{engagement.token_budget || 0}</span><span class="netvapt-budget-detail">in {engagement.input_tokens || 0} · out {engagement.output_tokens || 0} · {engagement.context_tokens || 0} ctx · {engagement.assistant_calls || 0} calls</span></td>
              <td class="muted netvapt-when">{fmtTime(engagement.created_at)}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    {:else}
      <p class="muted">No engagements yet.</p>
    {/if}
  </section>
{/if}
