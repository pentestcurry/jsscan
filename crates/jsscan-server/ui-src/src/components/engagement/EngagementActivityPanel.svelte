<script lang="ts">
  import { fmtTime } from '../../lib/format';
  import type { EngagementStore } from '../../lib/engagement-store.svelte';

  let { store }: { store: EngagementStore } = $props();

  const checks = $derived(store.checks);
  const audit = $derived(store.audit);
  const ledger = $derived(store.ledger);
  const budget = $derived(store.budget);
  const data = $derived(store.data);
</script>

<div class="vapt-panel" id="vapt-panel-activity" data-vapt-panel="activity" role="tabpanel">
  <details class="collapsible">
    <summary>Check audit ({checks.length})</summary>
    {#if checks.length}
      <table class="table netvapt-table"><thead><tr><th>When</th><th>Action</th><th>Status</th><th>Host</th><th>Command / error</th><th>Authorized by</th></tr></thead><tbody>
        {#each checks as check, index (`${check.action ?? ''}-${check.started_at ?? ''}-${index}`)}<tr><td class="muted">{fmtTime(check.started_at)}</td><td><code>{check.action}</code></td><td>{check.status}</td><td class="mono">{check.host}</td><td class="muted">{check.command || check.error}</td><td>{check.actor || 'operator'}</td></tr>{/each}
      </tbody></table>
    {:else}<p class="muted">No checks executed.</p>{/if}
  </details>

  <details class="collapsible">
    <summary>Audit trail ({audit.length})</summary>
    {#if audit.length}
      <table class="table netvapt-table"><thead><tr><th>When</th><th>Event</th><th>Actor</th><th>Detail</th></tr></thead><tbody>
        {#each audit as event, index (`${event.kind ?? ''}-${event.created_at ?? ''}-${index}`)}<tr><td class="muted">{fmtTime(event.created_at)}</td><td><code>{event.kind}</code></td><td>{event.actor || 'operator'}</td><td class="muted">{JSON.stringify(event.detail || {})}</td></tr>{/each}
      </tbody></table>
    {:else}<p class="muted">No audit events recorded.</p>{/if}
    <p class="muted"><a href="/api/m/netvapt/engagements/{encodeURIComponent(store.id)}/audit.csv">Download audit trail (CSV)</a></p>
  </details>

  <details class="collapsible">
    <summary>Assistant context ({budget.context_tokens || 0} tokens compiled, no model call)</summary>
    <pre class="vapt-context">{JSON.stringify(data?.digest || {}, null, 2)}</pre>
  </details>

  <h2 class="netvapt-sub">Assistant ledger</h2>
  {#if ledger.length}
    <table class="table netvapt-table"><thead><tr><th>Purpose</th><th>Model</th><th>Input</th><th>Output</th><th>Context est.</th><th>Cache</th><th>Note</th><th>When</th></tr></thead><tbody>
      {#each ledger as row, index (`${row.purpose ?? ''}-${row.created_at ?? ''}-${index}`)}<tr><td>{row.purpose || 'analyze'}</td><td>{row.model}</td><td>{row.input_tokens || 0}</td><td>{row.output_tokens || 0}</td><td>{row.context_tokens || 0}</td><td>{row.cache_hits || 0}</td><td>{row.note}</td><td class="muted">{fmtTime(row.created_at)}</td></tr>{/each}
    </tbody></table>
  {:else}<p class="muted">No assistant runs yet.</p>{/if}
</div>
