<script lang="ts">
  import { sevClass, type EngagementStore } from '../../lib/engagement-store.svelte';
  import type { NetFinding } from '../../lib/net-types';

  let { store }: { store: EngagementStore } = $props();

  const actionableFindings = $derived(store.actionableFindings);
  const observations = $derived(store.observations);
  const unidentified = $derived(store.unidentified);
  const portCoverage = $derived(store.portCoverage);
  const local = $derived(store.local);
  const localAttributionRows = $derived(store.localAttributionRows);
  const localByPort = $derived(store.localByPort);
  const probeByEndpoint = $derived(store.probeByEndpoint);
  const hypothesisById = $derived(store.hypothesisById);

  const observationGroups = $derived.by(() => {
    const groups = new Map<string, NetFinding[]>();
    for (const observation of observations) {
      const title = String(observation.title ?? '');
      groups.set(title, [...(groups.get(title) ?? []), observation]);
    }
    return [...groups.entries()];
  });
</script>

<div class="vapt-panel" id="vapt-panel-findings" data-vapt-panel="findings" role="tabpanel">
  <h2 class="netvapt-sub">Findings ({actionableFindings.length})</h2>
  <p class="muted">{actionableFindings.length} actionable · {observations.length} observations · {unidentified.length} unidentified services · {portCoverage.length} endpoints covered</p>
  {#if actionableFindings.length}
    {#each actionableFindings as finding (finding.id)}
      {@const status = finding.status || 'open'}
      {@const hypothesis = finding.hypothesis_id ? hypothesisById.get(finding.hypothesis_id) : undefined}
      {@const service = store.serviceFor(finding)}
      <article class="vapt-finding" data-status={status}>
        <header>
          <span class="badge {sevClass[finding.severity ?? ''] || 'count'}">{finding.severity}</span>
          <strong>{finding.title}</strong>
          <span class="badge count">{store.endpointFor(finding)}</span>
          {#if service}<span class="badge count">{service}</span>{/if}
          <span class="badge {status === 'resolved' ? 'ok' : 'bad'}">{status}</span>
        </header>
        <p class="muted">
          {#if finding.check_id}Check: <code>{finding.check_id}</code> · {/if}
          {#if finding.confidence}Confidence: {finding.confidence} · {/if}
          {#if hypothesis?.check_status}Status: {hypothesis.check_status}{/if}
        </p>
        {#if finding.summary}<p>{finding.summary}</p>{/if}
        {#if finding.remediation}<p><strong>Fix:</strong> {finding.remediation}</p>{/if}
        <details><summary class="muted">Show raw evidence</summary><pre>{finding.evidence}</pre></details>
        <div class="actions">
          <button type="button" class="btn small" data-retest={finding.id} disabled={store.busyFindings.has(finding.id)} onclick={() => void store.retestFinding(finding.id)}>{store.busyFindings.has(finding.id) ? 'Retesting…' : 'Retest'}</button>
          {#if status === 'open'}
            <button type="button" class="btn secondary small" data-finding-status={finding.id} data-status="resolved" disabled={store.busyFindings.has(finding.id)} onclick={() => void store.setFindingStatus(finding.id, 'resolved')}>Resolve</button>
          {:else}
            <button type="button" class="btn ghost small" data-finding-status={finding.id} data-status="open" disabled={store.busyFindings.has(finding.id)} onclick={() => void store.setFindingStatus(finding.id, 'open')}>Reopen</button>
          {/if}
        </div>
      </article>
    {/each}
  {:else}
    <p class="muted">No actionable findings yet. Observations and unresolved services are below.</p>
  {/if}

  <h3 class="netvapt-sub">Observations ({observations.length})</h3>
  <p class="muted">Open services, dynamic endpoints and discovery results. These are evidence, not vulnerabilities.</p>
  {#if observations.length}
    {#each observationGroups as [title, groupRows] (title)}
      {@const endpoints = [...new Set(groupRows.map((finding) => store.endpointFor(finding)))]}
      <details class="vapt-observation">
        <summary><strong>{title}</strong> <span class="badge count">{groupRows.length}</span></summary>
        <ul>{#each endpoints as endpoint (endpoint)}<li class="mono">{endpoint}</li>{/each}</ul>
      </details>
    {/each}
  {:else}
    <p class="muted">No observations.</p>
  {/if}

  <h3 class="netvapt-sub">Unidentified services ({unidentified.length})</h3>
  <p class="muted">These ports answered but no service name is proven. They are unresolved, not clean.</p>
  <table class="table netvapt-table">
    <thead><tr><th>Endpoint</th><th>Service</th><th>Local owner</th><th>Safe checks</th><th>Last probe</th><th>Next</th><th>State</th></tr></thead>
    <tbody>
      {#if unidentified.length}
        {#each unidentified as row, index (`${row.ip ?? ''}:${row.port ?? ''}-${index}`)}
          {@const endpoint = `${row.ip}:${row.port}/${row.proto || 'tcp'}`}
          {@const probe = probeByEndpoint.get(endpoint) ?? {}}
          {@const owners = [...new Set((localByPort.get(Number(row.port)) ?? []).map((listener) => String(listener.process ?? '')).filter(Boolean))].join(', ')}
          <tr>
            <td class="mono">{endpoint}</td>
            <td>{row.service || 'unknown'}</td>
            <td>{owners || '—'}</td>
            <td>{row.safe_ran ?? 0}/{row.safe ?? 0}</td>
            <td>{String(probe.summary || (row.safe_ran ? 'Probe completed without a protocol response.' : 'Not probed yet.'))}</td>
            <td>{probe.verdict === 'confirmed' ? 'Review the identified protocol.' : 'Owner confirmation or a credentialed probe.'}</td>
            <td><span class="badge warn">unresolved — not clean</span></td>
          </tr>
        {/each}
      {:else}
        <tr><td colspan="7" class="muted">Every discovered service has a name.</td></tr>
      {/if}
    </tbody>
  </table>

  <h3 class="netvapt-sub">Local process attribution</h3>
  <p class="muted">Read-only listener ownership on this Windows host. This explains local ports; it is context, not a remote finding.</p>
  {#if local?.available === false}
    <p class="muted">{local.error || 'Local attribution is unavailable.'}</p>
  {:else}
    <table class="table netvapt-table">
      <thead><tr><th>Port</th><th>Process</th><th>PID</th><th>Address(es)</th><th>Exposure</th><th>Path</th></tr></thead>
      <tbody>
        {#if localAttributionRows.length}
          {#each localAttributionRows as row (row.port)}
            <tr><td class="mono">{row.port}</td><td>{row.process}</td><td>{row.pid}</td><td class="mono">{row.addresses}</td><td>{row.risk}</td><td class="muted">{row.path}</td></tr>
          {/each}
        {:else}
          <tr><td colspan="6" class="muted">No local listeners match these ports.</td></tr>
        {/if}
      </tbody>
    </table>
  {/if}
</div>
