<script lang="ts">
  import { arr } from '../../lib/format';
  import {
    checkDetailBits,
    isObservation,
    parseCheckResult,
    sevClass,
    type EngagementStore,
  } from '../../lib/engagement-store.svelte';
  import type { NetHypothesis } from '../../lib/net-types';

  let { store }: { store: EngagementStore } = $props();

  const hypotheses = $derived(store.hypotheses);
  const sortedHostGroups = $derived(store.sortedHostGroups);
  const hostByIp = $derived(store.hostByIp);
  const findingByHypothesis = $derived(store.findingByHypothesis);
  const data = $derived(store.data);
</script>

{#snippet hypothesisCard(hypothesis: NetHypothesis)}
  {@const status = hypothesis.status || 'proposed'}
  {@const linkedFinding = findingByHypothesis.get(hypothesis.id)}
  {@const parsed = parseCheckResult(hypothesis)}
  {@const verdict = String(parsed.verdict || '')}
  {@const details = checkDetailBits(parsed)}
  {@const runnable = Boolean(hypothesis.check_id) && hypothesis.check_class === 'safe'}
  {@const versionLead = hypothesis.check_class === 'version'}
  {@const canRun = runnable && store.checksEnabled && hypothesis.check_status !== 'running' && !store.queueRunning && !store.busyHypotheses.has(hypothesis.id)}
  <article class="vapt-hypothesis" data-status={status} data-hyp-card={hypothesis.id}>
    <header>
      <span class="badge {sevClass[hypothesis.severity ?? ''] || 'count'}">{hypothesis.severity || 'info'}</span>
      <strong>{hypothesis.claim}</strong>
      <span class="badge count">{hypothesis.confidence || 'medium'}</span>
      {#if runnable}<span class="badge count">safe</span>{/if}
      {#if versionLead}<span class="badge warn">version lead</span>{/if}
      {#if linkedFinding}
        {#if !isObservation(linkedFinding)}<span class="badge bad">finding · {linkedFinding.severity}</span>{:else}<span class="badge count">observation</span>{/if}
      {/if}
    </header>
    <p class="muted">{hypothesis.rationale}</p>
    <code>{hypothesis.check_action}</code>
    {#if hypothesis.check_status === 'done' && verdict}
      <div class="vapt-check-result">
        <span class="badge {verdict === 'confirmed' ? 'bad' : verdict === 'negative' ? 'ok' : 'count'}">{verdict}</span>
        {String(parsed.summary || '')}
        {#if details.length}<div class="vapt-check-details">{#each details as [key, value] (key)}<span class="badge count">{key}: {value}</span> {/each}</div>{/if}
        {#if parsed.evidence}<details><summary>Evidence</summary><pre>{String(parsed.evidence)}</pre></details>{/if}
      </div>
    {:else if hypothesis.check_status === 'error'}
      <div class="vapt-check-result"><span class="badge bad">error</span> {String(parsed.error || 'the check failed')}</div>
    {/if}
    <div class="actions">
      <span class="badge count">{hypothesis.host}</span>
      {#if runnable}
        <button
          type="button"
          class="btn small"
          data-run={hypothesis.id}
          disabled={!canRun}
          title={store.checksEnabled ? 'Run the read-only check' : 'Record authorization before running checks'}
          onclick={() => void store.runHypothesis(hypothesis.id)}
        >
          {store.busyHypotheses.has(hypothesis.id) ? 'Running…' : hypothesis.check_status === 'running' ? 'Running…' : hypothesis.check_status === 'done' ? 'Re-run safe check' : 'Run safe check'}
        </button>
      {/if}
      {#if status === 'proposed'}
        <button type="button" class="btn small" data-hyp={hypothesis.id} data-status="confirmed" disabled={store.busyHypotheses.has(hypothesis.id)} onclick={() => void store.setHypothesisStatus(hypothesis.id, 'confirmed')}>Confirm</button>
        <button type="button" class="btn secondary small" data-hyp={hypothesis.id} data-status="dismissed" disabled={store.busyHypotheses.has(hypothesis.id)} onclick={() => void store.setHypothesisStatus(hypothesis.id, 'dismissed')}>Dismiss</button>
      {:else}
        <span class="badge {status === 'confirmed' ? 'ok' : 'count'}">{status}</span>
        <button type="button" class="btn ghost small" data-hyp={hypothesis.id} data-status="proposed" disabled={store.busyHypotheses.has(hypothesis.id)} onclick={() => void store.setHypothesisStatus(hypothesis.id, 'proposed')}>Reopen</button>
      {/if}
    </div>
  </article>
{/snippet}

<div class="vapt-panel" id="vapt-panel-hypotheses" data-vapt-panel="hypotheses" role="tabpanel">
  <h2 class="netvapt-sub">Hypotheses ({hypotheses.length})</h2>
  <p class="muted">Grouped by device; expand a device to see the hypotheses for each open port. “Recompile hypotheses” rebuilds these from linked run evidence; it does not rescan or run checks.</p>
  {#if data?.graph}
    <p class="muted">Graph: {String(data.graph.facts ?? '')} facts · {String(data.graph.tests ?? '')} tests · {String(data.graph.terminal ?? '')} terminal · {String(data.graph.runnable ?? '')} runnable{#if data.graph.stop_reason} · stop: {data.graph.stop_reason}{/if}</p>
  {/if}
  {#if data?.next_probe}
    <div class="vapt-next-probe"><strong>Next probe</strong> {data.next_probe.host}:{String(data.next_probe.port ?? '')} — {data.next_probe.claim}<div class="muted">Why: {data.next_probe.reason}. {data.next_probe.check_action}</div></div>
  {/if}
  <details class="collapsible">
    <summary>Intel lookup (NVD, KEV, EPSS)</summary>
    <p class="muted">Look up a CPE 2.3 name or CVE id. This is a keyed lookup, not a crawl; results are leads with source and fetch time and never change a hypothesis.</p>
    <div style="display:flex;gap:.5rem;align-items:center;margin:.4rem 0">
      <input id="vapt-intel-key" style="flex:1;min-width:0" placeholder="cpe:2.3:a:vendor:product:version:*:*:*:*:*:*:* or CVE-2024-12345" bind:value={store.intelKey} onkeydown={(event) => { if (event.key === 'Enter') { event.preventDefault(); void store.lookupIntel(); } }} />
      <button type="button" class="btn small" id="vapt-intel-go" disabled={store.intelBusy} onclick={() => void store.lookupIntel()}>{store.intelBusy ? 'Looking up…' : 'Look up'}</button>
    </div>
    <div id="vapt-intel-result">
      {#if store.intelBusy}<p class="muted">Looking up {store.intelKey.trim()}…</p>
      {:else if store.intelError}<p class="err">{store.intelError}</p>
      {:else if store.intelResult}
        {#if arr(store.intelResult.cves).length}
          <table class="table netvapt-table"><thead><tr><th>CVE</th><th>Severity</th><th>CVSS</th><th>KEV</th><th>EPSS</th><th>Description</th></tr></thead><tbody>
            {#each arr(store.intelResult.cves) as cve, index (`${cve.id ?? ''}-${index}`)}<tr><td class="mono">{cve.id}</td><td>{cve.severity || 'unknown'}</td><td>{cve.cvss ?? '—'}</td><td>{cve.kev ? 'yes' : '—'}</td><td>{cve.epss ?? '—'}</td><td>{cve.description || ''}</td></tr>{/each}
          </tbody></table>
        {:else}<p class="muted">No CVEs returned.</p>{/if}
        <p class="muted">{#each arr(store.intelResult.provenance) as entry, index (`${entry.source ?? ''}-${index}`)}{entry.source} {entry.cached ? 'cached' : 'fresh'} {entry.fetched_at}{#if index < arr(store.intelResult.provenance).length - 1} · {/if}{/each}</p>
        <p class="muted">{arr(store.intelResult.notes).join(' · ')}</p>
      {/if}
    </div>
  </details>

  {#if sortedHostGroups.length}
    {#each sortedHostGroups as hostGroup (hostGroup.host)}
      {@const meta = hostByIp.get(hostGroup.host)}
      {@const checked = hostGroup.items.filter((hypothesis) => hypothesis.check_status === 'done').length}
      {@const names = arr(meta?.names).join(', ')}
      {@const focusHost = Boolean(store.focusHypothesis) && hostGroup.items.some((hypothesis) => hypothesis.id === store.focusHypothesis)}
      <details class="vapt-host-group" data-host={hostGroup.host} open={focusHost}>
        <summary>
          <strong>{hostGroup.host}</strong>
          {#if names}<span class="badge count">{names}</span>{/if}
          {#if meta?.device_type}<span class="badge">{meta.device_type}</span>{/if}
          <span class="muted">{hostGroup.items.length} hypothesis{hostGroup.items.length === 1 ? '' : 'es'} · {hostGroup.ports.size} port{hostGroup.ports.size === 1 ? '' : 's'} · {checked}/{hostGroup.items.length} checked</span>
        </summary>
        {#each [...hostGroup.ports.values()].sort((a, b) => a.port - b.port) as portGroup (`${hostGroup.host}:${portGroup.port}`)}
          {@const portChecked = portGroup.items.filter((hypothesis) => hypothesis.check_status === 'done').length}
          {@const services = [...portGroup.services].join(', ')}
          <details class="vapt-port-group" data-host={hostGroup.host} data-port={portGroup.port}>
            <summary>
              <strong>{portGroup.port ? `Port ${portGroup.port}` : 'Host-level'}</strong>
              {#if services}<span class="badge count">{services}</span>{/if}
              <span class="muted">{portGroup.items.length} hypothesis{portGroup.items.length === 1 ? '' : 'es'} · {portChecked}/{portGroup.items.length} checked</span>
            </summary>
            {#each portGroup.items as hypothesis (hypothesis.id)}{@render hypothesisCard(hypothesis)}{/each}
          </details>
        {/each}
      </details>
    {/each}
  {:else}
    <p class="muted">No hypotheses yet. Recompile once the linked run has hosts.</p>
  {/if}
</div>
