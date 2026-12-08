<script lang="ts">
  import { arr } from '../../lib/format';
  import { isObservation, type EngagementStore } from '../../lib/engagement-store.svelte';

  let { store }: { store: EngagementStore } = $props();

  const hosts = $derived(store.hosts);
  const hypotheses = $derived(store.hypotheses);
  const findings = $derived(store.findings);
  const portCoverage = $derived(store.portCoverage);
  const localByPort = $derived(store.localByPort);
</script>

<div class="vapt-panel" id="vapt-panel-assessment" data-vapt-panel="assessment" role="tabpanel">
  <h2 class="netvapt-sub">
    Assessment
    <button type="button" class="btn ghost small" id="eng-select-hosts" disabled={store.queueRunning || hosts.length === 0} onclick={() => store.toggleAllHosts()}>{store.allHostsSelected ? 'Clear selection' : 'Select all'}</button>
    <button type="button" class="btn ghost small" id="eng-retry-failed" disabled={!store.selectedHosts.size || !store.hasFailedForSelected || store.queueRunning} onclick={() => void store.retryFailed()}>Retry failed</button>
    <span class="muted" id="eng-selection-count">{store.selectedHosts.size} of {hosts.length} selected</span>
  </h2>
  <p class="muted">Tick devices to run their unchecked safe checks automatically.</p>
  <table class="table netvapt-table">
    <thead><tr><th>Run</th><th>Device</th><th>Type</th><th>Firewall</th><th>Open</th><th>High+</th><th>Medium</th><th>Low/Info</th><th>Findings</th><th>Risks</th></tr></thead>
    <tbody>
      {#if hosts.length}
        {#each hosts as host (host.ip)}
          {@const hostHypotheses = hypotheses.filter((hypothesis) => hypothesis.host === host.ip)}
          {@const high = hostHypotheses.filter((hypothesis) => hypothesis.severity === 'critical' || hypothesis.severity === 'high').length}
          {@const medium = hostHypotheses.filter((hypothesis) => hypothesis.severity === 'medium').length}
          {@const low = hostHypotheses.length - high - medium}
          {@const hostFindings = findings.filter((finding) => finding.host === host.ip && !isObservation(finding)).length}
          {@const deviceBadge = store.queueDeviceBadge(host.ip)}
          <tr>
            <td><input type="checkbox" class="assess-host" value={host.ip} checked={store.selectedHosts.has(host.ip)} disabled={store.queueRunning} aria-label="Run checks for {host.ip}" onchange={(event) => store.toggleHost(host.ip, (event.currentTarget as HTMLInputElement).checked)} /></td>
            <td class="mono">{host.ip} {#if deviceBadge}<span class="badge {deviceBadge.className}" data-assess-status={host.ip}>{deviceBadge.label}</span>{/if}</td>
            <td>{host.device_type || 'unknown'} <span class="badge count" title="Evidence strength for the device role">{host.device_confidence || 'low'}</span>{#if host.possible_honeypot} <span class="badge bad" title={arr(host.signals).join(' · ')}>⚠</span>{/if}</td>
            <td>{#if host.firewall}<span class="badge warn">{host.firewall} ({host.filtered_ports || 0})</span>{:else}<span class="muted">none</span>{/if}</td>
            <td>{arr(host.services).length}</td>
            <td>{high}</td>
            <td>{medium}</td>
            <td>{low}</td>
            <td>{hostFindings}</td>
            <td>{#each arr(host.risks) as risk (risk)}<span class="badge warn">{risk}</span> {/each}{#if !arr(host.risks).length}—{/if}</td>
          </tr>
        {/each}
      {:else}
        <tr><td colspan="10" class="muted">No devices yet.</td></tr>
      {/if}
    </tbody>
  </table>

  <h3 class="netvapt-sub">Per-port coverage</h3>
  <p class="muted">Every open port gets a safe check. <strong>Opaque</strong> means the service exists but the anonymous probe could not obtain evidence; <strong>untested</strong> means no safe check exists yet.</p>
  <table class="table netvapt-table">
    <thead><tr><th>Host</th><th>Port</th><th>Proto</th><th>Service</th><th>Local owner</th><th>Safe</th><th>Ran</th><th>Confirmed</th><th>Opaque</th><th>Manual</th><th>Status</th></tr></thead>
    <tbody>
      {#if portCoverage.length}
        {#each portCoverage as row, index (`${row.ip ?? ''}:${row.port ?? ''}-${index}`)}
          {@const tone = row.status === 'confirmed' ? 'bad' : row.status === 'tested' ? 'ok' : 'warn'}
          {@const owners = [...new Set((localByPort.get(Number(row.port)) ?? []).map((listener) => String(listener.process ?? '')).filter(Boolean))].join(', ')}
          <tr>
            <td class="mono">{row.ip}</td><td>{String(row.port ?? '')}</td><td>{row.proto || 'tcp'}</td><td>{row.service || '—'}</td><td>{owners || '—'}</td>
            <td>{String(row.safe ?? '')}</td><td>{String(row.safe_ran ?? '')}</td><td>{String(row.confirmed ?? '')}</td><td>{String(row.opaque ?? '')}</td><td>{String(row.manual ?? '')}</td>
            <td><span class="badge {tone}">{row.status}</span></td>
          </tr>
        {/each}
      {:else}
        <tr><td colspan="11" class="muted">No open services.</td></tr>
      {/if}
    </tbody>
  </table>
</div>
