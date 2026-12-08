<script lang="ts">
  import { arr, fmtTime } from '../../lib/format';
  import type { EngagementStore } from '../../lib/engagement-store.svelte';

  let { store }: { store: EngagementStore } = $props();

  const hosts = $derived(store.hosts);
  const diff = $derived(store.diff);
</script>

<div class="vapt-panel" id="vapt-panel-overview" data-vapt-panel="overview" role="tabpanel">
  <h2 class="netvapt-sub">Devices ({hosts.length})</h2>
  <p class="muted">Role comes from names, vendor OUI, OS hint and services. The confidence badge says how strong that evidence is; a ⚠ lists contradictions worth manual verification (possible honeypot or emulator).</p>
  {#if hosts.length}
    <table class="table netvapt-table">
      <thead><tr><th>Address</th><th>Names</th><th>OS</th><th>Open services</th><th>Risks</th><th>Scope</th><th>Hypotheses</th></tr></thead>
      <tbody>
        {#each hosts as host (host.ip)}
          {@const facts = [...arr(host.identity), ...arr(host.signals)]}
          {@const catalogCount = arr(host.services).filter((service) => service.method !== 'probed').length}
          <tr class:excluded={host.excluded}>
            <td class="mono">
              {host.ip}
              <div class="netvapt-identity">
                <span class="badge count" title="Role from names, vendor OUI, OS hint and services">{host.device_type || 'unknown'} · {host.device_confidence || 'low'}</span>
                {#if host.possible_honeypot}<span class="badge bad" title="{[...arr(host.signals), `score ${host.honeypot_score || 0}`].join(' · ') || 'contradictory evidence'}">⚠ possible honeypot</span>{/if}
                {#if facts.length}<div class="muted netvapt-signals">{facts.join(' · ')}</div>{/if}
                {#if host.cohort}
                  <div class="muted netvapt-signals" title="Members: {arr(host.cohort.members).join(', ')} · Shared: {arr(host.cohort.shared).join(', ')}">Cohort of {host.cohort.size}{#if arr(host.cohort.outliers).length} · outlier: {arr(host.cohort.outliers).join(' · ')}{/if}</div>
                {/if}
              </div>
            </td>
            <td>{arr(host.names).join(', ') || '—'}{#if host.device_type === 'mobile'} <span class="badge warn">mobile</span>{/if}</td>
            <td>{host.os || '—'}</td>
            <td title={arr(host.services).map((service) => [service.port, service.service, service.product, service.version, service.extrainfo, arr(service.cpe).join(', '), service.tunnel, service.method].filter(Boolean).join(' ')).join('\n')}>
              {arr(host.services).map((service) => `${service.port ?? ''}${service.service ? `/${service.service}` : ''}${service.product ? ` · ${service.product}` : ''}${service.version ? ` ${service.version}` : ''}`).join(', ') || '—'}
              {#if catalogCount} <span class="badge count" title="Service names from nmap's port table or an older run, not a probe">catalog {catalogCount}</span>{/if}
            </td>
            <td>
              {#if host.firewall}<span class="badge warn" title="{host.filtered_ports || 0} filtered port(s)">{host.firewall}</span> {/if}
              {#each arr(host.risks) as risk (risk)}<span class="badge warn">{risk}</span> {/each}
            </td>
            <td>{#if host.excluded}<span class="badge count">excluded</span>{:else}<span class="badge ok">in scope</span>{/if}</td>
            <td>{host.hypothesis_count || 0}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  {:else}
    <p class="muted">No evidence linked yet. Open the discovery run and start an advanced recon into this engagement.</p>
  {/if}

  <h2 class="netvapt-sub">Changes since previous run</h2>
  {#if diff.available && diff.head && diff.base}
    <p class="muted">Comparing <strong>{diff.head.profile}</strong> ({fmtTime(diff.head.created_at)}) with <strong>{diff.base.profile}</strong> ({fmtTime(diff.base.created_at)}).</p>
    <div class="vapt-diff">
      <div><strong>Hosts added ({arr(diff.hosts_added).length})</strong><div>{#each arr(diff.hosts_added) as chip (chip)}<span class="tag">{chip}</span> {/each}{#if !arr(diff.hosts_added).length}—{/if}</div></div>
      <div><strong>Hosts removed ({arr(diff.hosts_removed).length})</strong><div>{#each arr(diff.hosts_removed) as chip (chip)}<span class="tag">{chip}</span> {/each}{#if !arr(diff.hosts_removed).length}—{/if}</div></div>
      <div><strong>Ports added ({arr(diff.ports_added).length})</strong><div>{#each arr(diff.ports_added) as port, index (`${port.host ?? ''}:${port.port ?? ''}-${index}`)}<span class="tag">{port.host}:{port.port}{port.service ? ` ${port.service}` : ''}</span> {/each}{#if !arr(diff.ports_added).length}—{/if}</div></div>
      <div><strong>Ports removed ({arr(diff.ports_removed).length})</strong><div>{#each arr(diff.ports_removed) as port, index (`${port.host ?? ''}:${port.port ?? ''}-${index}`)}<span class="tag">{port.host}:{port.port}{port.service ? ` ${port.service}` : ''}</span> {/each}{#if !arr(diff.ports_removed).length}—{/if}</div></div>
    </div>
  {:else}
    <p class="muted">{diff.note || 'No comparison available yet.'}</p>
  {/if}
</div>
