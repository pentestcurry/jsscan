<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import { api } from '../lib/api';
  import { arr, fmtTime } from '../lib/format';
  import {
    ensureProfiles,
    netRisks,
    netRunTook,
    netStatusBadge,
    netTargets,
    profileIsExternalOnly,
  } from '../lib/net-helpers';
  import { LAB_AUTHORIZATION } from '../lib/net-types';
  import type { NetHost, NetProfile, NetRunDetail, NetRunSummary } from '../lib/net-types';
  import { showToast } from '../lib/toast';

  let { id }: { id: string } = $props();

  let run = $state<NetRunSummary | null>(null);
  let hosts = $state<NetHost[]>([]);
  let profiles = $state<NetProfile[]>([]);
  let loading = $state(true);
  let error = $state('');
  let selectedHosts = $state<Set<string>>(new Set());
  let stopping = $state(false);
  let creatingEngagement = $state(false);
  let starting = $state('');
  let againCidr = $state('');
  let againEngine = $state('netprobe');
  let againProfile = $state('probe');
  let deepEngine = $state('netprobe');
  let deepProfile = $state('web');
  let pollTimer: number | undefined;
  let mountedForId = $state('');

  const targets = $derived(netTargets(run?.cidr));
  const inScopeHosts = $derived(hosts.filter((host) => !host.excluded));
  const inScope = $derived(inScopeHosts.length);
  const excluded = $derived(hosts.length - inScope);
  const risky = $derived(hosts.reduce((sum, host) => sum + netRisks(host).length, 0));
  const terminal = $derived(Boolean(run && run.status !== 'queued' && run.status !== 'running'));
  const emptyExternal = $derived(Boolean(terminal && hosts.length === 0 && run?.engine && run.engine !== 'netprobe'));
  const recorded = $derived(hosts.length || run?.host_count || 0);
  const deviceSummary = $derived(targets.count > 1 ? `${recorded} of ${targets.count} targets` : `${recorded} devices`);
  const selectedIps = $derived(inScopeHosts.filter((host) => selectedHosts.has(host.ip)).map((host) => host.ip));
  const allInScopeSelected = $derived(inScopeHosts.length > 0 && selectedIps.length === inScopeHosts.length);
  const routeNote = $derived(Boolean(run?.routed && hosts.length && hosts.every((host) => !host.mac)));

  function isActive(value: string | undefined): boolean {
    return value === 'queued' || value === 'running';
  }

  async function load(): Promise<void> {
    try {
      const [detail, loadedProfiles] = await Promise.all([
        api<NetRunDetail>(`/api/m/netvapt/runs/${encodeURIComponent(id)}`),
        ensureProfiles(),
      ]);
      run = detail.run;
      hosts = arr(detail.hosts);
      profiles = loadedProfiles;
      mountedForId = id;
      loading = false;
      error = '';
      againCidr = run.cidr ?? '';
      againEngine = run.engine || 'netprobe';
      againProfile = run.profile || 'probe';
      deepEngine = run.engine || 'netprobe';
      deepProfile = (run.profile || 'probe') === 'probe' ? 'web' : (run.profile || 'web');
      selectedHosts = new Set([...selectedHosts].filter((ip) => hosts.some((host) => host.ip === ip && !host.excluded)));
      schedulePoll();
    } catch (err) {
      loading = false;
      error = err instanceof Error ? err.message : String(err);
    }
  }

  function schedulePoll(): void {
    if (pollTimer) window.clearTimeout(pollTimer);
    pollTimer = undefined;
    if (run && isActive(run.status)) {
      pollTimer = window.setTimeout(() => void load(), 1500);
    }
  }

  function toggleHost(ip: string, checked: boolean): void {
    const next = new Set(selectedHosts);
    if (checked) next.add(ip);
    else next.delete(ip);
    selectedHosts = next;
  }

  function toggleAllInScope(checked: boolean): void {
    selectedHosts = checked ? new Set(inScopeHosts.map((host) => host.ip)) : new Set();
  }

  async function setExcluded(ip: string, excludedValue: boolean, checkbox?: HTMLInputElement): Promise<void> {
    if (!run) return;
    try {
      await api(`/api/m/netvapt/runs/${encodeURIComponent(id)}/exclude`, {
        method: 'POST',
        body: { ips: [ip], excluded: excludedValue },
      });
      await load();
    } catch (err) {
      if (checkbox) checkbox.checked = !excludedValue;
      showToast(err instanceof Error ? err.message : String(err), 'error');
    }
  }

  async function excludeSelected(): Promise<void> {
    if (!selectedIps.length || starting) return;
    starting = 'exclude';
    try {
      await api(`/api/m/netvapt/runs/${encodeURIComponent(id)}/exclude`, {
        method: 'POST',
        body: { ips: selectedIps, excluded: true },
      });
      selectedHosts = new Set();
      await load();
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      starting = '';
    }
  }

  async function stopRun(): Promise<void> {
    if (stopping) return;
    stopping = true;
    try {
      await api(`/api/m/netvapt/runs/${encodeURIComponent(id)}/stop`, { method: 'POST' });
      await load();
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      stopping = false;
    }
  }

  async function startDeep(options: {
    ips: string[];
    engine?: string;
    profile?: string;
    engagementId?: string;
    busyKey: string;
  }): Promise<void> {
    if (!options.ips.length) {
      showToast('Select at least one in-scope host.', 'error');
      return;
    }
    if (!run) return;
    let chosenEngine = options.engine || deepEngine || 'nmap';
    const chosenProfile = options.profile || deepProfile || 'web';
    const externalOnly =
      profileIsExternalOnly(chosenProfile, profiles) || chosenProfile === 'full' || chosenProfile === 'top1000' || chosenProfile === 'advanced';
    if ((externalOnly || options.ips.length > 1) && chosenEngine === 'netprobe') {
      chosenEngine = 'nmap';
      deepEngine = 'nmap';
    }
    starting = options.busyKey;
    try {
      const res = await api<{ id: string }>('/api/m/netvapt/runs', {
        method: 'POST',
        body: {
          cidr: options.ips.join(','),
          iface: run.iface,
          routed: Boolean(run.routed),
          engine: chosenEngine,
          profile: chosenProfile,
          service_detection: true,
          engagement_id: options.engagementId || run.engagement_id || '',
        },
      });
      window.location.hash = `#/m/netvapt/${res.id}`;
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
      starting = '';
    }
  }

  async function scanSelected(): Promise<void> {
    await startDeep({ ips: selectedIps, busyKey: 'deep' });
  }

  async function advancedRecon(): Promise<void> {
    if (!run || starting) return;
    const ips = selectedIps.length ? selectedIps : inScopeHosts.map((host) => host.ip);
    if (!ips.length) {
      showToast('Select at least one in-scope host.', 'error');
      return;
    }
    let engagementId = run.engagement_id || '';
    if (!engagementId) {
      starting = 'advanced-create';
      try {
        const created = await api<{ id: string }>('/api/m/netvapt/engagements', {
          method: 'POST',
          body: {
            run_id: id,
            name: run.cidr || id,
            authorization: LAB_AUTHORIZATION,
          },
        });
        engagementId = created.id;
        run = { ...run, engagement_id: engagementId };
      } catch (err) {
        showToast(err instanceof Error ? err.message : String(err), 'error');
        starting = '';
        return;
      }
    }
    await startDeep({ ips, engine: 'nmap', profile: 'advanced', engagementId, busyKey: 'advanced' });
  }

  async function createEngagement(): Promise<void> {
    if (!run || creatingEngagement) return;
    creatingEngagement = true;
    try {
      const res = await api<{ id: string }>('/api/m/netvapt/engagements', {
        method: 'POST',
        body: {
          run_id: id,
          name: run.cidr || id,
          authorization: LAB_AUTHORIZATION,
        },
      });
      window.location.hash = `#/m/netvapt/engagements/${res.id}`;
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      creatingEngagement = false;
    }
  }

  async function scanAgain(): Promise<void> {
    if (!run || starting) return;
    const targetsList = againCidr.split(/[\s,;]+/).map((item) => item.trim()).filter(Boolean);
    if (!targetsList.length) {
      showToast('Enter at least one network or IP address.', 'error');
      return;
    }
    if (targetsList.length > 1 && againEngine === 'netprobe') {
      showToast('Multiple targets need nmap, RustScan or Naabu — switch the engine.', 'error');
      return;
    }
    let chosenEngine = againEngine;
    if (profileIsExternalOnly(againProfile, profiles) && chosenEngine === 'netprobe') {
      chosenEngine = 'nmap';
      againEngine = 'nmap';
    }
    starting = 'again';
    try {
      const res = await api<{ id: string }>('/api/m/netvapt/runs', {
        method: 'POST',
        body: {
          cidr: targetsList.join(','),
          iface: run.iface,
          routed: Boolean(run.routed),
          engine: chosenEngine,
          profile: againProfile,
        },
      });
      window.location.hash = `#/m/netvapt/${res.id}`;
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
      starting = '';
    }
  }

  function portLabel(host: NetHost): string {
    const ports = arr(host.ports)
      .map((port) => `${port.port}/${port.state ?? ''}${port.service ? ` · ${port.service}` : ''}${port.product ? ` · ${port.product}` : ''}${port.version ? ` ${port.version}` : ''}${port.tls_subject || port.tls_issuer ? ' · TLS' : ''}`)
      .join(', ');
    return ports || '—';
  }

  function portsTitle(host: NetHost): string {
    return arr(host.ports)
      .map((port) =>
        [
          port.port,
          port.state,
          port.service,
          port.product,
          port.version,
          port.extrainfo,
          arr(port.cpe).join(', '),
          port.tunnel,
          port.method,
          port.tls_subject,
          port.tls_issuer,
          port.tls_not_after,
        ]
          .filter(Boolean)
          .join(' '),
      )
      .join('\n');
  }

  onMount(() => {
    void load();
  });

  onDestroy(() => {
    if (pollTimer) window.clearTimeout(pollTimer);
  });

  $effect(() => {
    if (mountedForId && mountedForId !== id) {
      run = null;
      hosts = [];
      loading = true;
      error = '';
      selectedHosts = new Set();
      void load();
    }
  });
</script>

{#snippet statusBadge(status: string | undefined)}
  {@const badge = netStatusBadge(status)}
  <span class="badge {badge.className}">{badge.label}</span>
{/snippet}

{#if loading && !run}
  <section class="netvapt" id="netvapt-run"><p class="muted">Loading run…</p></section>
{:else if error && !run}
  <section class="netvapt">
    <p class="empty">{error}</p>
    <a class="btn ghost" href="#/m/netvapt">All runs</a>
  </section>
{:else if run}
  <section class="netvapt" id="netvapt-run">
    <p><a class="btn secondary" href="#/m/netvapt">← Discovery runs</a></p>
    <header class="netvapt-head">
      <div class="netvapt-title">
        <h1 title={targets.items.join(', ')}>{targets.label || id}</h1>
        {#if targets.count > 1}<span class="badge count">{targets.count} targets</span>{/if}
        {@render statusBadge(run.status)}
        {#if run.engine && run.engine !== 'netprobe'}<span class="badge">{run.engine}</span>{/if}
        {#if run.profile && run.profile !== 'probe'}<span class="badge">{run.profile}</span>{/if}
        {#if run.routed}<span class="badge">routed</span>{/if}
      </div>
      <p class="muted">
        {run.iface || ''} · {deviceSummary} · {inScope} in scope{#if excluded}, {excluded} excluded{/if}{#if risky} · {risky} high-signal service(s){/if} ·
        {#if !(run.engine && run.engine !== 'netprobe')}{run.packets_sent || 0} packets · {/if}{netRunTook(run)}{run.duration_ms && run.duration_ms > 0 ? ' probe time' : ''}{#if run.created_at} · started {fmtTime(run.created_at)}{/if}
      </p>
      {#if targets.count > 2}
        <details class="collapsible"><summary>Targets ({targets.count})</summary><p class="mono">{targets.items.join(', ')}</p></details>
      {/if}
      {#if run.error}<p class="netvapt-error">{run.error}</p>{/if}
      {#if emptyExternal}
        <p class="vapt-warn">{run.engine} exited cleanly but found no hosts on {run.cidr}. A reachable network with every probed port closed looks the same as an unreachable one; confirm this is the current network, then edit the target below and scan again.</p>
      {/if}
    </header>

    {#if routeNote}
      <p class="muted">Routed mode probes through the gateway: MAC and vendor come from the host's ARP cache, names from NBNS and the Windows resolver. Passive ARP and broadcast-only mDNS remain on-link only.</p>
    {/if}

    {#if hosts.length && terminal}
      <div class="net-select-bar" id="net-select-bar">
        <span class="muted" id="net-select-count">{selectedIps.length} selected</span>
        <span class="muted">{inScope} in scope · {excluded} excluded{#if risky} · {risky} signal(s){/if}</span>
        <button type="button" class="btn secondary small" id="net-select-inscope" onclick={() => toggleAllInScope(true)}>Select in-scope</button>
        <button type="button" class="btn secondary small" id="net-exclude-selected" disabled={!selectedIps.length || starting !== ''} onclick={() => void excludeSelected()}>{starting === 'exclude' ? 'Excluding…' : 'Exclude selected'}</button>
        <select id="net-deep-engine" title="Engine for the deep scan of the selected hosts." bind:value={deepEngine}>
          <option value="netprobe">Built-in</option>
          <option value="nmap">nmap</option>
          <option value="rustscan">RustScan</option>
          <option value="naabu">Naabu</option>
        </select>
        <select id="net-deep-profile" title="Port profile for the deep scan." bind:value={deepProfile}>
          {#each (profiles.length ? profiles : [{ id: 'probe', name: 'Probe · service ports' }]) as item (item.id)}
            <option value={item.id} title={item.description || ''}>{item.name || item.id}</option>
          {/each}
        </select>
        <button type="button" class="btn" id="net-deep-scan" disabled={!selectedIps.length || starting !== ''} onclick={() => void scanSelected()}>{starting === 'deep' ? 'Starting…' : selectedIps.length ? `Scan selected (${selectedIps.length})` : 'Scan selected'}</button>
        <button type="button" class="btn" id="net-advanced" disabled={!inScope || starting !== ''} title="Advanced recon on the checked hosts, or on every in-scope host when nothing is checked: top-1000 TCP + full service/version detection. This is the information-gathering pass." onclick={() => void advancedRecon()}>{starting === 'advanced' || starting === 'advanced-create' ? 'Starting…' : 'Advanced recon'}</button>
      </div>
    {/if}

    {#if hosts.length}
      <table class="table netvapt-table">
        <thead>
          <tr>
            <th class="net-select-col"><input type="checkbox" id="net-select-all" aria-label="Select all in-scope hosts" checked={allInScopeSelected} onchange={(event) => toggleAllInScope((event.currentTarget as HTMLInputElement).checked)} /></th>
            <th class="net-scope-col">In scope</th>
            <th>Address</th><th>MAC</th><th>Vendor</th><th>Names</th><th>OS hint</th><th>Ports / services</th><th>Evidence</th>
          </tr>
        </thead>
        <tbody>
          {#each hosts as host (host.ip)}
            {@const risks = netRisks(host)}
            <tr class:excluded={host.excluded}>
              <td class="net-select-col"><input type="checkbox" class="net-host-check" value={host.ip} checked={selectedHosts.has(host.ip)} disabled={host.excluded} aria-label="Select {host.ip}" onchange={(event) => toggleHost(host.ip, (event.currentTarget as HTMLInputElement).checked)} /></td>
              <td class="net-scope-col">
                <input
                  type="checkbox"
                  class="net-host-scope"
                  data-ip={host.ip}
                  checked={!host.excluded}
                  aria-label="In scope: {host.ip}"
                  title="In scope — uncheck to exclude this device from the assessment"
                  onchange={(event) => void setExcluded(host.ip, !(event.currentTarget as HTMLInputElement).checked, event.currentTarget as HTMLInputElement)}
                />
              </td>
              <td class="mono">{host.ip}</td>
              <td class="mono">{host.mac || '—'}</td>
              <td>{host.vendor || '—'}</td>
              <td>{arr(host.hostnames).join(', ') || '—'}</td>
              <td>{host.os_hint || '—'}</td>
              <td title={portsTitle(host)}>
                {portLabel(host)}
                {#if risks.length}<div class="net-risks">{#each risks as [label, level] (label)}<span class="badge {level}">{label}</span>{/each}</div>{/if}
              </td>
              <td class="muted">{arr(host.sources).join(', ')}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    {:else}
      <p class="muted">No devices recorded{run.status === 'running' ? ' yet — the run is still listening.' : '.'}</p>
    {/if}

    <p>
      {#if isActive(run.status)}
        <button type="button" class="btn danger" id="net-stop" disabled={stopping} onclick={() => void stopRun()}>{stopping ? 'Stopping…' : 'Stop'}</button>{' '}
      {:else}
        <input id="net-again-cidr" type="text" bind:value={againCidr} aria-label="Network(s) for the re-run" title="Network(s) for the re-run — edit when the old target is no longer the current network." autocomplete="off" spellcheck="false" style="max-width:18rem" />
        <select id="net-again-engine" title="Engine for the re-run. It starts on the engine this run used; change it to try another scanner." style="max-width:12rem" bind:value={againEngine}>
          <option value="netprobe">Built-in (netprobe)</option>
          <option value="nmap">nmap</option>
          <option value="rustscan">RustScan</option>
          <option value="naabu">Naabu</option>
        </select>
        <select id="net-again-profile" title="Profile for the re-run: the port strategy, from the server's catalog." style="max-width:16rem" bind:value={againProfile}>
          {#each (profiles.length ? profiles : [{ id: 'probe', name: 'Probe · service ports' }]) as item (item.id)}
            <option value={item.id} title={item.description || ''}>{item.name || item.id}</option>
          {/each}
        </select>
        <button type="button" class="btn" id="net-again" disabled={starting !== ''} onclick={() => void scanAgain()}>{starting === 'again' ? 'Starting…' : 'Scan again'}</button>{' '}
      {/if}

      {#if run.engagement_id}
        <a class="btn secondary" href="#/m/netvapt/engagements/{run.engagement_id}">VAPT engagement</a>{' '}
      {:else if hosts.length && terminal}
        <button type="button" class="btn" id="net-engagement" disabled={creatingEngagement} onclick={() => void createEngagement()}>{creatingEngagement ? 'Creating…' : 'Create VAPT engagement'}</button>{' '}
      {/if}
      <a class="btn ghost" href="#/m/netvapt">All runs</a>
    </p>
  </section>
{/if}
