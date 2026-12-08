<script lang="ts">
  import { onMount } from 'svelte';
  import { api } from '../lib/api';
  import { fmtTime, arr } from '../lib/format';
  import {
    ensureProfiles,
    netPackets,
    netRunTook,
    netStatusBadge,
    netTargets,
    profileIsExternalOnly,
  } from '../lib/net-helpers';
  import { LAB_AUTHORIZATION } from '../lib/net-types';
  import type {
    NetEngagementSummary,
    NetInterface,
    NetInterfacesResponse,
    NetProfile,
    NetRunSummary,
  } from '../lib/net-types';
  import { showToast } from '../lib/toast';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';

  interface RunsResponse {
    runs?: NetRunSummary[];
    [key: string]: unknown;
  }

  interface EngagementsResponse {
    engagements?: NetEngagementSummary[];
    [key: string]: unknown;
  }

  interface CreatedRun {
    id: string;
    [key: string]: unknown;
  }

  interface ConfirmOptions {
    title: string;
    detail?: string;
    confirmLabel?: string;
  }

  let interfaces = $state<NetInterface[]>([]);
  let profiles = $state<NetProfile[]>([]);
  let runs = $state<NetRunSummary[]>([]);
  let engagements = $state<NetEngagementSummary[]>([]);
  let loadingRuns = $state(true);
  let loadingEngagements = $state(true);
  let runsError = $state('');
  let engagementsError = $state('');
  let formError = $state('');
  let starting = $state(false);

  let iface = $state('');
  let engine = $state('netprobe');
  let profile = $state('probe');
  let cidr = $state('');
  let passive = $state('30000');
  let routed = $state(false);
  let services = $state(true);
  let suggestedCidrs = $state<string[]>([]);

  let runsLimit = $state(10);
  let runsPage = $state(0);
  let selectedRuns = $state<Set<string>>(new Set());
  let busyRuns = $state<Set<string>>(new Set());
  let deletingSelected = $state(false);
  let confirmOptions: ConfirmOptions | null = $state(null);
  let confirmResolver: ((value: boolean) => void) | null = null;

  const profileOptions = $derived(
    profiles.length
      ? profiles
      : [{ id: 'probe', name: 'Probe · service ports', description: '' }],
  );
  const pageCount = $derived(Math.max(1, Math.ceil(runs.length / Math.max(1, runsLimit))));
  const visibleRuns = $derived(runs.slice(runsPage * runsLimit, runsPage * runsLimit + runsLimit));
  const selectedOnPage = $derived(visibleRuns.filter((run) => selectedRuns.has(run.id)).length);

  function confirm(title: string, detail?: string): Promise<boolean> {
    return new Promise((resolve) => {
      confirmResolver = resolve;
      confirmOptions = { title, detail, confirmLabel: 'Delete' };
    });
  }

  function resolveConfirm(value: boolean): void {
    const resolve = confirmResolver;
    confirmResolver = null;
    resolve?.(value);
  }

  function fillCidrs(name: string): void {
    const entry = interfaces.find((item) => item.name === name);
    suggestedCidrs = arr(entry?.cidrs);
    cidr = suggestedCidrs[0] ?? '';
  }

  async function loadRuns(): Promise<void> {
    try {
      const res = await api<RunsResponse>('/api/m/netvapt/runs?limit=200');
      runs = arr(res.runs);
      runsPage = Math.min(runsPage, Math.max(0, pageCount - 1));
      runsError = '';
    } catch (err) {
      runsError = err instanceof Error ? err.message : String(err);
    } finally {
      loadingRuns = false;
    }
  }

  async function loadEngagements(): Promise<void> {
    try {
      const res = await api<EngagementsResponse>('/api/m/netvapt/engagements');
      engagements = arr(res.engagements);
      engagementsError = '';
    } catch (err) {
      engagementsError = err instanceof Error ? err.message : String(err);
    } finally {
      loadingEngagements = false;
    }
  }

  async function deleteRuns(ids: string[]): Promise<void> {
    const failures: string[] = [];
    for (const runId of ids) {
      const remove = () =>
        api(`/api/m/netvapt/runs/${encodeURIComponent(runId)}`, { method: 'DELETE' });
      let message = '';
      try {
        await remove();
      } catch (err) {
        message = err instanceof Error ? err.message : String(err);
        if (message.includes('still stopping')) {
          await new Promise((resolve) => window.setTimeout(resolve, 800));
          try {
            await remove();
            message = '';
          } catch (retryErr) {
            message = retryErr instanceof Error ? retryErr.message : String(retryErr);
          }
        }
      }
      if (message) failures.push(`${runId.slice(0, 8)}: ${message}`);
    }
    if (failures.length) {
      showToast(`Some runs could not be deleted — ${failures.join('; ')}`, 'error');
    }
    selectedRuns = new Set([...selectedRuns].filter((runId) => !ids.includes(runId)));
    await loadRuns();
  }

  async function stopRun(runId: string): Promise<void> {
    const next = new Set(busyRuns);
    next.add(runId);
    busyRuns = next;
    try {
      await api(`/api/m/netvapt/runs/${encodeURIComponent(runId)}/stop`, { method: 'POST' });
      await loadRuns();
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      const cleared = new Set(busyRuns);
      cleared.delete(runId);
      busyRuns = cleared;
    }
  }

  async function deleteOne(runId: string): Promise<void> {
    if (!(await confirm('Delete this run?', 'Removes the run and every device it recorded. A run still probing is stopped first.'))) return;
    await deleteRuns([runId]);
  }

  async function deleteSelected(): Promise<void> {
    const ids = [...selectedRuns].filter((runId) => runs.some((run) => run.id === runId));
    if (!ids.length || deletingSelected) return;
    if (!(await confirm(`Delete ${ids.length} run(s)?`, 'Removes each run and every device it recorded. Runs still probing are stopped first.'))) return;
    deletingSelected = true;
    try {
      await deleteRuns(ids);
    } finally {
      deletingSelected = false;
    }
  }

  function toggleRun(runId: string, checked: boolean): void {
    const next = new Set(selectedRuns);
    if (checked) next.add(runId);
    else next.delete(runId);
    selectedRuns = next;
  }

  function togglePageSelection(): void {
    const next = new Set(selectedRuns);
    const shouldSelect = selectedOnPage !== visibleRuns.length;
    for (const run of visibleRuns) {
      if (shouldSelect) next.add(run.id);
      else next.delete(run.id);
    }
    selectedRuns = next;
  }

  async function startDiscovery(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    formError = '';
    const targets = cidr.split(/[\s,;]+/).map((item) => item.trim()).filter(Boolean);
    if (!targets.length) {
      formError = 'Enter at least one network or IP address.';
      return;
    }
    if (targets.length > 1 && engine === 'netprobe') {
      formError = 'Multiple targets need nmap, RustScan or Naabu — switch the engine.';
      return;
    }

    let chosenEngine = engine;
    if (profileIsExternalOnly(profile, profiles) && chosenEngine === 'netprobe') {
      chosenEngine = 'nmap';
      engine = 'nmap';
    }

    starting = true;
    try {
      const res = await api<CreatedRun>('/api/m/netvapt/runs', {
        method: 'POST',
        body: {
          cidr,
          iface,
          routed,
          passive_ms: Number(passive) || 30000,
          engine: chosenEngine,
          profile,
          service_detection: services,
        },
      });
      window.location.hash = `#/m/netvapt/${res.id}`;
    } catch (err) {
      formError = err instanceof Error ? err.message : String(err);
    } finally {
      starting = false;
    }
  }

  onMount(() => {
    void (async () => {
      try {
        const [res, loadedProfiles] = await Promise.all([
          api<NetInterfacesResponse>('/api/m/netvapt/interfaces'),
          ensureProfiles(),
        ]);
        interfaces = arr(res.interfaces);
        profiles = loadedProfiles;
        if (res.error) formError = res.error;
        if (interfaces.length) {
          iface = interfaces[0].name;
          fillCidrs(iface);
        }
      } catch (err) {
        formError = err instanceof Error ? err.message : String(err);
      }
      await Promise.all([loadRuns(), loadEngagements()]);
    })();
  });
</script>

{#snippet statusBadge(status: string | undefined)}
  {@const badge = netStatusBadge(status)}
  <span class="badge {badge.className}">{badge.label}</span>
{/snippet}

<section class="netvapt" id="netvapt-view">
  <p><a class="btn secondary" href="#/m/netvapt/engagements">← VAPT Assistant</a></p>
  <header class="netvapt-head">
    <h1>Network discovery</h1>
    <p>Step 1 — identify the devices on the segment. Passive-first: ARP, mDNS, SSDP, NBNS and DHCP traffic already reveal most devices for zero packets, and TCP is probed only on hosts that answered ARP. Then create an engagement and set scope.</p>
  </header>

  <form class="netvapt-form" id="netvapt-form" onsubmit={startDiscovery}>
    <label class="field">Interface
      <select id="netvapt-iface" required bind:value={iface} onchange={(event) => fillCidrs((event.currentTarget as HTMLSelectElement).value)}>
        {#if interfaces.length === 0}
          <option value="">Loading…</option>
        {:else}
          {#each interfaces as item (item.name)}
            <option value={item.name}>{item.name}{item.address ? ` — ${item.address}` : ''}</option>
          {/each}
        {/if}
      </select>
    </label>
    <label class="field" title="Built-in uses the raw-socket helper (passive names, MACs, OS hints). nmap, RustScan and Naabu are external scanners; they report ports only, then the server adds MAC/vendor/names.">Engine
      <select id="netvapt-engine" bind:value={engine}>
        <option value="netprobe">Built-in (netprobe)</option>
        <option value="nmap">nmap</option>
        <option value="rustscan">RustScan</option>
        <option value="naabu">Naabu</option>
      </select>
    </label>
    <label class="field" title="Profiles choose the port strategy. The catalog comes from the server; wide profiles need nmap or RustScan.">Profile
      <select id="netvapt-profile" bind:value={profile}>
        {#each profileOptions as item (item.id)}
          <option value={item.id} title={item.description || ''}>{item.name || item.id}</option>
        {/each}
      </select>
    </label>
    <label class="field">Network(s)
      <input id="netvapt-cidr" list="netvapt-cidrs" placeholder="192.168.29.0/24 or 192.168.29.5,192.168.29.9" required autocomplete="off" spellcheck="false" bind:value={cidr} />
      <datalist id="netvapt-cidrs">
        {#each suggestedCidrs as item (item)}<option value={item}></option>{/each}
      </datalist>
    </label>
    <label class="field">Listen first
      <select id="netvapt-passive" bind:value={passive}>
        <option value="15000">15 s</option>
        <option value="30000">30 s</option>
        <option value="60000">60 s</option>
      </select>
    </label>
    <label class="netvapt-check" title="Use when the target network is behind the default gateway rather than on the interface's own segment. ARP cannot cross a router, so discovery switches to TCP.">
      <input type="checkbox" id="netvapt-routed" bind:checked={routed} />
      <span>Route through the gateway</span>
    </label>
    <label class="netvapt-check" title="After the port scan, run nmap -sV over the open ports to label services and versions. Silently skipped when nmap is not installed.">
      <input type="checkbox" id="netvapt-services" bind:checked={services} />
      <span>Service detection</span>
    </label>
    <button class="btn primary" type="submit" id="netvapt-start" disabled={starting}>{starting ? 'Starting…' : 'Start discovery'}</button>
  </form>
  {#if formError}<p class="netvapt-error" id="netvapt-error">{formError}</p>{/if}

  <h2 class="netvapt-sub">Runs</h2>
  <div id="netvapt-runs">
    {#if loadingRuns}
      <p class="muted">Loading…</p>
    {:else if runsError}
      <p class="empty">{runsError}</p>
    {:else if runs.length === 0}
      <p class="muted">No runs yet. Start one above.</p>
    {:else}
      <div class="actions" id="netvapt-batch" style="margin:0 0 0.6rem;align-items:center">
        <button type="button" class="btn secondary small" id="netvapt-select-all" onclick={togglePageSelection}>Select page</button>
        <button type="button" class="btn danger small" id="netvapt-delete-selected" disabled={selectedRuns.size === 0 || deletingSelected} onclick={() => void deleteSelected()}>{deletingSelected ? 'Deleting…' : 'Delete selected'}</button>
        <span class="muted" id="netvapt-selected-count">{selectedRuns.size ? `${selectedRuns.size} selected` : ''}</span>
        <button type="button" class="btn secondary small" id="netvapt-prev" disabled={runsPage === 0} onclick={() => (runsPage = Math.max(0, runsPage - 1))}>← Prev</button>
        <span class="muted">Page {runsPage + 1} / {pageCount}</span>
        <button type="button" class="btn secondary small" id="netvapt-next" disabled={runsPage >= pageCount - 1} onclick={() => (runsPage = Math.min(pageCount - 1, runsPage + 1))}>Next →</button>
        <label class="muted" style="margin-left:auto">Show
          <select id="netvapt-run-limit" bind:value={runsLimit} onchange={() => (runsPage = 0)}>
            {#each [5, 10, 25, 50] as size (size)}<option value={size}>{size}</option>{/each}
          </select>
          · {runs.length} run(s)
        </label>
      </div>

      <table class="table netvapt-table">
        <thead><tr><th></th><th>Network</th><th>Interface</th><th>Status</th><th>Devices</th><th>Packets</th><th>Took</th><th>Started</th><th></th></tr></thead>
        <tbody>
          {#each visibleRuns as run (run.id)}
            {@const target = netTargets(run.cidr)}
            <tr>
              <td><input type="checkbox" class="net-run-check" checked={selectedRuns.has(run.id)} aria-label="Select run {run.id}" onchange={(event) => toggleRun(run.id, (event.currentTarget as HTMLInputElement).checked)} /></td>
              <td>
                <a href="#/m/netvapt/{run.id}" title={target.items.join(', ')}>{target.label}</a>
                {#if target.count > 1} <span class="badge count" title={target.items.join(', ')}>{target.count} targets</span>{/if}
              </td>
              <td class="mono">{run.iface}</td>
              <td>
                {@render statusBadge(run.status)}
                {#if run.engine && run.engine !== 'netprobe'} <span class="badge">{run.engine}</span>{/if}
                {#if run.profile && run.profile !== 'probe'} <span class="badge">{run.profile}</span>{/if}
                {#if run.routed} <span class="badge">routed</span>{/if}
              </td>
              <td title={target.count > 1 ? `${run.host_count || 0} recorded of ${target.count} explicit targets` : undefined}>
                {run.host_count || 0}{target.count > 1 ? ` / ${target.count}` : ''}
                {#if run.status === 'done' && (run.host_count || 0) === 0 && run.engine && run.engine !== 'netprobe'} <span class="badge warn" title="The engine exited cleanly with zero hosts; check that the target network is current and reachable.">no hosts</span>{/if}
              </td>
              <td title={run.engine && run.engine !== 'netprobe' ? 'External engines do not report packet counts' : undefined}>{netPackets(run)}</td>
              <td class="mono">{netRunTook(run)}</td>
              <td class="muted"><time datetime={run.created_at} title={run.created_at}>{fmtTime(run.created_at)}</time></td>
              <td>
                {#if run.status === 'queued' || run.status === 'running'}
                  <button class="btn ghost small" data-stop={run.id} disabled={busyRuns.has(run.id)} onclick={() => void stopRun(run.id)}>Stop</button>{' '}
                {/if}
                <button class="btn ghost small" data-del={run.id} onclick={() => void deleteOne(run.id)}>Delete</button>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    {/if}
  </div>

  <h2 class="netvapt-sub">VAPT engagements</h2>
  <div id="netvapt-engagements">
    {#if loadingEngagements}
      <p class="muted">Loading…</p>
    {:else if engagementsError}
      <p class="empty">{engagementsError}</p>
    {:else if engagements.length === 0}
      <p class="muted">No engagements yet — open a discovery run and press Create VAPT engagement.</p>
    {:else}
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
    {/if}
  </div>
</section>

<ConfirmDialog bind:options={confirmOptions} {resolveConfirm} />
