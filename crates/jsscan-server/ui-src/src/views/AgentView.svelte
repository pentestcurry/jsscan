<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import { api } from '../lib/api';
  import { fmtClock, fmtTime } from '../lib/format';
  import { showToast } from '../lib/toast';
  import type { AgentEvent, AgentState } from '../lib/types';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';

  interface AgentProvider {
    id: string;
    name?: string;
    local?: boolean;
    note?: string;
    [key: string]: unknown;
  }

  interface AgentModelSelection {
    provider?: string;
    model?: string;
    local?: boolean;
    has_key?: boolean;
    providers?: AgentProvider[];
    [key: string]: unknown;
  }

  interface AgentModelResponse {
    selection?: AgentModelSelection;
    models?: Array<Record<string, unknown>>;
    models_error?: string;
    restarted?: boolean;
    [key: string]: unknown;
  }

  interface ClearResponse {
    deleted?: number;
    [key: string]: unknown;
  }

  const AGENT_GROUPS: Record<string, string> = {
    session: 'session',
    prompt: 'prompt',
    tool_ok: 'tool',
    tool_err: 'tool',
    block: 'block',
    policy: 'policy',
    policy_err: 'policy',
    arm: 'arm',
    scan_start: 'scan',
  };

  const AGENT_GROUP_LABELS: Record<string, string> = {
    all: 'everything',
    session: 'session lifecycle',
    prompt: 'prompts',
    tool: 'tool calls',
    block: 'gate blocks',
    policy: 'policy loads',
    arm: 'scan-start arming',
    scan: 'scan starts',
  };

  let agentState = $state<AgentState | null>(null);
  let events = $state<AgentEvent[]>([]);
  let agentKind = $state('all');
  let paused = $state(false);
  let loaded = $state(false);
  let modelResponse = $state<AgentModelResponse | null>(null);
  let modelProvider = $state('');
  let modelId = $state('');
  let modelKey = $state('');
  let modelOptions = $state<Array<Record<string, unknown>>>([]);
  let modelStatus = $state('');
  let modelStatusClass = $state('muted');
  let clearing = $state(false);
  let chatDraft = $state('');
  let chatBusy = $state(false);
  let chatError = $state('');
  let chatMessages = $state<Array<{ role: 'user' | 'assistant'; text: string }>>([]);
  let arming = $state(false);
  let armMinutes = $state(10);
  let loadingPolicy = $state(false);
  let confirmOptions: { title: string; detail?: string; confirmLabel?: string } | null = $state(null);
  let confirmResolver: ((value: boolean) => void) | null = null;
  let pollTimer: number | undefined;
  let pollInFlight = false;

  const selection = $derived(modelResponse?.selection);
  const providers = $derived(selection?.providers ?? []);
  const selectedProvider = $derived<AgentProvider>(
    providers.find((provider) => provider.id === modelProvider) ?? { id: modelProvider },
  );
  const isLocal = $derived(Boolean(selection?.local));
  const visibleEvents = $derived(
    events
      .filter((event) => agentKind === 'all' || agentGroup(event.kind ?? '') === agentKind)
      .slice(-300)
      .reverse(),
  );
  const hasSession = $derived(Boolean(agentState && (agentState.session_id || agentState.last_seen)));

  function agentGroup(kind: string): string {
    return AGENT_GROUPS[kind] ?? 'other';
  }

  function agentKindLabel(kind: string): string {
    if (kind === 'tool_ok') return 'tool ok';
    if (kind === 'tool_err') return 'tool error';
    if (kind === 'policy_err') return 'policy error';
    return kind;
  }

  function agentAge(seconds: unknown): string {
    const s = Math.max(0, Math.round(Number(seconds) || 0));
    if (s < 60) return `${s}s`;
    if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
    return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
  }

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

  function eventDetail(event: AgentEvent): string {
    try {
      return event.data && Object.keys(event.data).length ? JSON.stringify(event.data) : '';
    } catch {
      return '';
    }
  }

  async function loadModelSelection(): Promise<void> {
    try {
      const res = await api<AgentModelResponse>('/api/agent/model');
      modelResponse = res;
      modelProvider = res.selection?.provider ?? '';
      modelId = res.selection?.model ?? '';
      modelKey = '';
    } catch {
      modelResponse = null;
    }
  }

  async function poll(): Promise<void> {
    if (pollInFlight || paused) return;
    pollInFlight = true;
    try {
      const [nextState, nextEvents] = await Promise.all([
        api<AgentState>('/api/agent/state'),
        api<AgentEvent[]>('/api/agent/events?limit=250'),
      ]);
      agentState = nextState;
      events = Array.isArray(nextEvents) ? nextEvents : [];
      loaded = true;
    } catch {
      // A dashboard restart mid-poll is retried on the next tick.
    } finally {
      pollInFlight = false;
    }
  }

  async function loadModels(provider: string): Promise<void> {
    modelStatus = `asking ${provider} for its models…`;
    modelStatusClass = 'muted';
    try {
      const res = await api<AgentModelResponse>(
        `/api/agent/model?models=1&provider=${encodeURIComponent(provider)}`,
      );
      modelOptions = res.models ?? [];
      if (res.models_error) {
        modelStatus = res.models_error;
        modelStatusClass = 'err';
      } else {
        modelStatus = `${modelOptions.length} model(s) from ${provider}`;
        modelStatusClass = 'muted';
      }
    } catch (err) {
      modelStatus = err instanceof Error ? err.message : String(err);
      modelStatusClass = 'err';
    }
  }

  async function applyModel(): Promise<void> {
    modelStatus = 'applying…';
    modelStatusClass = 'muted';
    try {
      const res = await api<AgentModelResponse>('/api/agent/model', {
        method: 'POST',
        body: {
          provider: modelProvider,
          model: modelId.trim(),
          api_key: modelKey.trim(),
        },
      });
      modelResponse = res;
      modelProvider = res.selection?.provider ?? modelProvider;
      modelId = res.selection?.model ?? modelId.trim();
      modelKey = '';
      modelStatus =
        `now ${res.selection?.provider ?? modelProvider} / ${res.selection?.model ?? modelId}` +
        (res.restarted ? ' — the supervised session was restarted' : ' — the next session will use it');
      modelStatusClass = 'ok';
    } catch (err) {
      modelStatus = err instanceof Error ? err.message : String(err);
      modelStatusClass = 'err';
    }
  }

  async function clearLog(): Promise<void> {
    if (!(await confirm('Clear the agent log?', 'Every recorded prompt, tool call, gate block and policy event is removed. Scans are untouched.'))) return;
    clearing = true;
    try {
      const res = await api<ClearResponse>('/api/agent/events', { method: 'DELETE' });
      events = [];
      showToast(`Cleared ${res.deleted ?? 0} agent event(s)`, 'info');
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      clearing = false;
    }
  }

  function togglePaused(): void {
    paused = !paused;
    if (!paused) void poll();
  }

  interface ChatResponse { reply?: string }
  interface PolicyResponse { ok?: boolean; summary?: string }
  interface ArmResponse { ok?: boolean; summary?: string }

  async function sendChat(): Promise<void> {
    const text = chatDraft.trim();
    if (!text || chatBusy) return;
    chatError = '';
    chatBusy = true;
    chatMessages = [...chatMessages, { role: 'user', text }];
    chatDraft = '';
    try {
      const res = await api<ChatResponse>('/api/agent/chat', {
        method: 'POST',
        body: { message: text, model: selection?.model ?? '' },
      });
      chatMessages = [...chatMessages, { role: 'assistant', text: res.reply ?? '(empty reply)' }];
    } catch (err) {
      chatError = err instanceof Error ? err.message : String(err);
      chatMessages = [...chatMessages, { role: 'assistant', text: `Error: ${chatError}` }];
    } finally {
      chatBusy = false;
      void poll();
    }
  }

  async function loadPolicy(): Promise<void> {
    loadingPolicy = true;
    try {
      const res = await api<PolicyResponse>('/api/agent/policy', { method: 'POST', body: {} });
      showToast(res.summary ?? 'Policy loaded', 'info');
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      loadingPolicy = false;
      void poll();
    }
  }

  async function armWindow(): Promise<void> {
    arming = true;
    try {
      const res = await api<ArmResponse>('/api/agent/arm', {
        method: 'POST',
        body: { minutes: armMinutes },
      });
      showToast(res.summary ?? 'Armed', 'info');
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      arming = false;
      void poll();
    }
  }

  async function disarm(): Promise<void> {
    arming = true;
    try {
      const res = await api<ArmResponse>('/api/agent/arm', {
        method: 'POST',
        body: { minutes: 0 },
      });
      showToast(res.summary ?? 'Disarmed', 'info');
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      arming = false;
      void poll();
    }
  }

  function onChatKeydown(event: KeyboardEvent): void {
    if (event.key === 'Enter' && !event.shiftKey) {
      event.preventDefault();
      void sendChat();
    }
  }

  onMount(() => {
    void loadModelSelection();
    void poll();
    pollTimer = window.setInterval(() => {
      if (!document.hidden) void poll();
    }, 2000);
    document.addEventListener('visibilitychange', onVisibility);
  });

  function onVisibility(): void {
    if (!document.hidden && !paused) void poll();
  }

  onDestroy(() => {
    if (pollTimer) window.clearInterval(pollTimer);
    document.removeEventListener('visibilitychange', onVisibility);
  });
</script>

<section class="panel">
  <h2>Agent activity</h2>

  <div id="agent-state" class="muted">
    {#if !loaded}
      Loading…
    {:else if !hasSession}
      <p class="muted">The agent loop has not reported yet this run. It loads the policy at startup and reports every tool call here — send a message below to start a turn.</p>
    {:else if agentState}
      <div class="agent-state">
        <div class="agent-cell">
          <div class="muted">connection</div>
          <div>
            {#if agentState.connected}
              <span class="live-dot"></span> active · last heartbeat {agentAge(agentState.last_seen_sec_ago)} ago
            {:else}
              <span class="agent-dot"></span> offline · last heartbeat {agentAge(agentState.last_seen_sec_ago)} ago
            {/if}
          </div>
        </div>
        <div class="agent-cell">
          <div class="muted">session</div>
          <div><code>{agentState.session_id || '?'}</code> · {agentState.busy ? 'working…' : 'idle'}</div>
        </div>
        <div class="agent-cell">
          <div class="muted">policy</div>
          <div>
            {#if agentState.policy_loaded}
              <b>{agentState.policy_hash || '?'}</b> · {agentState.policy_domain || '?'}
              <div class="muted">
                {agentState.manual_only ? 'manual only' : 'agent may triage'} ·
                {#if agentState.allow_scan_start}
                  {#if agentState.armed}
                    <span class="ok">scan start armed ~{Math.max(1, Math.ceil((agentState.armed_seconds_left ?? 0) / 60))} min</span>
                  {:else}
                    scan start not armed
                  {/if}
                {:else}
                  scan start not allowed
                {/if}
              </div>
            {:else}
              <span class="warn">no policy loaded</span> — jsscan tools are blocked
            {/if}
          </div>
        </div>
        <div class="agent-cell">
          <div class="muted">scope</div>
          <div>
            {#if agentState.policy_loaded}
              <div>in: {(agentState.scope_in ?? []).join(', ') || '(none)'}</div>
              <div>out: {(agentState.scope_out ?? []).join(', ') || '(none)'}</div>
            {:else}
              <span class="muted">—</span>
            {/if}
          </div>
        </div>
        {#if agentState.cwd}
          <div class="agent-cell"><div class="muted">cwd</div><div><code>{agentState.cwd}</code></div></div>
        {/if}
      </div>
    {/if}
  </div>

  {#if selection}
    <details class="param-section" id="agent-model" style="margin-bottom:12px">
      <summary>
        <strong>Model</strong> <span class="muted">{selection.provider || '—'} · {selection.model || '—'}</span>
        {#if isLocal}<span class="badge sev-low">local</span>{:else}<span class="badge sev-medium">remote</span>{/if}
      </summary>
      <div class="muted" style="margin:.5rem 0">
        {selectedProvider.note || ''}
        {#if !isLocal}<br /><span class="warn">Tool results — including verbatim credentials — go to this provider.</span>{/if}
      </div>
      <div class="actions" style="align-items:flex-end;gap:.6rem;flex-wrap:wrap">
        <label class="muted">provider
          <select id="model-provider" bind:value={modelProvider} onchange={() => void loadModels(modelProvider)}>
            {#each providers as provider (provider.id)}
              <option value={provider.id}>{provider.name || provider.id}{provider.local ? ' — local' : ''}</option>
            {/each}
          </select>
        </label>
        <label class="muted">model
          <input id="model-id" list="model-list" bind:value={modelId} placeholder="model id" style="min-width:18rem" />
          <datalist id="model-list">
            {#each modelOptions as model (String(model.id ?? ''))}
              {@const bits = [
                String(model.id ?? ''),
                model.free ? 'free' : '',
                model.size_mb ? `${Math.round(Number(model.size_mb))} MB` : '',
                typeof model.details === 'string' ? model.details : '',
              ].filter(Boolean).join(' · ')}
              <option value={String(model.id ?? '')}>{bits}</option>
            {/each}
          </datalist>
        </label>
        <label class="muted">api key
          <input id="model-key" type="password" bind:value={modelKey} placeholder={selection.has_key ? 'stored — leave blank to keep' : 'not set'} style="min-width:12rem" />
        </label>
        <button type="button" id="model-apply" onclick={() => void applyModel()}>Apply</button>
        <button type="button" class="secondary" id="model-refresh" onclick={() => void loadModels(modelProvider)}>List models</button>
      </div>
      <div id="model-status" class="muted" style="margin-top:.5rem">
        {#if modelStatus}<span class={modelStatusClass}>{modelStatus}</span>{/if}
      </div>
    </details>
  {/if}

  <div class="agent-chat" id="agent-chat">
    <div class="agent-chat-head">
      <strong>Ask the agent</strong>
      <span class="muted">direct Ollama · the loop records every tool call below</span>
    </div>
    <div class="agent-chat-log" id="agent-chat-log">
      {#if chatMessages.length === 0}
        <p class="muted">Ask it to triage a scan — e.g. “list the scans for example.com and summarise the critical secrets of the latest one”. The policy gate still applies to every tool call.</p>
      {:else}
        {#each chatMessages as message, index (`${index}-${message.role}`)}
          <div class="agent-chat-msg {message.role}">
            <span class="agent-chat-who">{message.role === 'user' ? 'you' : 'agent'}</span>
            <span class="agent-chat-text">{message.text}</span>
          </div>
        {/each}
      {/if}
      {#if chatBusy}<p class="muted">agent is working… (a cold local model can take a minute)</p>{/if}
    </div>
    <form class="agent-chat-form" onsubmit={(event) => { event.preventDefault(); void sendChat(); }}>
      <textarea id="agent-chat-input" rows="2" bind:value={chatDraft} disabled={chatBusy} placeholder="Message the agent… (Enter to send)" onkeydown={onChatKeydown}></textarea>
      <button type="submit" id="agent-chat-send" disabled={chatBusy || !chatDraft.trim()}>{chatBusy ? 'Working…' : 'Send'}</button>
    </form>
    {#if chatError}<p class="err" id="agent-chat-error">{chatError}</p>{/if}
    <div class="agent-chat-controls">
      <button type="button" class="secondary" id="agent-load-policy" disabled={loadingPolicy} onclick={() => void loadPolicy()}>{loadingPolicy ? 'Loading…' : 'Load policy'}</button>
      <label class="muted">arm scan start
        <input id="agent-arm-minutes" type="number" min="1" max="30" bind:value={armMinutes} style="width:4.5rem" />
        min
      </label>
      <button type="button" class="secondary" id="agent-arm" disabled={arming} onclick={() => void armWindow()}>{arming ? 'Arming…' : 'Arm'}</button>
      <button type="button" class="secondary" id="agent-disarm" disabled={arming} onclick={() => void disarm()}>Disarm</button>
      <span class="muted">arming is the operator's hand — the agent can never arm itself</span>
    </div>
  </div>

  <div class="agent-toolbar">
    <button type="button" class="secondary" id="agent-live" onclick={togglePaused}>{paused ? 'Resume live' : 'Pause live'}</button>
    <label class="muted">show
      <select id="agent-kind" bind:value={agentKind}>
        {#each Object.entries(AGENT_GROUP_LABELS) as [value, label] (value)}
          <option {value}>{label}</option>
        {/each}
      </select>
    </label>
    <span class="muted" id="agent-count">{events.length} recent event(s)</span>
    <button type="button" class="danger" id="agent-clear" disabled={clearing} onclick={() => void clearLog()}>{clearing ? 'Clearing…' : 'Clear log'}</button>
  </div>

  <div class="agent-log" id="agent-log">
    {#if !loaded}
      <p class="muted">Loading…</p>
    {:else if visibleEvents.length === 0}
      <p class="muted">{events.length ? 'No events match this filter.' : 'No agent events yet.'}</p>
    {:else}
      {#each visibleEvents as event, index (`${event.id ?? index}-${event.ts ?? ''}`)}
        {@const group = agentGroup(event.kind ?? '')}
        {@const detail = eventDetail(event)}
        <div class="agent-ev">
          <time class="agent-ev-ts" title={fmtTime(event.ts)}>{fmtClock(event.ts)}</time>
          <span class="agent-kind {group}">{agentKindLabel(event.kind ?? '')}</span>
          <span class="agent-ev-msg" title={detail ? detail.slice(0, 400) : undefined}>{event.msg}</span>
        </div>
      {/each}
    {/if}
  </div>
</section>

<ConfirmDialog bind:options={confirmOptions} {resolveConfirm} />
