<script lang="ts">
  import { tick } from 'svelte';
  import { api } from '../lib/api';
  import { replaySummary, REPLAY_PROXY_DEFAULT, REPLAY_PROXY_KEY } from '../lib/replay';
  import type { ReplayResponse } from '../lib/scan-types';
  import { showToast } from '../lib/toast';

  export interface ReplayTarget {
    label: string;
    payload: Record<string, unknown>;
  }

  let {
    open = $bindable(false),
    scanId,
    target = null,
  }: {
    open: boolean;
    scanId: string;
    target?: ReplayTarget | null;
  } = $props();

  let proxy = $state(REPLAY_PROXY_DEFAULT);
  let busy = $state(false);
  let input: HTMLInputElement | undefined = $state(undefined);

  $effect(() => {
    if (open) {
      proxy = localStorage.getItem(REPLAY_PROXY_KEY) || REPLAY_PROXY_DEFAULT;
      void tick().then(() => {
        input?.focus();
        input?.select();
      });
    }
  });

  function close(): void {
    open = false;
  }

  function save(): void {
    const value = proxy.trim();
    if (!value) {
      showToast('Proxy URL is required', 'error');
      return;
    }
    localStorage.setItem(REPLAY_PROXY_KEY, value);
    close();
    showToast('Proxy URL saved', 'ok');
  }

  async function run(): Promise<void> {
    const value = proxy.trim();
    if (!value) {
      showToast('Proxy URL is required', 'error');
      return;
    }
    localStorage.setItem(REPLAY_PROXY_KEY, value);
    busy = true;
    try {
      const res = await api<ReplayResponse>(`/api/scans/${encodeURIComponent(scanId)}/replay`, {
        method: 'POST',
        body: target ? { proxy_url: value, ...target.payload } : { proxy_url: value },
      });
      showToast(
        `Replay through local proxy: ${replaySummary(res)}`,
        (res.errors ?? []).length ? 'error' : 'ok',
      );
      close();
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      busy = false;
    }
  }

  function onKeydown(event: KeyboardEvent): void {
    if (event.key === 'Escape') {
      event.stopPropagation();
      close();
    }
  }
</script>

{#if open}
  <div
    class="modal-backdrop"
    onclick={(event) => event.currentTarget === event.target && close()}
    onkeydown={onKeydown}
    tabindex="-1"
    role="presentation"
  >
    <div class="modal" role="dialog" aria-modal="true" aria-labelledby="replay-title">
      <h3 id="replay-title">{target ? 'Replay one request' : 'Proxy replay'}</h3>
      <p class="muted">
        {#if target}
          Sends just the request below through a proxy you control. Only loopback addresses (127.0.0.1 / ::1) are accepted.
        {:else}
          Sends this scan's verified routes and request skeletons through a proxy you control. Only loopback addresses (127.0.0.1 / ::1) are accepted — the scanner does not hand collected requests to a remote collector.
        {/if}
      </p>
      {#if target?.label}<p><code>{target.label}</code></p>{/if}
      <label class="field">Proxy URL
        <input type="text" id="replay-proxy" bind:this={input} bind:value={proxy} spellcheck="false" autocomplete="off" />
      </label>
      <div class="actions" style="margin-top:1rem">
        <button
          type="button"
          class="secondary"
          id="replay-save"
          title="Remember this proxy URL for the row-level Replay buttons, without replaying anything now"
          onclick={save}
        >Save Proxy URL</button>
        <button type="button" class="secondary" id="replay-cancel" onclick={close}>Cancel</button>
        <button type="button" id="replay-run" disabled={busy} onclick={() => void run()}>
          {busy ? 'Replaying…' : target ? 'Replay this request' : 'Replay'}
        </button>
      </div>
    </div>
  </div>
{/if}
