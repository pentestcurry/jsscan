<script lang="ts">
  import { tick } from 'svelte';
  import { copyText, curlFor, methodFor, rawHTTP, replayThroughProxy } from '../lib/replay';
  import type { ReplayRequestShape } from '../lib/scan-types';
  import type { ReplayTarget } from './ReplayModal.svelte';

  let {
    scanId,
    request,
    openTarget,
  }: {
    scanId: string;
    request: ReplayRequestShape;
    openTarget: (target: ReplayTarget) => void;
  } = $props();

  let copyButton: HTMLButtonElement | undefined = $state(undefined);
  let replayButton: HTMLButtonElement | undefined = $state(undefined);
  let copiedCurl = $state(false);
  let copiedRaw = $state(false);
  let replaying = $state(false);

  function payload(): Record<string, unknown> {
    return request.skeleton ? { skeletons: [request.skeleton] } : { urls: [request.endpoint ?? ''] };
  }

  async function copyCurl(): Promise<void> {
    await tick();
    await copyText(curlFor(request));
    copiedCurl = true;
    window.setTimeout(() => (copiedCurl = false), 1200);
  }

  async function copyRaw(): Promise<void> {
    await tick();
    await copyText(rawHTTP(request));
    copiedRaw = true;
    window.setTimeout(() => (copiedRaw = false), 1200);
  }

  async function replay(event: MouseEvent): Promise<void> {
    if (event.shiftKey || event.altKey) {
      openTarget({ payload: payload(), label: request.endpoint || request.skeleton || '' });
      return;
    }
    replaying = true;
    try {
      await replayThroughProxy(scanId, payload());
    } finally {
      replaying = false;
    }
  }
</script>

<button type="button" class="secondary copy-curl" bind:this={copyButton} onclick={() => void copyCurl()} title="Copy a ready-to-run curl command">{copiedCurl ? 'Copied' : 'Copy cURL'}</button>
<button type="button" class="secondary copy-raw" onclick={() => void copyRaw()} title="Copy the raw HTTP request">{copiedRaw ? 'Copied' : 'Copy Raw HTTP'}</button>
<button
  type="button"
  class="secondary replay-one"
  bind:this={replayButton}
  disabled={replaying}
  onclick={(event) => void replay(event)}
  title="Send just this {methodFor(request)} request through the proxy saved in the replay dialog (Shift-click to open the dialog aimed at this row only)"
>{replaying ? 'Sending…' : 'Replay ↗'}</button>
