<script lang="ts">
  import { tick } from 'svelte';

  interface ConfirmOptions {
    title: string;
    detail?: string;
    confirmLabel?: string;
    cancelLabel?: string;
  }

  let {
    options = $bindable<ConfirmOptions | null>(null),
    resolveConfirm,
  }: {
    options?: ConfirmOptions | null;
    resolveConfirm: (value: boolean) => void;
  } = $props();

  let cancelButton: HTMLButtonElement | undefined = $state(undefined);

  $effect(() => {
    if (options) void tick().then(() => cancelButton?.focus());
  });

  function settle(value: boolean): void {
    const current = options;
    options = null;
    if (current) resolveConfirm(value);
  }

  function onKeydown(event: KeyboardEvent): void {
    if (event.key === 'Escape') {
      event.stopPropagation();
      settle(false);
    }
  }
</script>

{#if options}
  <div
    class="modal-backdrop"
    onclick={(event) => event.currentTarget === event.target && settle(false)}
    onkeydown={onKeydown}
    tabindex="-1"
    role="presentation"
  >
    <div class="modal" role="alertdialog" aria-modal="true" aria-label={options.title}>
      <h3>{options.title}</h3>
      {#if options.detail}<p>{options.detail}</p>{/if}
      <div class="actions" style="justify-content:flex-end">
        <button type="button" class="secondary" bind:this={cancelButton} onclick={() => settle(false)}>
          {options.cancelLabel ?? 'Cancel'}
        </button>
        <button type="button" class="danger" onclick={() => settle(true)}>
          {options.confirmLabel ?? 'Delete'}
        </button>
      </div>
    </div>
  </div>
{/if}
