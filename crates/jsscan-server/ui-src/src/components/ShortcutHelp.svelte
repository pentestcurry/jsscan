<script lang="ts">
  import { tick } from 'svelte';

  let { open = $bindable(false) }: { open: boolean } = $props();
  let closeButton: HTMLButtonElement | undefined = $state(undefined);

  $effect(() => {
    if (open) {
      void tick().then(() => closeButton?.focus());
    }
  });

  function onKeydown(event: KeyboardEvent): void {
    if (event.key === 'Escape') {
      event.stopPropagation();
      open = false;
    }
  }
</script>

{#if open}
  <div
    class="shortcut-help-overlay"
    role="dialog"
    aria-modal="true"
    aria-labelledby="shortcut-help-title"
    onclick={(event) => event.currentTarget === event.target && (open = false)}
    onkeydown={onKeydown}
    tabindex="-1"
  >
    <div class="shortcut-help">
      <h3 id="shortcut-help-title">Keyboard Shortcuts</h3>
      <table>
        <thead><tr><th>Shortcut</th><th>Action</th></tr></thead>
        <tbody>
          <tr><td><kbd>Ctrl</kbd>+<kbd>K</kbd></td><td>Open command palette</td></tr>
          <tr><td><kbd>T</kbd></td><td>Toggle dark/light theme</td></tr>
          <tr><td><kbd>N</kbd></td><td>New scan (from the launch page)</td></tr>
          <tr><td><kbd>H</kbd></td><td>Go to history</td></tr>
          <tr><td><kbd>/</kbd></td><td>Focus search (on URI page)</td></tr>
          <tr><td><kbd>?</kbd></td><td>Show this help</td></tr>
          <tr><td><kbd>Esc</kbd></td><td>Close dialogs/palette</td></tr>
        </tbody>
      </table>
      <div style="margin-top: 1rem; text-align: right;">
        <button type="button" class="btn secondary" bind:this={closeButton} onclick={() => (open = false)}>Close</button>
      </div>
    </div>
  </div>
{/if}
