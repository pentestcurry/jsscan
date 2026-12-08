<script lang="ts">
  import { tick } from 'svelte';
  import { showToast } from '../lib/toast';

  let { open = $bindable(false) }: { open: boolean } = $props();
  let id = $state('my-scanner');
  let name = $state('My Scanner');
  let category = $state('Custom');
  let summary = $state('A new scanner registered beside JS Scanner and the VAPT Assistant.');
  let firstInput: HTMLInputElement | undefined = $state(undefined);

  const normalizedId = $derived(
    id.trim().toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'my-scanner',
  );
  const descriptor = $derived({
    id: normalizedId,
    name: name.trim() || 'My Scanner',
    category: category.trim() || 'Custom',
    summary: summary.trim(),
    home_href: `#/m/${normalizedId}`,
    default: false,
  });
  const descriptorJson = $derived(JSON.stringify(descriptor, null, 2));
  const registrationCode = $derived(
    `Descriptor::new(\n    "${escapeRust(descriptor.id)}",\n    "${escapeRust(descriptor.name)}",\n    "${escapeRust(descriptor.summary)}",\n    "${escapeRust(descriptor.category)}",\n)\n.with_home("#/m/${descriptor.id}")`,
  );

  function escapeRust(value: string): string {
    return value.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
  }

  async function copyText(text: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(text);
      showToast('Copied', 'ok');
    } catch {
      const area = document.createElement('textarea');
      area.value = text;
      area.style.position = 'fixed';
      area.style.opacity = '0';
      document.body.appendChild(area);
      area.select();
      try {
        document.execCommand('copy');
      } catch {
        // The toast below is the only honest signal left.
      }
      area.remove();
      showToast('Copied', 'ok');
    }
  }

  $effect(() => {
    if (open) void tick().then(() => firstInput?.focus());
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
    class="modal-backdrop"
    onclick={(event) => event.currentTarget === event.target && (open = false)}
    onkeydown={onKeydown}
    tabindex="-1"
    role="presentation"
  >
    <div class="modal tool-blueprint" role="dialog" aria-modal="true" aria-label="Add a tool">
      <header class="blueprint-head">
        <span class="blueprint-mark" aria-hidden="true">+</span>
        <div>
          <h3>Add a tool</h3>
          <p>Each tool is a module: its own id, its own <code>/api/m/&lt;id&gt;</code> routes and tables. Draft the descriptor, then register it in code — the dashboard reads the registry from <code>/api/modules</code>.</p>
        </div>
      </header>
      <div class="blueprint-fields">
        <label>Tool id <input type="text" bind:this={firstInput} bind:value={id} spellcheck="false" autocomplete="off" /></label>
        <label>Name <input type="text" bind:value={name} /></label>
        <label>Category <input type="text" bind:value={category} /></label>
        <label>Summary <input type="text" bind:value={summary} /></label>
      </div>
      <div class="blueprint-contract">
        <span class="blueprint-k">Registration contract</span>
        <ul>
          <li>Mount under <code>/api/m/&lt;id&gt;</code>; the root <code>/api/...</code> namespace belongs to the scanner.</li>
          <li>Own your tables; never add columns to <code>scans</code>.</li>
          <li>Register in <code>crates/jsscan-server/src/modules.rs</code>, then rebuild.</li>
        </ul>
      </div>
      <pre class="blueprint-json">{descriptorJson}</pre>
      <div class="actions">
        <button type="button" class="btn ghost" onclick={() => (open = false)}>Close</button>
        <button type="button" class="btn secondary" onclick={() => void copyText(registrationCode)}>Copy registration</button>
        <button type="button" class="btn primary" onclick={() => void copyText(descriptorJson)}>Copy descriptor</button>
      </div>
    </div>
  </div>
{/if}
