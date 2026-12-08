<script lang="ts">
  import { tick } from 'svelte';
  import { api } from '../lib/api';
  import { isTerminal } from '../lib/format';
  import type { ScanSummary } from '../lib/types';

  let { open = $bindable(false) }: { open: boolean } = $props();
  let query = $state('');
  let scans: ScanSummary[] = $state([]);
  type PaletteItem =
    | { kind: 'action'; icon: string; label: string; hint: string; run: () => void }
    | { kind: 'scan'; id: string; domain: string; status: string; name_count?: number; alive_count?: number };

  let items = $state<PaletteItem[]>([]);
  let activeIndex = $state(0);
  let input: HTMLInputElement | undefined = $state(undefined);

  function fuzzyMatch(needle: string, text: string): boolean {
    const q = needle.toLowerCase();
    const t = text.toLowerCase();
    if (!q) return true;
    if (t.includes(q)) return true;
    let i = 0;
    for (const ch of t) {
      if (ch === q[i]) i++;
      if (i >= q.length) return true;
    }
    return false;
  }

  function actions(): PaletteItem[] {
    return [
      {
        kind: 'action' as const,
        icon: '⌗',
        label: 'Open tools',
        hint: 'action',
        run: () => {
          open = false;
          window.location.hash = '#/';
        },
      },
      {
        kind: 'action' as const,
        icon: '＋',
        label: 'New scan',
        hint: 'action',
        run: () => {
          open = false;
          if (window.location.hash !== '#/scan') window.location.hash = '#/scan';
          window.setTimeout(() => document.querySelector<HTMLInputElement>('input[name=domain]')?.focus(), 60);
        },
      },
      {
        kind: 'action' as const,
        icon: '≡',
        label: 'Open history',
        hint: 'action',
        run: () => {
          open = false;
          window.location.hash = '#/history';
        },
      },
    ];
  }

  function renderList(): void {
    const next = actions();
    for (const scan of scans) {
      if (fuzzyMatch(query.trim(), scan.domain)) {
        next.push({
          kind: 'scan',
          id: scan.id,
          domain: scan.domain,
          status: scan.status,
          name_count: scan.name_count,
          alive_count: scan.alive_count,
        });
      }
    }
    items = next;
    activeIndex = 0;
  }

  function activate(index: number): void {
    const item = items[index];
    if (!item) return;
    if (item.kind === 'action') {
      item.run();
      return;
    }
    open = false;
    window.location.hash = `#/scan/${item.id}`;
  }

  function onKeydown(event: KeyboardEvent): void {
    if (event.key === 'ArrowDown' && items.length) {
      event.preventDefault();
      activeIndex = (activeIndex + 1) % items.length;
    } else if (event.key === 'ArrowUp' && items.length) {
      event.preventDefault();
      activeIndex = (activeIndex - 1 + items.length) % items.length;
    } else if (event.key === 'Enter') {
      event.preventDefault();
      activate(activeIndex);
    } else if (event.key === 'Escape') {
      event.preventDefault();
      open = false;
    }
  }

  $effect(() => {
    if (!open) return;
    query = '';
    activeIndex = 0;
    void api<ScanSummary[]>('/api/scans')
      .then((list) => {
        scans = Array.isArray(list) ? list : [];
      })
      .catch(() => {
        scans = [];
      })
      .finally(() => {
        renderList();
        void tick().then(() => input?.focus());
      });
  });
</script>

{#if open}
  <div
    class="palette-overlay"
    role="presentation"
    onclick={(event) => event.currentTarget === event.target && (open = false)}
  >
    <div class="palette" role="dialog" aria-label="Command palette">
      <input
        id="palette-input"
        type="text"
        placeholder="Jump to a scan or action…"
        autocomplete="off"
        spellcheck="false"
        bind:this={input}
        bind:value={query}
        oninput={renderList}
        onkeydown={onKeydown}
      />
      <div class="palette-list" id="palette-list">
        {#if items.length === 0}
          <div class="muted" style="padding:0.6rem 0.8rem">No matches</div>
        {:else}
          {#each items as item, index (index)}
            {#if item.kind === 'action'}
              <button type="button" class="palette-item" class:active={index === activeIndex} onclick={() => activate(index)}>
                <span class="pi-icon">{item.icon}</span><span>{item.label}</span><span class="pi-hint muted">{item.hint}</span>
              </button>
            {:else}
              <button type="button" class="palette-item" class:active={index === activeIndex} onclick={() => activate(index)}>
                <span class="pi-dot {isTerminal(item.status) ? 'done' : 'run'}"></span>
                <span class="pi-domain">{item.domain}</span>
                <span class="pi-hint muted">{item.status} · {item.name_count ?? 0}n {item.alive_count ?? 0}a</span>
              </button>
            {/if}
          {/each}
        {/if}
      </div>
      <div class="palette-foot"><span class="muted"><kbd>↑</kbd> <kbd>↓</kbd> navigate</span><span class="muted"><kbd>Enter</kbd> open</span><span class="muted"><kbd>Esc</kbd> close</span></div>
    </div>
  </div>
{/if}
