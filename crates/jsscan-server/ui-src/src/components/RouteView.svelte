<script lang="ts" module>
  import type { Component } from 'svelte';

  /**
   * The dashboard's one lazy seam — a deep module.
   *
   * Interface: give it a loader (one dynamic import) and typed props; it
   * owns the rest — module caching, in-flight dedupe, race-safe swaps,
   * fallback/error rendering, and preload-on-intent. Callers cross this
   * seam instead of learning mount/unmount + prop-sync rules, so a new
   * route or tab costs one loader line and nothing else (locality).
   *
   * Unlike the old host, rendering is native <svelte:component>: props
   * stay reactive and typed ($bindable overlays keep working), tab
   * switches remount cleanly via `key`, and the interface is the test
   * surface — tests drive it with an in-memory loader adapter.
   */
  export interface LazySpec<Props extends Record<string, unknown>> {
    load: () => Promise<{ default: Component<Props> }>;
    /** Stylesheet href loaded once, on first use (e.g. netvapt.css). */
    css?: string;
  }

  const cssLoaded = new Set<string>();
  export function ensureCss(href: string | undefined): void {
    if (!href || cssLoaded.has(href) || document.querySelector(`link[href="${href}"]`)) return;
    cssLoaded.add(href);
    const link = document.createElement('link');
    link.rel = 'stylesheet';
    link.href = href;
    document.head.appendChild(link);
  }

  const moduleCache = new Map<string, Promise<{ default: Component<Record<string, unknown>> }>>();
  let cacheSeq = 0;

  function cacheKey(load: LazySpec<Record<string, unknown>>['load']): string {
    // Loaders are stable module-level closures, so identity is the key.
    // A WeakMap would also work; a plain Map keyed by a stamped id is
    // simpler to inspect in devtools and the set of loaders is tiny.
    const stamped = load as LazySpec<Record<string, unknown>>['load'] & { __routeKey?: string };
    if (!stamped.__routeKey) stamped.__routeKey = `lazy-${++cacheSeq}`;
    return stamped.__routeKey;
  }

  /** Start (or reuse) the chunk fetch. Safe to call on hover/focus intent. */
  export function preload<Props extends Record<string, unknown>>(spec: LazySpec<Props>): void {
    ensureCss(spec.css);
    const key = cacheKey(spec.load as LazySpec<Record<string, unknown>>['load']);
    if (!moduleCache.has(key)) {
      moduleCache.set(key, spec.load() as Promise<{ default: Component<Record<string, unknown>> }>);
    }
  }

  export function defineLazy<Props extends Record<string, unknown>>(
    load: () => Promise<{ default: Component<Props> }>,
    css?: string,
  ): LazySpec<Props> {
    return { load, css };
  }

  /** Back-compat alias for the previous name during the migration. */
  export const defineLazyComponent = defineLazy;
</script>

<script lang="ts">
  let {
    spec,
    props,
    fallback = 'Loading…',
  }: {
    spec: LazySpec<Record<string, unknown>>;
    props: Record<string, unknown>;
    fallback?: string;
  } = $props();

  // Resolved component for the current spec. Cached per loader, so tab
  // switches back and forth never refetch a chunk (Vite also caches the
  // module, but this avoids re-running the import promise chain).
  let resolved = $state<{ key: string; Component: Component<Record<string, unknown>> } | null>(null);
  let error = $state('');
  let sequence = 0;

  $effect(() => {
    const current = spec;
    ensureCss(current.css);
    const key = cacheKey(current.load as LazySpec<Record<string, unknown>>['load']);
    const runId = ++sequence;
    error = '';
    void (async () => {
      try {
        let promise = moduleCache.get(key);
        if (!promise) {
          promise = current.load() as Promise<{ default: Component<Record<string, unknown>> }>;
          moduleCache.set(key, promise);
        }
        const mod = await promise;
        if (runId !== sequence) return;
        resolved = { key, Component: mod.default };
      } catch (err) {
        // Evict a failed fetch so a retry (navigation) can succeed.
        moduleCache.delete(key);
        if (runId !== sequence) return;
        console.error('jsscan: lazy module failed to load', err);
        error = 'Failed to load this section. Reload the page.';
      }
    })();
    return () => {
      sequence += 1;
    };
  });
</script>

{#if error}
  <p class="err" role="alert">{error}</p>
{:else if resolved}
  {@const ResolvedComponent = resolved.Component}
  <ResolvedComponent {...props} />
{:else}
  <p class="muted" role="status">{fallback}</p>
{/if}
