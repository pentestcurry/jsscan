import { api } from './api';
import { hashParts } from './router';
import { showToast } from './toast';
import type { ProgressFrame } from './types';

export type SseView = 'hosts' | 'urls' | 'diff';

// Bumped by every watchEvents subscription. A refresh that was awaiting when
// its subscription was replaced must not paint or toast, even if the hash has
// since returned to the same id/view (A→B→A).
let subscriptionGen = 0;

export function sseViewMatches(id: string, view: SseView): boolean {
  const parts = hashParts();
  if (parts[0] !== 'scan' || parts[1] !== id) return false;
  if (view === 'urls') return parts[2] === 'urls';
  if (view === 'diff') return parts[2] === 'diff';
  if (view === 'hosts') return parts.length === 2;
  return false;
}

export interface ScanEventHandlers {
  onProgress?: (event: ProgressFrame) => void;
  onWarning?: (message: string) => void;
  onUpdate: () => Promise<void> | void;
}

export function watchEvents(
  id: string,
  view: SseView,
  handlers: ScanEventHandlers,
): () => void {
  const source = new EventSource(`/api/scans/${encodeURIComponent(id)}/events`);
  const REFRESH_MIN_MS = 4000;

  // Monotonic per-subscription generation. `sseViewMatches` alone is not
  // enough: after the user bounces A→B→A, the hash matches A again, so a
  // still-awaiting refresh from the FIRST A subscription would pass the
  // check and toast a failure that belongs to a discarded view. Only the
  // newest subscription may surface anything.
  const gen = ++subscriptionGen;
  const stillCurrent = () => gen === subscriptionGen && sseViewMatches(id, view);

  let inFlight = false;
  let queued = false;
  let lastRefresh = 0;
  let refreshTimer: number | undefined;
  let closed = false;

  const cancelRefresh = () => {
    if (refreshTimer) window.clearTimeout(refreshTimer);
    refreshTimer = undefined;
  };

  const close = () => {
    if (closed) return;
    closed = true;
    cancelRefresh();
    source.close();
  };

  const runRefresh = async () => {
    if (closed || !stillCurrent()) return;
    if (inFlight) {
      queued = true;
      return;
    }
    inFlight = true;
    try {
      await handlers.onUpdate();
    } catch (err) {
      // A failed scheduled refresh must not surface as an unhandled
      // rejection (callers fire runRefresh via `void`); toast it instead —
      // but only if this subscription is still current at failure time.
      // Re-check the captured id/view here (mirroring the terminal gate
      // below): if the user navigated away while this refresh was
      // awaited, the failure belongs to the old scan and must not toast
      // over the new one. A still-current failure still toasts.
      if (stillCurrent()) toastError(err);
    } finally {
      inFlight = false;
      lastRefresh = Date.now();
      if (queued && !closed) {
        queued = false;
        scheduleRefresh();
      }
    }
  };

  const scheduleRefresh = () => {
    if (closed) return;
    const wait = REFRESH_MIN_MS - (Date.now() - lastRefresh);
    if (wait <= 0) {
      void runRefresh();
      return;
    }
    if (refreshTimer) return;
    refreshTimer = window.setTimeout(() => {
      refreshTimer = undefined;
      void runRefresh();
    }, wait);
  };

  source.onmessage = async (message) => {
    try {
      const event = JSON.parse(message.data) as ProgressFrame & { done?: boolean };
      if (closed || !stillCurrent()) return;

      handlers.onProgress?.(event);

      if (event.stage === 'nuclei' && /not found/i.test(String(event.message ?? ''))) {
        handlers.onWarning?.(String(event.message ?? ''));
      }

      if (event.done) {
        cancelRefresh();
        const wasClosed = closed;
        // Mark closed BEFORE awaiting: this subscription is finished, so
        // its own close() is a no-op. The terminal gate below must
        // therefore judge "superseded" by the captured id/view match,
        // not by `closed` alone — otherwise this subscription would
        // suppress its own current-scan failure forever.
        closed = true;
        source.close();
        if (!wasClosed && stillCurrent()) {
          try {
            await handlers.onUpdate();
          } catch (err) {
            // Gate surfacing on THIS subscription's captured id/view
            // (captured before the await): if the user navigated away
            // while the terminal refresh ran, the failure belongs to
            // the old scan and must not toast over the new one. A
            // still-current failure surfaces via the same toast path
            // as a scheduled refresh — never silently swallowed.
            if (stillCurrent()) toastError(err);
          }
        }
      } else if (event.stage === 'crawling' && String(event.message ?? '').startsWith('JS route candidates:')) {
        if (view !== 'hosts') scheduleRefresh();
      } else if (
        (event.stage === 'nuclei' || event.stage === 'authdiff' || event.stage === 'verifying_secrets') &&
        ((event.pct ?? 0) >= 95 || /(complete|completed|done|finished)/i.test(String(event.message ?? '')))
      ) {
        scheduleRefresh();
      } else if ((event.stage === 'probing' || event.stage === 'crawling') && (event.pct ?? 0) >= 95) {
        scheduleRefresh();
      }
    } catch {
      // A malformed frame must not kill the subscription.
    }
  };

  return close;
}

export function delay(ms: number): Promise<void> {
  return new Promise((resolve) => window.setTimeout(resolve, ms));
}

export async function stopScanAndWait(scanId: string): Promise<number> {
  let status = 'crawling';
  const message = await api<unknown>(`/api/scans/${encodeURIComponent(scanId)}/stop`, {
    method: 'POST',
    body: {},
  }).catch((err) => {
    throw err;
  });

  void message;
  for (let attempt = 0; attempt < 5; attempt++) {
    const next = await api<{ status?: string }>(`/api/scans/${encodeURIComponent(scanId)}`);
    status = next.status ?? status;
    if (status !== 'crawling') break;
    if (attempt < 4) await delay(700);
  }
  return status === 'crawling' ? 1 : 0;
}

export function toastError(err: unknown): void {
  showToast(err instanceof Error ? err.message : String(err), 'error');
}
