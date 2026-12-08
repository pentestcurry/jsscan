import { fmtNum } from './format';

export function countUpStats(root: HTMLElement | null | undefined): void {
  if (!root) return;
  const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  root.querySelectorAll<HTMLElement>('[data-count]').forEach((el) => {
    const target = Number.parseInt(el.dataset.count ?? '0', 10) || 0;
    if (reduced) {
      el.textContent = fmtNum(target);
      return;
    }
    const started = performance.now();
    const duration = 750;
    const tick = (now: number) => {
      const p = Math.min(1, (now - started) / duration);
      const eased = 1 - Math.pow(1 - p, 3);
      el.textContent = fmtNum(Math.round(target * eased));
      if (p < 1) requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  });
}

export function scheduleInfo(scan: Record<string, unknown> | null | undefined): {
  mins: number;
  paused: boolean;
  webhook: string;
} {
  const opts = scan && typeof scan.options === 'object' && scan.options !== null
    ? (scan.options as Record<string, unknown>)
    : {};
  const mins = Number(opts.schedule_interval_min ?? scan?.schedule_interval_min ?? 0);
  const paused = Boolean(opts.schedule_paused ?? scan?.schedule_paused ?? false);
  const webhook = String(opts.webhook_url ?? '');
  return { mins: Number.isFinite(mins) ? mins : 0, paused, webhook };
}
