import { scanRows, type RowKind } from './scan-rows.svelte';
import type { ScanDetail } from './scan-types';

/**
 * Pure scan helpers + back-compat shims over the deep scan-data module
 * (./scan-rows.svelte.ts). Row state, fetching, badges, and refresh
 * policy live there now — behind ScanRows' small interface — so this
 * file keeps only stateless presentation logic (severity chips,
 * enum-dropped note, row types) and thin delegations for older callers.
 */

export type { RowKind, SourceMapRow, ModuleBindingRow } from './scan-rows.svelte';
export { scanRows } from './scan-rows.svelte';

export const SECRET_SEV_DEFAULT = ['critical', 'high', 'medium'] as const;

export function secretSeverityToggle(
  current: string[] | string,
  clicked: string,
): string[] {
  const normalize = (value: string[] | string): string[] => {
    if (Array.isArray(value)) return value.length ? value : ['all'];
    return value ? [value] : ['all'];
  };

  let selected = normalize(current);
  if (clicked === 'reset') return [...SECRET_SEV_DEFAULT];

  const hasAll = selected.includes('all');
  const hasLive = selected.includes('live');
  const hasNoise = selected.includes('noise');
  const chips = selected.filter((item) => item !== 'all' && item !== 'live' && item !== 'noise');

  if (clicked === 'all') return hasAll ? [...SECRET_SEV_DEFAULT] : ['all'];
  if (clicked === 'live') {
    if (hasAll) return ['live', ...chips];
    return hasLive ? chips.length ? chips : [...SECRET_SEV_DEFAULT] : ['live', ...chips];
  }
  if (clicked === 'noise') {
    if (hasAll) return ['noise', ...chips];
    return hasNoise ? chips.length ? chips : [...SECRET_SEV_DEFAULT] : ['noise', ...chips];
  }

  if (hasAll) selected = selected.filter((item) => item !== 'all');
  if (selected.includes(clicked)) {
    selected = selected.filter((item) => item !== clicked);
  } else {
    selected = [...selected, clicked];
  }
  return selected.length ? selected : [...SECRET_SEV_DEFAULT];
}

// ---- back-compat delegations (prefer scanRows.* at new call sites) ----

export function resetRowsCache(scanId: string | null = null): void {
  scanRows.reset(scanId);
}

export function setShowAll(kind: RowKind): void {
  scanRows.expand(kind);
}

export function invalidateSecrets(scanId: string): void {
  scanRows.invalidateSecrets(scanId);
}

export async function ensureRows(
  scanOrId: ScanDetail | string,
  kind: RowKind,
  refresh = false,
): Promise<void> {
  return scanRows.ensure(scanOrId, kind, refresh);
}

export async function loadBadges(scanId: string): Promise<void> {
  return scanRows.loadBadges(scanId);
}

export function enumDroppedNote(dropped: ScanDetail['enum'] extends { dropped?: infer T } ? T : never): string {
  const record = (dropped ?? {}) as { dropped?: number; unverified?: number; families?: Array<Record<string, unknown>> };
  const n = record.dropped ?? 0;
  if (!n) return '';
  let message = `dropped ${n} candidate name(s) that carry a numeric label and do not exist in DNS`;
  const fam = record.families?.[0];
  if (!fam) return message;
  message += ` — the largest family was ${String(fam.template ?? '')} (${String(fam.dropped ?? '')} names)`;
  if (record.unverified) message += `; ${record.unverified} left unverified because the DNS lookup budget ran out`;
  return message;
}
