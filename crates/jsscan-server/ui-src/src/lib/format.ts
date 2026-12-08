export function arr<T>(value: T[] | null | undefined): T[] {
  return Array.isArray(value) ? value : [];
}

export function fmtNum(value: unknown): string {
  const n = Number(value);
  return Number.isFinite(n) ? n.toLocaleString('en-US') : String(value ?? '');
}

export function fmtTime(value: unknown): string {
  try {
    const when = new Date(String(value ?? ''));
    if (Number.isNaN(when.getTime())) return String(value ?? '');
    return when
      .toLocaleString(undefined, {
        year: 'numeric',
        month: 'short',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        hour12: true,
        timeZoneName: 'short',
      })
      .replace(/\b(am|pm)\b/i, (part) => part.toUpperCase());
  } catch {
    return String(value ?? '');
  }
}

export function fmtClock(value: unknown): string {
  try {
    return new Date(String(value ?? '')).toLocaleTimeString([], {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: true,
    });
  } catch {
    return String(value ?? '');
  }
}

export function parseJsonObject(text: string): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(text);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

export function parseJsonArray(text: string): unknown[] | null {
  try {
    const parsed: unknown = JSON.parse(text);
    return Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

export const MULTI_LABEL_SUFFIXES = [
  'co.uk', 'gov.uk', 'ac.uk', 'org.uk', 'me.uk', 'co.in', 'co.jp', 'com.au', 'net.au',
  'org.au', 'co.nz', 'co.za', 'com.br', 'com.mx', 'com.ar', 'com.tr', 'co.kr', 'or.kr',
  'co.id', 'com.sg', 'com.hk', 'co.th', 'com.ph', 'com.my',
] as const;

export function looksLikeSubdomain(value: string): boolean {
  const labels = value.trim().toLowerCase().split('.');
  if (labels.length <= 2) return false;
  const suffix = `${labels[labels.length - 2]}.${labels[labels.length - 1]}`;
  if ((MULTI_LABEL_SUFFIXES as readonly string[]).includes(suffix)) return labels.length > 3;
  return true;
}

export function isTerminal(status: unknown): boolean {
  return status === 'done' || status === 'error' || status === 'cancelled' || status === 'stopped';
}

export const ACTIVE_STATUS = new Set(['queued', 'enumerating', 'probing', 'crawling']);

export function progressWidth(status: unknown): number {
  switch (status) {
    case 'queued': return 2;
    case 'enumerating': return 35;
    case 'probing': return 70;
    case 'crawling': return 85;
    case 'stopped':
    case 'cancelled':
    case 'done':
    case 'error': return 100;
    default: return 5;
  }
}

export function progressMode(status: unknown): string {
  return ACTIVE_STATUS.has(String(status)) ? `active ${String(status)}` : '';
}

export function progressAgeMin(scan: { progress_at?: string | null } | null | undefined): number {
  if (!scan?.progress_at) return 0;
  const t = Date.parse(scan.progress_at);
  return Number.isFinite(t) ? (Date.now() - t) / 60000 : 0;
}

export function statusText(scan: {
  status?: string;
  progress?: { stage?: string; pct?: number } | null;
  progress_at?: string | null;
}): string {
  if (scan.status === 'queued') return 'queued';
  if (!ACTIVE_STATUS.has(String(scan.status))) return String(scan.status ?? '');
  const stage = scan.progress?.stage || scan.status || '';
  const base = Number.isFinite(scan.progress?.pct) ? `running · ${stage} ${scan.progress?.pct}%` : `running · ${stage}`;
  const age = progressAgeMin(scan);
  return age >= 3 ? `${base} · no progress ${Math.round(age)}m` : base;
}

export function splitCsv(value: unknown): string[] {
  return String(value ?? '').split(',').map((item) => item.trim()).filter(Boolean);
}
