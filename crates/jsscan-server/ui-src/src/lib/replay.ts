import { api } from './api';
import { showToast } from './toast';
import type { ReplayRequestShape, ReplayResponse } from './scan-types';

export const REPLAY_PROXY_KEY = 'replayProxyUrl';
export const REPLAY_PROXY_DEFAULT = 'http://127.0.0.1:8081';

function parseShapeInto(shape: string, out: Record<string, unknown>): Record<string, unknown> {
  const body = String(shape || '').slice(1, -1);
  let i = 0;
  while (i < body.length) {
    const start = i;
    while (i < body.length && !':,{'.includes(body[i])) i += 1;
    const key = body.slice(start, i).trim();
    if (!key) {
      i += 1;
      continue;
    }
    if (body[i] === ':') i += 1;
    if (body[i] === '{') {
      let depth = 0;
      const subStart = i;
      while (i < body.length) {
        if (body[i] === '{') depth += 1;
        else if (body[i] === '}') depth -= 1;
        i += 1;
        if (depth === 0) break;
      }
      const sub: Record<string, unknown> = {};
      parseShapeInto(body.slice(subStart, i), sub);
      out[key] = sub;
    } else {
      out[key] = '';
      while (i < body.length && body[i] !== ',') i += 1;
    }
    while (i < body.length && body[i] === ',') i += 1;
  }
  return out;
}

export function shapeStub(shape: unknown): string {
  const s = String(shape ?? '').trim();
  if (!s.startsWith('{')) return '{}';
  try {
    return JSON.stringify(parseShapeInto(s, {}));
  } catch {
    return '{}';
  }
}

export function methodFor(p: ReplayRequestShape): string {
  const raw = String(p.http_method ?? '').trim().toUpperCase();
  if (raw && raw !== '?') return raw;
  return String(p.body_shape ?? '').trim() ? 'POST' : 'GET';
}

function absoluteTarget(p: ReplayRequestShape): string {
  let target = String(p.endpoint ?? '').trim();
  if (target && !/^https?:\/\//i.test(target)) {
    target = `https://${p.host || 'TARGET'}${target.startsWith('/') ? '' : '/'}${target}`;
  }
  if (!target) target = String(p.source_url ?? '') || `https://${p.host || 'TARGET'}/`;
  return target;
}

export function curlFor(p: ReplayRequestShape): string {
  const method = methodFor(p);
  const target = absoluteTarget(p);
  const parts = [
    `curl -X ${method} '${target}'`,
    "-H 'User-Agent: jsscan/1.0 (authorized security assessment)'",
  ];
  if (p.param_type === 'graphql') {
    parts.push("-H 'Content-Type: application/json'", `--data '{"query":"","variables":{}}'`);
  } else if (p.param_type === 'body_json') {
    parts.push("-H 'Content-Type: application/json'", `--data '${shapeStub(p.body_shape)}'`);
  }
  return parts.join(' ');
}

export function rawHTTP(p: ReplayRequestShape): string {
  const method = methodFor(p);
  let target = String(p.endpoint ?? '').trim();
  if (!target) target = String(p.source_url ?? '') || '/';
  let origin = 'TARGET';
  let path = target;
  try {
    const u = new URL(
      /^https?:\/\//i.test(target)
        ? target
        : `https://${p.host || 'TARGET'}${target.startsWith('/') ? '' : '/'}${target}`,
    );
    origin = u.host;
    path = `${u.pathname}${u.search}`;
  } catch {
    // Keep the raw target when it cannot be parsed as a URL.
  }

  const lines = [
    `${method} ${path} HTTP/1.1`,
    `Host: ${origin}`,
    'User-Agent: jsscan/1.0 (authorized security assessment)',
  ];

  if (p.param_type === 'graphql') {
    const gql = '{"query":"","variables":{}}';
    lines.push('Content-Type: application/json', `Content-Length: ${gql.length}`, '', gql);
    return lines.join('\n');
  }

  const bodyJSON = p.param_type === 'body_json' ? shapeStub(p.body_shape) : '';
  if (bodyJSON && method !== 'GET') {
    lines.push('Content-Type: application/json', `Content-Length: ${bodyJSON.length}`, '', bodyJSON);
  }
  return lines.join('\n');
}

export function replaySummary(res: ReplayResponse): string {
  const skipped = res.skipped_reason
    ? `, ${res.skipped_reason}`
    : res.skipped
      ? `, ${res.skipped} row(s) not replayable`
      : '';
  const capped = res.capped ? ' (capped)' : '';
  const errors = (res.errors ?? []).length;
  return `${res.sent ?? 0} sent${skipped}${errors ? `, ${errors} error(s)` : ''}${capped}`;
}

export async function replayThroughProxy(
  scanId: string,
  payload: Record<string, unknown>,
): Promise<ReplayResponse> {
  const proxy = localStorage.getItem(REPLAY_PROXY_KEY) || REPLAY_PROXY_DEFAULT;
  const res = await api<ReplayResponse>(`/api/scans/${encodeURIComponent(scanId)}/replay`, {
    method: 'POST',
    body: { proxy_url: proxy, ...payload },
  });
  showToast(
    `Sent ${replaySummary(res)} to ${proxy}`,
    (res.errors ?? []).length ? 'error' : 'ok',
  );
  return res;
}

export async function copyText(text: string, success = 'Copied'): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    showToast(success, 'ok');
  } catch {
    const area = document.createElement('textarea');
    area.value = text;
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    document.execCommand('copy');
    area.remove();
    showToast(success, 'ok');
  }
}
