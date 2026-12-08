import type { JsonValue } from './types';

export interface ApiOptions extends Omit<RequestInit, 'body' | 'headers'> {
  body?: BodyInit | JsonValue | Record<string, unknown> | null;
  headers?: Record<string, string>;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * The dashboard's one HTTP seam. It preserves the legacy contract exactly:
 * JSON request bodies, JSON-or-text responses, and server `{error}` messages
 * surfaced as exceptions for the caller/toast layer to render.
 */
export async function api<T = unknown>(path: string, opts: ApiOptions = {}): Promise<T> {
  const { headers, body, ...rest } = opts;
  const init: RequestInit = {
    ...rest,
    headers: { 'Content-Type': 'application/json', ...(headers ?? {}) },
  };

  if (body !== undefined && body !== null && typeof body !== 'string' && !(body instanceof FormData) && !(body instanceof URLSearchParams) && !(body instanceof Blob)) {
    init.body = JSON.stringify(body);
  } else if (body !== undefined && body !== null) {
    init.body = body as BodyInit;
  }

  const response = await fetch(path, init);
  const text = await response.text();
  let data: unknown = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }

  if (!response.ok) {
    const message =
      isPlainObject(data) && typeof data.error === 'string'
        ? data.error
        : response.statusText || 'request failed';
    throw new Error(message);
  }

  return data as T;
}

export function apiUrl(path: string, params?: Record<string, string | number | boolean | undefined>): string {
  if (!params) return path;
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined) query.set(key, String(value));
  }
  const suffix = query.toString();
  return suffix ? `${path}?${suffix}` : path;
}
