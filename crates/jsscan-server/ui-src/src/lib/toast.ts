import { writable } from 'svelte/store';

export type ToastType = 'info' | 'ok' | 'error';

export interface Toast {
  id: number;
  message: string;
  type: ToastType;
}

let nextId = 1;
export const toasts = writable<Toast[]>([]);

export function showToast(message: string, type: ToastType = 'info'): void {
  const clean = String(message ?? '');
  if (!clean) return;

  toasts.update((items) => {
    const withoutDuplicate = items.filter((item) => !(item.message === clean && item.type === type));
    const next = [...withoutDuplicate, { id: nextId++, message: clean, type }].slice(-4);
    return next;
  });

  const id = nextId - 1;
  window.setTimeout(() => {
    toasts.update((items) => items.filter((item) => item.id !== id));
  }, 5000);
}

export function dismissToast(id: number): void {
  toasts.update((items) => items.filter((item) => item.id !== id));
}
