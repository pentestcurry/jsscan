import { api } from './api';
import { arr, fmtTime } from './format';
import type {
  NetHost,
  NetProfile,
  NetRunSummary,
  ProfilesResponse,
} from './net-types';

let profilesCache: NetProfile[] | null = null;
let profilesPromise: Promise<NetProfile[]> | null = null;

export async function ensureProfiles(): Promise<NetProfile[]> {
  if (profilesCache?.length) return profilesCache;
  if (!profilesPromise) {
    profilesPromise = api<ProfilesResponse>('/api/m/netvapt/profiles')
      .then((res) => {
        profilesCache = arr(res.profiles);
        return profilesCache;
      })
      .catch(() => {
        profilesCache = profilesCache ?? [];
        return profilesCache;
      });
  }
  return profilesPromise;
}

export function profileIsExternalOnly(profileId: string, profiles: NetProfile[]): boolean {
  const meta = profiles.find((entry) => entry.id === profileId);
  return meta ? Boolean(meta.external_only) : profileId === 'full' || profileId === 'top1000';
}

export function netStatusBadge(status: string | undefined): { label: string; className: string } {
  const value = status || 'unknown';
  const tone =
    value === 'done' || value === 'open' || value === 'completed'
      ? 'ok'
      : value === 'running' || value === 'checking' || value === 'live'
        ? 'live'
        : value === 'error' || value === 'failed' || value === 'stopped'
          ? 'bad'
          : value === 'queued' || value === 'proposed'
            ? 'count'
            : 'count';
  return { label: value, className: tone };
}

export function netTargets(cidr: string | undefined): { label: string; items: string[]; count: number } {
  const items = String(cidr ?? '')
    .split(/[\s,;]+/)
    .map((item) => item.trim())
    .filter(Boolean);
  if (!items.length) return { label: cidr ?? '', items, count: 0 };
  if (items.length === 1) return { label: items[0], items, count: 1 };
  return { label: `${items[0]} +${items.length - 1} more`, items, count: items.length };
}

export function netPackets(run: NetRunSummary): string {
  return run.engine && run.engine !== 'netprobe' ? '—' : String(run.packets_sent ?? 0);
}

export function netRunTook(run: NetRunSummary): string {
  const ms = Number(run.duration_ms ?? 0);
  if (!ms) return '—';
  if (ms < 1000) return `${ms}ms`;
  if (ms < 60000) return `${(ms / 1000).toFixed(1)}s`;
  const minutes = Math.floor(ms / 60000);
  const seconds = Math.round((ms % 60000) / 1000);
  return `${minutes}m${seconds.toString().padStart(2, '0')}s`;
}

export function netRisks(host: NetHost): Array<[string, 'bad' | 'warn']> {
  const open = new Set(
    arr(host.ports)
      .filter((port) => port.state === 'open')
      .map((port) => Number(port.port)),
  );
  const risks: Array<[string, 'bad' | 'warn']> = [];
  const add = (label: string, level: 'bad' | 'warn', ports: number[]) => {
    if (ports.some((port) => open.has(port))) risks.push([label, level]);
  };
  add('SMB', 'bad', [445]);
  add('RDP', 'bad', [3389]);
  add('WinRM', 'bad', [5985, 5986]);
  add('Telnet', 'bad', [23]);
  add('FTP', 'warn', [21]);
  add('Database', 'warn', [1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017]);
  add('Printer', 'warn', [631, 9100]);
  add('Admin UI', 'warn', [8080, 8443, 9000, 9090, 10000]);
  add('NFS', 'warn', [2049]);
  add('VNC', 'warn', [5900, 5901]);
  return risks;
}

export { arr, fmtTime };
