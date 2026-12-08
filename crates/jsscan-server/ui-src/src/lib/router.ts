export function hashParts(hash = window.location.hash): string[] {
  const clean = hash.replace(/^#/, '') || '/';
  const qIndex = clean.indexOf('?');
  const path = qIndex >= 0 ? clean.slice(0, qIndex) : clean;
  return path.split('/').filter(Boolean);
}

export function hashQuery(hash = window.location.hash): URLSearchParams {
  const clean = hash.replace(/^#/, '') || '/';
  const qIndex = clean.indexOf('?');
  return new URLSearchParams(qIndex >= 0 ? clean.slice(qIndex + 1) : '');
}

export function navigate(hash: string): void {
  window.location.hash = hash.startsWith('#') ? hash : `#${hash}`;
}

export type Route =
  | { name: 'tools' }
  | { name: 'launch' }
  | { name: 'history' }
  | { name: 'agent' }
  | { name: 'scan'; id: string }
  | { name: 'urls'; id: string }
  | { name: 'tls'; id: string }
  | { name: 'nuclei'; id: string }
  | { name: 'authdiff'; id: string }
  | { name: 'signals'; id: string }
  | { name: 'diff'; id: string; other: string }
  | { name: 'net-recon' }
  | { name: 'net-engagements' }
  | { name: 'net-engagement'; id: string }
  | { name: 'net-run'; id: string };

export function parseRoute(hash = window.location.hash): Route {
  const parts = hashParts(hash);
  const query = hashQuery(hash);

  if (parts.length === 0) return { name: 'tools' };
  if (parts[0] === 'history') return { name: 'history' };
  if (parts[0] === 'agent') return { name: 'agent' };

  if (parts[0] === 'm' && parts[1] === 'netvapt') {
    if (parts[2] === 'engagements' && parts[3]) return { name: 'net-engagement', id: parts[3] };
    if (parts[2] === 'engagements') return { name: 'net-engagements' };
    if (parts[2]) return { name: 'net-run', id: parts[2] };
    return { name: 'net-recon' };
  }

  if (parts[0] === 'scan') {
    if (!parts[1]) return { name: 'launch' };
    const id = parts[1];
    if (parts[2] === 'urls') return { name: 'urls', id };
    if (parts[2] === 'tls') return { name: 'tls', id };
    if (parts[2] === 'nuclei') return { name: 'nuclei', id };
    if (parts[2] === 'authdiff') return { name: 'authdiff', id };
    if (parts[2] === 'signals') return { name: 'signals', id };
    if (parts[2] === 'diff') return { name: 'diff', id, other: query.get('other') ?? '' };
    return { name: 'scan', id };
  }

  return { name: 'tools' };
}

export function routeTitle(route: Route, brand: string): string {
  const platform = brand || 'Attack Surface Platform';
  switch (route.name) {
    case 'tools':
      return `Tools · ${platform}`;
    case 'history':
      return 'Run History · JS Scanner';
    case 'agent':
      return 'Agent activity · JS Scanner';
    case 'scan':
    case 'urls':
    case 'tls':
    case 'nuclei':
    case 'authdiff':
    case 'signals':
    case 'diff':
      return 'Scan · JS Scanner';
    case 'net-recon':
    case 'net-engagements':
    case 'net-engagement':
    case 'net-run':
      return `VAPT Assistant · ${platform}`;
    default:
      return 'JS Scanner';
  }
}

export function currentModuleId(route: Route): string {
  if (route.name.startsWith('net-')) return 'netvapt';
  if (['launch', 'history', 'agent', 'scan', 'urls', 'tls', 'nuclei', 'authdiff', 'signals', 'diff'].includes(route.name)) {
    return 'jsscan';
  }
  return '';
}
