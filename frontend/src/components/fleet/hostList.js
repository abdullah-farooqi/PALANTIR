// Pure helpers for the Hosts screen: one status vocabulary, filtering and sorting.

export const HOST_FILTERS = [
  { key: 'all', label: 'All' },
  { key: 'attention', label: 'Needs attention' },
  { key: 'online', label: 'Online' },
  { key: 'offline', label: 'Offline or stale' },
];

const STATES = {
  reachable: { label: 'Online', tone: 'good' },
  stale: { label: 'Stale', tone: 'warn' },
  unreachable: { label: 'Offline', tone: 'bad' },
};

export function hostState(node) {
  return STATES[node?.reachability] || { label: 'Unknown', tone: 'bad' };
}

const isOnline = (n) => n.reachability === 'reachable';
const alertCount = (n) => Number(n.active_alerts_count || 0);
export const needsAttention = (n) => !isOnline(n) || alertCount(n) > 0;

const MATCHES = {
  all: () => true,
  attention: needsAttention,
  online: isOnline,
  offline: (n) => !isOnline(n),
};

export function hostCounts(nodes) {
  return Object.fromEntries(HOST_FILTERS.map((f) => [f.key, nodes.filter(MATCHES[f.key]).length]));
}

export function visibleHosts(nodes, { query = '', filter = 'all', sort = 'name' } = {}) {
  const q = query.trim().toLowerCase();
  const rows = nodes
    .filter(MATCHES[filter] || MATCHES.all)
    .filter((n) => !q || [n.hostname, n.collector_url, n.os_type].some((v) => v && v.toLowerCase().includes(q)));
  const byName = (a, b) => a.hostname.localeCompare(b.hostname);
  // Offline before stale before online, then most alerts, then name.
  const rank = (n) => ({ unreachable: 0, stale: 1, reachable: 2 }[n.reachability] ?? 0);
  const byAttention = (a, b) => rank(a) - rank(b) || alertCount(b) - alertCount(a) || byName(a, b);
  return rows.sort(sort === 'attention' ? byAttention : byName);
}

/** "http://10.0.0.5:20000/" -> "10.0.0.5" (default collector port hidden). */
export function hostAddress(url) {
  if (!url) return '—';
  const hostPort = url.replace(/^https?:\/\//, '').replace(/\/.*$/, '');
  return hostPort.endsWith(':20000') ? hostPort.slice(0, -6) : hostPort;
}
