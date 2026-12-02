import { formatDateTime } from '../../lib/format';
import Connections from './Connections';

export const COLLECTIONS = [
  { key: 'overview', label: 'Overview' },
  { key: 'http', label: 'HTTP & Files' },
  { key: 'connections', label: 'Connections' },
  { key: 'artifacts', label: 'Artifacts', count: 'artifact_count' },
  { key: 'cve_matches', label: 'CVE matches', count: 'cve_match_count' },
  { key: 'iocs', label: 'IOCs', count: 'ioc_count' },
  { key: 'sessions', label: 'Sessions', count: 'session_count' },
  { key: 'flows', label: 'All flows', count: 'flow_count' },
];
// These tabs load their own data from dedicated endpoints.
export const OWN_DATA_TABS = ['overview', 'http', 'connections'];

export const SELECT_STYLE = {
  minHeight: 32,
  padding: '0 9px',
  border: '1px solid #30363d',
  borderRadius: 4,
  background: '#101215',
  color: '#dce0e4',
  font: "11px 'JetBrains Mono', monospace",
};

export function stamp(value) {
  return value ? formatDateTime(value) : '—';
}

export function defang(value) {
  if (!value) return '';
  return String(value)
    .replace(/\./g, '[.]')
    .replace(/^http:\/\//i, 'hxxp://')
    .replace(/^https:\/\//i, 'hxxps://');
}

export function formatFlags(flags) {
  if (!flags) return '—';
  if (typeof flags === 'string') return flags;
  const active = Object.entries(flags).filter(([, count]) => Boolean(count)).map(([name]) => name);
  return active.length > 0 ? `[${active.join(', ')}]` : '—';
}

export const ARTIFACT_STATUS_COLORS = { carved: '#C6FF00', metadata: '#8B93A0', partial: '#F5A524', truncated: '#F5A524', unavailable: '#FFB4AB' };
