import { agentStatus } from '../../../lib/metrics';

const human = (v) => String(v ?? '').replace(/_/g, ' ');

/** Which collectors fed this list, as one quiet line: "Sources: docker 8 · lxd not configured". */
export function SourceBadges({ sources }) {
  const entries = Object.entries(sources || {});
  if (entries.length === 0) return null;
  return (
    <p className="inv-sources">
      <span>Sources:</span>
      {entries.map(([name, s]) => {
        const status = (s && s.status) || 'unknown';
        return (
          <span key={name} className={`state-pill ${STATE_TONE[status] || 'warn'}`} title={s && s.reason ? s.reason : undefined}>
            <i aria-hidden="true" />
            {name}{status === 'available' ? (s && s.count !== undefined ? ` ${s.count}` : '') : ` ${human(status)}`}
          </span>
        );
      })}
    </p>
  );
}

/** One status vocabulary for every inventory list: dot + words, colour only as a hint. */
export const renderStateBadge = (val) => <StatePill state={val ? human(val) : null} />;

export function emptyMsg(latest, cat, what) {
  const status = agentStatus(latest, cat);
  if (status === 'not_configured') return `No ${what} configured or detected on this host.`;
  if (status === 'unavailable' || status === 'permission_denied') return `The collector reports ${what} as ${human(status)} on this host.`;
  if (status === 'available') return `No active ${what} found on this host.`;
  if (status === null) return `No ${what} detected on this host.`;
  return `No ${what} reported.`;
}

const STATE_TONE = {
  running: 'ok', up: 'ok', active: 'ok', started: 'ok', available: 'ok', listen: 'ok', established: 'ok',
  exited: 'off', stopped: 'off', 'shut off': 'off', shutoff: 'off', created: 'off', inactive: 'off', not_configured: 'off', 'not configured': 'off',
  paused: 'warn', restarting: 'warn', pending: 'warn', unavailable: 'warn',
  dead: 'bad', failed: 'bad', error: 'bad', crashed: 'bad', permission_denied: 'bad', 'permission denied': 'bad',
};

export function StatePill({ state, detail }) {
  const key = String(state || '').toLowerCase();
  const tone = STATE_TONE[key] || (key.includes('running') ? 'ok' : key.includes('shut') || key.includes('wait') ? 'off' : 'neutral');
  return (
    <span className={`state-pill ${tone}`} title={detail || undefined}>
      <i aria-hidden="true" />
      {state || 'unknown'}
    </span>
  );
}

/** `docker ps` prints "Up 2 hours (healthy)" / "Exited (0) 3 days ago"; split it so uptime and health read separately. */
export function parseContainerStatus(status) {
  const text = String(status || '');
  const health = (text.match(/\((healthy|unhealthy|health: starting)\)/i) || [])[1] || null;
  const since = text.replace(/\((healthy|unhealthy|health: starting)\)/i, '').trim();
  return { since: since || null, health: health ? health.replace('health: ', '') : null };
}

export function splitImage(image) {
  const text = String(image || '');
  if (!text) return { repo: '—', tag: null };
  if (text.startsWith('sha256:')) return { repo: text.slice(0, 19), tag: null };
  const slash = text.lastIndexOf('/');
  const colon = text.indexOf(':', slash + 1);
  if (colon === -1) return { repo: text.split('@')[0], tag: text.includes('@') ? null : 'latest' };
  return { repo: text.slice(0, colon), tag: text.slice(colon + 1).split('@')[0] };
}

/** Same shape as `docker compose ps`: 0.0.0.0:8080->80/tcp, or 5432/tcp when nothing is published. */
export function formatPorts(ports) {
  const seen = new Set();
  const out = [];
  for (const p of ports || []) {
    if (!p || p.private == null) continue;
    const text = p.public != null ? `${p.ip || '0.0.0.0'}:${p.public}->${p.private}/${p.type || 'tcp'}` : `${p.private}/${p.type || 'tcp'}`;
    if (!seen.has(text)) { seen.add(text); out.push(text); }
  }
  return out;
}

export function ActionButton({ icon: Icon, label, onClick, tone = '', disabled }) {
  return (
    <button type="button" className={`row-action ${tone}`} disabled={disabled} title={label} aria-label={label}
      onClick={(event) => { event.stopPropagation(); onClick(); }}>
      <Icon size={14} strokeWidth={1.5} aria-hidden="true" />
      <span>{label}</span>
    </button>
  );
}
