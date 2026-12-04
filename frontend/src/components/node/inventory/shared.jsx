import { agentStatus } from '../../../lib/metrics';

// Which runtimes the host has. Those that work are shown as badges; the ones that are simply not installed are one quiet line.
export function SourceBadges({ sources }) {
  const entries = Object.entries(sources || {});
  if (entries.length === 0) return null;
  const notSetUp = entries.filter(([, s]) => (s && s.status) === 'not_configured').map(([name]) => name);
  const shown = entries.filter(([, s]) => (s && s.status) !== 'not_configured');
  return (
    <div className="inv-sources">
      {shown.map(([name, s]) => {
        const status = (s && s.status) || 'unknown';
        const tone = status === 'available' ? 'ok' : 'warn';
        return (
          <span key={name} className={`inv-source ${tone}`} title={s && s.reason ? s.reason : status}>
            <i aria-hidden="true" />{name}: {status === 'available' ? 'working' : status.replace('_', ' ')}{s && s.count !== undefined ? ` (${s.count})` : ''}
          </span>
        );
      })}
      {notSetUp.length > 0 && <span className="inv-source-off" title="These are not installed or not set up on this host.">Not set up: {notSetUp.join(', ')}</span>}
    </div>
  );
}

export const renderStateBadge = (val) => {
  const s = String(val || '').toLowerCase();
  if (['active', 'running', 'listen', 'established', 'up'].includes(s)) {
    return (
      <span
        style={{
          background: 'rgba(76, 195, 138, 0.15)',
          border: '1px solid #3D444F',
          color: '#4CC38A',
          fontWeight: 600,
          padding: '1px 6px',
          borderRadius: 4,
          fontSize: 12,
        }}
      >
        {val}
      </span>
    );
  }
  if (['failed', 'dead', 'error', 'crashed'].includes(s)) {
    return (
      <span
        style={{
          background: 'rgba(229, 72, 77, 0.18)',
          border: '1px solid #E5484D',
          color: '#E5484D',
          fontWeight: 600,
          padding: '1px 6px',
          borderRadius: 4,
          fontSize: 12,
        }}
      >
        {val}
      </span>
    );
  }
  if (['not_ready', 'not ready', 'pending'].includes(s) || String(s).startsWith('not_ready')) {
    return (
      <span
        style={{
          background: 'rgba(245, 158, 11, 0.18)',
          border: '1px solid #f59e0b',
          color: '#F5A524',
          fontWeight: 600,
          padding: '1px 6px',
          borderRadius: 4,
          fontSize: 12,
        }}
      >
        {val}
      </span>
    );
  }
  if (['exited', 'inactive', 'stopped', 'shut off', 'paused'].includes(s)) {
    return (
      <span
        style={{
          background: 'rgba(255, 255, 255, 0.04)',
          border: '1px solid #21262D',
          color: '#8B93A0',
          fontWeight: 600,
          padding: '1px 6px',
          borderRadius: 4,
          fontSize: 12,
        }}
      >
        {val || '—'}
      </span>
    );
  }
  return (
    <span
      style={{
        background: 'rgba(229, 192, 123, 0.12)',
        border: '1px solid #b48e3a',
        color: '#F5A524',
        fontWeight: 600,
        padding: '1px 6px',
        borderRadius: 4,
        fontSize: 12,
      }}
    >
      {val || '—'}
    </span>
  );
};

export function emptyMsg(latest, cat, what) {
  const status = agentStatus(latest, cat);
  if (status === 'not_configured') return `No ${what} configured or detected on this host.`;
  if (status === 'unavailable' || status === 'permission_denied') return `The collector reports ${what} as ${status.replace('_', ' ')} on this host.`;
  if (status === 'available') return `No active ${what} found on this host.`;
  if (status === null) return `No ${what} detected on this host.`;
  return `No ${what} reported.`;
}

const STATE_TONE = { running: 'ok', up: 'ok', active: 'ok', started: 'ok', exited: 'off', stopped: 'off', 'shut off': 'off', shutoff: 'off', created: 'off', paused: 'warn', restarting: 'warn', dead: 'bad', failed: 'bad' };

export function StatePill({ state, detail }) {
  const key = String(state || '').toLowerCase();
  const tone = STATE_TONE[key] || (key.includes('running') ? 'ok' : key.includes('shut') ? 'off' : 'warn');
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
