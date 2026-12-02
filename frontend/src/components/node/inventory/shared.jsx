import { agentStatus } from '../../../lib/metrics';

export function SourceBadges({ sources }) {
  const entries = Object.entries(sources || {});
  if (entries.length === 0) return null;
  return (
    <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 12 }}>
      {entries.map(([name, s]) => {
        const status = (s && s.status) || 'unknown';
        const isAvail = status === 'available';
        const isDim = status === 'not_configured';
        const bg = isAvail ? 'rgba(76, 195, 138, 0.12)' : isDim ? 'rgba(255, 255, 255, 0.05)' : 'rgba(250, 204, 21, 0.12)';
        const border = isAvail ? '#3D444F' : isDim ? '#21262D' : '#8c6d32';
        const color = isAvail ? '#4CC38A' : isDim ? '#8B93A0' : '#F5A524';

        return (
          <span
            key={name}
            title={s && s.reason ? s.reason : status}
            style={{
              background: bg,
              border: `1px solid ${border}`,
              color,
              padding: '2px 8px',
              borderRadius: 5,
              fontSize: 12,
              fontWeight: 600,
              fontFamily: 'JetBrains Mono, monospace',
            }}
          >
            {name}: {status.replace('_', ' ')}{s && s.count !== undefined ? ` (${s.count})` : ''}
          </span>
        );
      })}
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
