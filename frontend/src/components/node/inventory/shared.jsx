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
