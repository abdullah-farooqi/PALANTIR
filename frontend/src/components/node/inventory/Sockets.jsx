import { useMemo } from 'react';
import { DataTable, ErrorLine } from '../../ui/ui';
import { agentData, listOf, ownerGap } from '../../../lib/metrics';
import { formatCount } from '../../../lib/format';
import { clickable } from '../../../lib/a11y';
import { emptyMsg, renderStateBadge } from './shared';

// Loopback and "any" addresses are this host itself, so there is nothing to look up.
const LOCAL_ONLY = /^(127\.|0\.0\.0\.0$|::1$|::$|::ffff:127\.)/;

// IPv6 needs brackets, or the port reads as part of the address: [2606:4700::1111]:443
const hostPort = (address, port) => (String(address).includes(':') ? `[${address}]:${port}` : `${address}:${port}`);

export function Sockets({ latest, filter, onPivot }) {
  const meta = agentData(latest, 'connections') || {};
  const denied = Number(meta.owner_lookup_denied) || 0;
  const rows = listOf(latest, 'connections', 'sockets').map((s) => ({
    ...s,
    local: hostPort(s.local_address, s.local_port),
    remote: s.remote_address ? hostPort(s.remote_address, s.remote_port) : '*',
  }));

  const by = useMemo(() => {
    const m = {};
    rows.forEach((r) => { m[r.state || r.type] = (m[r.state || r.type] || 0) + 1; });
    return Object.entries(m).sort((a, b) => b[1] - a[1]);
  }, [rows]);

  const cols = [
    {
      key: 'type',
      label: 'Proto',
      render: (r) => (
        <span style={{ color: '#FFFFFF', fontWeight: 600, fontSize: 12 }}>
          {r.type}
        </span>
      ),
    },
    {
      key: 'local',
      label: 'Local address',
      render: (r) => (
        <span style={{ color: '#FFFFFF', fontFamily: 'JetBrains Mono, monospace', fontSize: 12 }}>
          {r.local}
        </span>
      ),
    },
    {
      key: 'remote',
      label: 'Remote address',
      render: (r) => {
        const isPivotable = Boolean(r.remote_address) && !LOCAL_ONLY.test(r.remote_address);
        return (
          <span
            style={{
              color: r.remote === '*' ? '#B5B5B5' : isPivotable ? '#2196F3' : '#B5B5B5',
              fontFamily: 'JetBrains Mono, monospace',
              fontSize: 12,
              cursor: isPivotable ? 'pointer' : 'default',
              textDecoration: isPivotable ? 'underline' : 'none',
              textUnderlineOffset: '3px',
            }}
            {...clickable((e) => {
              if (isPivotable && onPivot) {
                e.stopPropagation();
                onPivot(r.remote_address, r.family === 'ipv6' ? 'IPv6' : 'IPv4');
              }
            })}
            title={isPivotable ? 'Click to correlate in Pivot Forensic Drawer' : undefined}
          >
            {r.remote}
          </span>
        );
      },
    },
    {
      key: 'state',
      label: 'State',
      render: (r) => renderStateBadge(r.state),
    },
    {
      key: 'pid',
      label: 'PID',
      num: true,
      render: (r) => {
        if (r.pid !== null && r.pid !== undefined) {
          return <span style={{ color: '#B5B5B5', fontFamily: 'JetBrains Mono, monospace', fontSize: 12 }}>{r.pid}</span>;
        }
        const gap = ownerGap(r, denied);
        return <span className="tone-dim" style={{ fontSize: 12 }} title={gap.why}>{gap.text}</span>;
      },
    },
    {
      key: 'process',
      label: 'Process',
      render: (r) => (
        <span style={{ color: '#4CAF50', fontWeight: 600 }}>
          {r.process || '—'}
        </span>
      ),
    },
  ];


  return (
    <>
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap', marginBottom: 10, fontSize: 12 }}>
        <span style={{ background: '#12110D', border: '1px solid #2B2B2B', padding: '2px 8px', borderRadius: 5, color: '#B5B5B5', fontWeight: 600 }}>
          {formatCount(rows.length)} Sockets{meta.truncated && Number.isFinite(meta.count) ? ` of ${formatCount(meta.count)} (list truncated)` : ''}
        </span>
        {by.slice(0, 5).map(([k, v]) => (
          <span key={k} style={{ background: 'rgba(255, 255, 255, 0.03)', border: '1px solid #2B2B2B', padding: '2px 8px', borderRadius: 5, color: '#8aa690', fontSize: 12 }}>
            <span style={{ color: '#FFFFFF', fontWeight: 600 }}>{k}</span>: {v}
          </span>
        ))}
      </div>
      {denied > 0 && (
        <ErrorLine warn>
          The collector could not read the open files of {formatCount(denied)} processes, so most sockets show “hidden” instead of their PID and process.
          It needs root on the host: rootless Docker cannot do this. Run the collector with rootful Docker or the native service (scripts/Install-Collector-Service.sh).
        </ErrorLine>
      )}
      <DataTable
        columns={cols}
        rows={rows}
        rowKey={(r, i) => `${r.pid}-${r.local}-${r.remote}-${i}`}
        filter={filter}
        initialSort={{ key: 'state', dir: 'asc' }}
        empty={emptyMsg(latest, 'connections', 'sockets')}
      />
    </>
  );
}
