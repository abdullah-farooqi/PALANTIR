import { useMemo } from 'react';
import { DataTable } from '../../ui/ui';
import { listOf } from '../../../lib/metrics';
import { formatCount } from '../../../lib/format';
import { clickable } from '../../../lib/a11y';
import { emptyMsg, renderStateBadge } from './shared';

export function Sockets({ latest, filter, onPivot }) {
  const rows = listOf(latest, 'connections', 'sockets').map((s) => ({
    ...s,
    local: `${s.local_address}:${s.local_port}`,
    remote: s.remote_address ? `${s.remote_address}:${s.remote_port}` : '*',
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
        <span style={{ color: '#E8EAED', fontWeight: 600, fontSize: 12 }}>
          {r.type}
        </span>
      ),
    },
    {
      key: 'local',
      label: 'Local address',
      render: (r) => (
        <span style={{ color: '#E8EAED', fontFamily: 'JetBrains Mono, monospace', fontSize: 12 }}>
          {r.local}
        </span>
      ),
    },
    {
      key: 'remote',
      label: 'Remote address',
      render: (r) => {
        const isPivotable = r.remote_address && r.remote !== '*' && !r.remote_address.startsWith('127.') && !r.remote_address.startsWith('0.0.0.0');
        return (
          <span
            style={{
              color: r.remote === '*' ? '#8B93A0' : isPivotable ? '#C6FF00' : '#8B93A0',
              fontFamily: 'JetBrains Mono, monospace',
              fontSize: 12,
              cursor: isPivotable ? 'pointer' : 'default',
              textDecoration: isPivotable ? 'underline' : 'none',
              textUnderlineOffset: '3px',
            }}
            {...clickable((e) => {
              if (isPivotable && onPivot) {
                e.stopPropagation();
                onPivot(r.remote_address, 'IPv4');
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
      render: (r) => (
        <span style={{ color: '#8B93A0', fontFamily: 'JetBrains Mono, monospace', fontSize: 12 }}>
          {r.pid ?? '—'}
        </span>
      ),
    },
    {
      key: 'process',
      label: 'Process',
      render: (r) => (
        <span style={{ color: '#4CC38A', fontWeight: 600 }}>
          {r.process || '—'}
        </span>
      ),
    },
  ];

  const truncated = (latest && listOf(latest, 'connections', 'sockets').length >= 5000);

  return (
    <>
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap', marginBottom: 10, fontSize: 12 }}>
        <span style={{ background: '#0D0E10', border: '1px solid #1B1F24', padding: '2px 8px', borderRadius: 5, color: '#8B93A0', fontWeight: 600 }}>
          {formatCount(rows.length)} Sockets{truncated ? ' (max 5000)' : ''}
        </span>
        {by.slice(0, 5).map(([k, v]) => (
          <span key={k} style={{ background: 'rgba(255, 255, 255, 0.03)', border: '1px solid #1B1F24', padding: '2px 8px', borderRadius: 5, color: '#8aa690', fontSize: 12 }}>
            <span style={{ color: '#E8EAED', fontWeight: 600 }}>{k}</span>: {v}
          </span>
        ))}
      </div>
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
