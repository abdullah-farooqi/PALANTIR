import { DataTable } from '../../ui/ui';
import { listOf } from '../../../lib/metrics';
import { emptyMsg, renderStateBadge } from './shared';

export function Services({ latest, filter }) {
  const rows = listOf(latest, 'services', 'services');
  const failed = rows.filter((r) => r.active === 'failed').length;
  const active = rows.filter((r) => r.active === 'active').length;

  const cols = [
    {
      key: 'unit',
      label: 'Unit',
      render: (r) => (
        <span style={{ color: '#FFFFFF', fontWeight: 600, fontFamily: 'JetBrains Mono, monospace' }}>
          {r.unit}
        </span>
      ),
    },
    {
      key: 'active',
      label: 'Active',
      value: (r) => (r.active === 'failed' ? 0 : r.active === 'active' ? 1 : 2),
      render: (r) => renderStateBadge(r.active),
    },
    {
      key: 'sub',
      label: 'Substate',
      render: (r) => renderStateBadge(r.sub),
    },
    {
      key: 'load',
      label: 'Load',
      render: (r) => <span style={{ color: '#B5B5B5', fontSize: 12 }}>{r.load}</span>,
    },
    {
      key: 'description',
      label: 'Description',
      render: (r) => <span style={{ color: '#B5B5B5', fontSize: 12 }}>{r.description || '—'}</span>,
    },
  ];

  return (
    <>
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 10, fontSize: 12 }}>
        <span style={{ background: '#12110D', border: '1px solid #2B2B2B', padding: '2px 8px', borderRadius: 5, color: '#B5B5B5', fontWeight: 600 }}>
          {rows.length} Total Units
        </span>
        <span style={{ background: 'rgba(76, 175, 80, 0.12)', border: '1px solid #4D4D4D', padding: '2px 8px', borderRadius: 5, color: '#4CAF50', fontWeight: 600 }}>
          {active} Active
        </span>
        {failed > 0 ? (
          <span style={{ background: 'rgba(255, 82, 82, 0.15)', border: '1px solid #FF5252', padding: '2px 8px', borderRadius: 5, color: '#FF5252', fontWeight: 600 }}>
            {failed} Failed
          </span>
        ) : (
          <span style={{ background: '#12110D', border: '1px solid #2B2B2B', padding: '2px 8px', borderRadius: 5, color: '#B5B5B5' }}>
            0 Failed
          </span>
        )}
      </div>
      <DataTable
        columns={cols}
        rows={rows}
        rowKey={(r) => r.unit}
        filter={filter}
        initialSort={{ key: 'active', dir: 'asc' }}
        empty={emptyMsg(latest, 'services', 'services (on systemd hosts the collector needs the host D-Bus socket mounted)')}
      />
    </>
  );
}
