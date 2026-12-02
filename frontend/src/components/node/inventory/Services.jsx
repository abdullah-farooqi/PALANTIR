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
        <span style={{ color: '#E8EAED', fontWeight: 600, fontFamily: 'JetBrains Mono, monospace' }}>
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
      render: (r) => <span style={{ color: '#8B93A0', fontSize: 12 }}>{r.load}</span>,
    },
    {
      key: 'description',
      label: 'Description',
      render: (r) => <span style={{ color: '#8B93A0', fontSize: 12 }}>{r.description || '—'}</span>,
    },
  ];

  return (
    <>
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 10, fontSize: 12 }}>
        <span style={{ background: '#0D0E10', border: '1px solid #1B1F24', padding: '2px 8px', borderRadius: 5, color: '#8B93A0', fontWeight: 600 }}>
          {rows.length} Total Units
        </span>
        <span style={{ background: 'rgba(76, 195, 138, 0.12)', border: '1px solid #3D444F', padding: '2px 8px', borderRadius: 5, color: '#4CC38A', fontWeight: 600 }}>
          {active} Active
        </span>
        {failed > 0 ? (
          <span style={{ background: 'rgba(229, 72, 77, 0.15)', border: '1px solid #E5484D', padding: '2px 8px', borderRadius: 5, color: '#E5484D', fontWeight: 600 }}>
            {failed} Failed
          </span>
        ) : (
          <span style={{ background: '#0D0E10', border: '1px solid #1B1F24', padding: '2px 8px', borderRadius: 5, color: '#8B93A0' }}>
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
        empty={emptyMsg(latest, 'services', 'systemd services (the collector needs the host D-Bus socket mounted)')}
      />
    </>
  );
}
