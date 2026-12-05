import { DataTable } from '../../ui/ui';
import { listOf } from '../../../lib/metrics';
import { emptyMsg, StatePill } from './shared';

export function Services({ latest, filter }) {
  const rows = listOf(latest, 'services', 'services');
  const failed = rows.filter((r) => r.active === 'failed').length;
  const active = rows.filter((r) => r.active === 'active').length;
  // "Load" is almost always "loaded"; show it only when some unit differs.
  const loadVaries = rows.some((r) => r.load && r.load !== 'loaded');

  const cols = [
    { key: 'unit', label: 'Unit', render: (r) => <span className="cell-mono" title={r.unit}>{r.unit}</span> },
    {
      key: 'active',
      label: 'State',
      value: (r) => (r.active === 'failed' ? 0 : r.active === 'active' ? 1 : 2),
      render: (r) => <StatePill state={r.sub && r.sub !== r.active ? `${r.active} · ${r.sub}` : r.active} />,
    },
    ...(loadVaries ? [{ key: 'load', label: 'Load', render: (r) => <span className="cell-sub">{r.load}</span> }] : []),
    { key: 'description', label: 'Description', render: (r) => <span className="inv-dim" title={r.description || ''}>{r.description || '—'}</span> },
  ];

  return (
    <>
      <p className="inv-summary">
        {rows.length} units · {active} active · <span className={failed ? 'is-bad' : ''}>{failed} failed</span>
      </p>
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
