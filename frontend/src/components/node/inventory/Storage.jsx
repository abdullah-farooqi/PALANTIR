import { useMemo } from 'react';
import { DataTable, Empty, Meter } from '../../ui/ui';
import { storageSummary } from '../../../lib/metrics';
import { formatBytes, formatPercent, formatCount } from '../../../lib/format';
import { emptyMsg } from './shared';

export function Storage({ latest, filter }) {
  const st = useMemo(() => storageSummary(latest), [latest]);

  const fsCols = [
    {
      key: 'mount',
      label: 'Mount point',
      render: (r) => (
<span className="cell-mono">{r.mount}</span>
      ),
    },
    {
      key: 'device',
      label: 'Device',
      render: (r) => <span className="inv-dim">{r.device}</span>,
    },
    {
      key: 'fs',
      label: 'Filesystem',
      render: (r) => <span className="inv-dim">{r.fs}</span>,
    },
    {
      key: 'total',
      label: 'Total',
      num: true,
      render: (r) => <span style={{ color: '#E8EAED' }}>{formatBytes(r.total)}</span>,
    },
    {
      key: 'used',
      label: 'Used',
      num: true,
      render: (r) => <span style={{ color: '#E8EAED', fontWeight: 600 }}>{formatBytes(r.used)}</span>,
    },
    {
      key: 'free',
      label: 'Free',
      num: true,
      render: (r) => <span className="cell-mono">{formatBytes(r.free)}</span>,
    },
    {
      key: 'pct',
      label: 'Utilization',
      num: true,
      render: (r) => (r.pct === null ? <span className="tone-dim">{r.status}</span> : (
        <span className="row" style={{ gap: 8, justifyContent: 'flex-end' }}>
          <span style={{ width: 90, display: 'inline-flex' }}>
            <Meter pct={r.pct} label={`${r.mount} used`} />
          </span>
          <span className={`cell-mono ${r.pct >= 90 ? 'is-bad' : r.pct >= 75 ? 'is-warn' : ''}`} style={{ minWidth: '3em' }}>
            {formatPercent(r.pct, 0)}{r.pct >= 90 ? ' full' : ''}
          </span>
        </span>
      )),
    },
  ];

  const ioCols = [
    {
      key: 'device',
      label: 'Device',
      render: (r) => (
<span className="cell-mono">{r.device}</span>
      ),
    },
    {
      key: 'read_bytes',
      label: 'Read bytes',
      num: true,
      render: (r) => <span style={{ color: '#E8EAED', fontWeight: 600 }}>{formatBytes(r.read_bytes)}</span>,
    },
    {
      key: 'write_bytes',
      label: 'Written bytes',
      num: true,
      render: (r) => <span className="cell-mono">{formatBytes(r.write_bytes)}</span>,
    },
    {
      key: 'read_count',
      label: 'Total reads',
      num: true,
      render: (r) => <span style={{ color: '#E8EAED' }}>{formatCount(r.read_count)}</span>,
    },
    {
      key: 'write_count',
      label: 'Total writes',
      num: true,
      render: (r) => <span style={{ color: '#E8EAED' }}>{formatCount(r.write_count)}</span>,
    },
  ];

  if (!st.available) return <Empty>{emptyMsg(latest, 'storage', 'storage data')}</Empty>;

  return (
    <>
      <h3 className="inv-heading">Mounted filesystems</h3>
      <DataTable columns={fsCols} rows={st.filesystems} rowKey={(r) => r.mount + r.device} filter={filter} />

      <h3 className="inv-heading">Disk I/O since boot</h3>
      <DataTable columns={ioCols} rows={st.diskIo} rowKey={(r) => r.device} filter={filter} initialSort={{ key: 'device', dir: 'asc' }} empty="The collector reported no disk counters." />

      {st.raid && (
        <div style={{ marginTop: 16 }}>
          <h3 className="inv-heading">Software RAID: {st.raid.detected ? `${(st.raid.arrays || []).length} array(s)` : 'none detected'}</h3>
          {st.raid.detected && <pre className="pre">{st.raid.mdstat_raw}</pre>}
        </div>
      )}
    </>
  );
}
