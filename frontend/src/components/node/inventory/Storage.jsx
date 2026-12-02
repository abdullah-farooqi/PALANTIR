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
        <span style={{ color: '#4CC38A', fontWeight: 600, fontFamily: 'JetBrains Mono, monospace' }}>
          {r.mount}
        </span>
      ),
    },
    {
      key: 'device',
      label: 'Device',
      render: (r) => <span style={{ color: '#8B93A0', fontSize: 12 }}>{r.device}</span>,
    },
    {
      key: 'fs',
      label: 'Filesystem',
      render: (r) => <span style={{ color: '#8B93A0', fontSize: 12 }}>{r.fs}</span>,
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
      render: (r) => <span style={{ color: '#4CC38A' }}>{formatBytes(r.free)}</span>,
    },
    {
      key: 'pct',
      label: 'Utilization',
      num: true,
      render: (r) => (r.pct === null ? <span className="tone-dim">{r.status}</span> : (
        <span className="row" style={{ gap: 8, justifyContent: 'flex-end' }}>
          <span style={{ width: 90, display: 'inline-flex' }}>
            <Meter pct={r.pct} />
          </span>
          <span style={{ color: r.pct >= 90 ? '#E5484D' : r.pct >= 75 ? '#F5A524' : '#4CC38A', fontWeight: 600, minWidth: '3em' }}>
            {formatPercent(r.pct, 0)}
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
        <span style={{ color: '#E8EAED', fontWeight: 600, fontFamily: 'JetBrains Mono, monospace' }}>
          {r.device}
        </span>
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
      render: (r) => <span style={{ color: '#F5A524', fontWeight: 600 }}>{formatBytes(r.write_bytes)}</span>,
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
      <div style={{ marginBottom: 6, fontSize: 12, fontWeight: 600, color: '#8B93A0', }}>
        Mounted filesystems
      </div>
      <DataTable columns={fsCols} rows={st.filesystems} rowKey={(r) => r.mount + r.device} filter={filter} />

      <div style={{ margin: '18px 0 6px', fontSize: 12, fontWeight: 600, color: '#8B93A0', }}>
        Disk I/O telemetry (cumulative since boot)
      </div>
      <DataTable columns={ioCols} rows={st.diskIo} rowKey={(r) => r.device} filter={filter} initialSort={{ key: 'device', dir: 'asc' }} empty="no disk counters" />

      {st.raid && (
        <div style={{ marginTop: 16 }}>
          <div style={{ marginBottom: 6, fontSize: 12, fontWeight: 600, color: '#8B93A0' }}>
            SOFTWARE RAID: {st.raid.detected ? `${(st.raid.arrays || []).length} array(s) detected` : 'none detected'}
          </div>
          {st.raid.detected && <pre className="pre">{st.raid.mdstat_raw}</pre>}
        </div>
      )}
    </>
  );
}
