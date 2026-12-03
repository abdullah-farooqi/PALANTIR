import { Play, Power, RotateCw } from 'lucide-react';
import { DataTable } from '../../ui/ui';
import { listOf, vmSources } from '../../../lib/metrics';
import { formatBytes, formatNumber } from '../../../lib/format';
import { ActionButton, SourceBadges, StatePill, emptyMsg } from './shared';

const isRunning = (v) => /^(running|active|up)/i.test(String(v.state || v.status || ''));
const pctOf = (used, max) => (used && max ? Math.min(100, (used / max) * 100) : null);

export function Vms({ latest, filter, onActionVm }) {
  const rows = listOf(latest, 'vms', 'vms').map((v) => ({
    ...v,
    stateText: v.state || v.status,
    memPct: pctOf(v.used_memory, v.max_memory),
  }));

  const cols = [
    {
      key: 'name', label: 'Virtual machine',
      render: (r) => (
        <>
          <span className="cell-mono" style={{ fontWeight: 600 }}>{r.name}</span>
          <span className="cell-sub">{[r.vmid && `id ${r.vmid}`, r.uuid && String(r.uuid).slice(0, 8)].filter(Boolean).join(' · ') || '—'}</span>
        </>
      ),
    },
    { key: 'runtime', label: 'Hypervisor', render: (r) => <span className="cell-mono">{r.runtime || '—'}</span> },
    {
      key: 'stateText', label: 'Power',
      render: (r) => (
        <>
          <StatePill state={r.stateText} />
          {r.autostart ? <span className="cell-sub">autostart {String(r.autostart).toLowerCase()}</span> : null}
        </>
      ),
    },
    { key: 'cpu_count', label: 'vCPUs', num: true, render: (r) => <span className="cell-mono">{r.cpu_count ?? '—'}</span> },
    {
      key: 'cpu_pct', label: 'CPU', num: true,
      render: (r) => <span className="cell-mono">{typeof r.cpu_pct === 'number' ? `${formatNumber(r.cpu_pct, 1)}%` : '—'}</span>,
    },
    {
      key: 'used_memory', label: 'Memory', num: true,
      value: (r) => r.used_memory ?? r.rss_bytes,
      render: (r) => {
        const used = r.used_memory ?? r.rss_bytes;
        return (
          <>
            <span className="cell-mono">{used ? formatBytes(used) : '—'}</span>
            <span className="cell-sub">{r.max_memory ? `of ${formatBytes(r.max_memory)}${r.memPct != null ? ` · ${Math.round(r.memPct)}%` : ''}` : 'allocation unknown'}</span>
          </>
        );
      },
    },
    {
      key: 'pid', label: 'Process', num: true,
      render: (r) => <span className="cell-mono">{r.pid ? `pid ${r.pid}` : '—'}</span>,
    },
    {
      key: 'actions', label: 'Actions', search: false,
      render: (r) => (
        <div className="row-actions">
          {r.controllable === false ? (
            <span className="cell-sub">{r.control_reason || 'Read-only'}</span>
          ) : isRunning(r) ? (
            <>
              <ActionButton icon={Power} label="Shut down" tone="danger" onClick={() => onActionVm?.({ action: 'stop', vm: r })} />
              <ActionButton icon={RotateCw} label="Restart" onClick={() => onActionVm?.({ action: 'restart', vm: r })} />
            </>
          ) : (
            <ActionButton icon={Play} label="Start" onClick={() => onActionVm?.({ action: 'start', vm: r })} />
          )}
        </div>
      ),
    },
  ];

  return (
    <>
      <SourceBadges sources={vmSources(latest)} />
      <DataTable
        columns={cols}
        rows={rows}
        rowKey={(r, i) => `${r.name}-${i}`}
        filter={filter}
        empty={emptyMsg(latest, 'vms', 'virtual machines (libvirt / Proxmox not reachable from the collector)')}
      />
    </>
  );
}
