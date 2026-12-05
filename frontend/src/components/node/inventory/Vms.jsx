import { useState } from 'react';
import { Play, Power, RotateCw } from 'lucide-react';
import { DataTable } from '../../ui/ui';
import { listOf, vmSources } from '../../../lib/metrics';
import { formatBytes, formatNumber } from '../../../lib/format';
import { ActionButton, SourceBadges, StatePill, emptyMsg } from './shared';

const isRunning = (state) => /^(running|active|up)/i.test(String(state || ''));
const pctOf = (used, max) => (used && max ? Math.min(100, (used / max) * 100) : null);
const FILTERS = [['all', 'All'], ['running', 'Running'], ['stopped', 'Not running']];

export function Vms({ latest, filter, overrideOf, onActionVm }) {
  const [show, setShow] = useState('all');
  const rows = listOf(latest, 'vms', 'vms').map((v) => {
    const changed = overrideOf?.(String(v.runtime?.startsWith('proxmox') && v.vmid != null ? v.vmid : v.name || v.vmid || ''));
    const stateText = changed || v.state || v.status;
    const running = isRunning(stateText);
    return { ...v, stateText, running, memPct: pctOf(v.used_memory, v.max_memory) };
  });
  const running = rows.filter((r) => r.running).length;
  const shown = rows.filter((r) => show === 'all' || (show === 'running' ? r.running : !r.running));

  const cols = [
    {
      key: 'name', label: 'Virtual machine',
      render: (r) => (
        <>
          <span className="cell-mono" style={{ fontWeight: 600 }}>{r.name}</span>
          <span className="cell-sub">{[r.vmid && `id ${r.vmid}`, r.uuid && String(r.uuid).slice(0, 8), r.runtime].filter(Boolean).join(' · ') || '—'}</span>
        </>
      ),
    },
    {
      key: 'stateText', label: 'Power',
      render: (r) => (
        <>
          <StatePill state={r.stateText} />
          {r.autostart ? <span className="cell-sub">starts with the host: {/^(enable|yes|true)/i.test(String(r.autostart)) ? 'yes' : 'no'}</span> : null}
        </>
      ),
    },
    { key: 'cpu_count', label: 'vCPUs', num: true, render: (r) => <span className="cell-mono">{r.cpu_count ?? '—'}</span> },
    {
      key: 'cpu_pct', label: 'CPU', num: true,
      render: (r) => <span className="cell-mono">{r.running && typeof r.cpu_pct === 'number' ? `${formatNumber(r.cpu_pct, 1)}%` : '—'}</span>,
    },
    {
      key: 'used_memory', label: 'Memory', num: true,
      value: (r) => r.used_memory ?? r.rss_bytes,
      render: (r) => {
        const used = r.running ? r.used_memory ?? r.rss_bytes : null;
        return (
          <>
            <span className="cell-mono">{used ? formatBytes(used) : r.max_memory ? `${formatBytes(r.max_memory)} allocated` : '—'}</span>
            {used && r.max_memory ? <span className="cell-sub">of {formatBytes(r.max_memory)}{r.memPct != null ? ` · ${Math.round(r.memPct)}%` : ''}</span> : null}
          </>
        );
      },
    },
    {
      key: 'actions', label: 'Actions', search: false, sortable: false,
      render: (r) => (
        <div className="row-actions">
          {r.controllable === false ? (
            <span className="cell-sub">{r.control_reason || 'Read-only'}</span>
          ) : r.running ? (
            <>
              <ActionButton icon={Power} label="Shut down" tone="danger" onClick={() => onActionVm?.({ action: 'stop', vm: r })} />
              <ActionButton icon={RotateCw} label="Restart" tone="warn" onClick={() => onActionVm?.({ action: 'restart', vm: r })} />
            </>
          ) : (
            <ActionButton icon={Play} label="Start" tone="ok" onClick={() => onActionVm?.({ action: 'start', vm: r })} />
          )}
        </div>
      ),
    },
  ];

  return (
    <>
      <SourceBadges sources={vmSources(latest)} />
      {rows.length > 0 && (
        <div className="inv-tally">
          <span><strong className="ok">{running}</strong> running</span>
          <span><strong>{rows.length - running}</strong> not running</span>
          <div className="ev-subtabs inv-tally-end" role="group" aria-label="Show virtual machines">
            {FILTERS.map(([key, label]) => <button key={key} type="button" className={`chip-btn ${show === key ? 'on' : ''}`} aria-pressed={show === key} onClick={() => setShow(key)}>{label}</button>)}
          </div>
        </div>
      )}
      <DataTable
        columns={cols}
        rows={shown}
        rowKey={(r, i) => `${r.name}-${i}`}
        filter={filter}
        initialSort={{ key: 'stateText', dir: 'desc' }}
        empty={emptyMsg(latest, 'vms', 'virtual machines (libvirt / Proxmox not reachable from the collector)')}
      />
    </>
  );
}
