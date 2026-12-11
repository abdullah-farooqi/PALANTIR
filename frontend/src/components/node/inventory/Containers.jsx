import { useState } from 'react';
import { Play, RotateCw, ScrollText, Square } from 'lucide-react';
import { DataTable } from '../../ui/ui';
import { containerSources, listOf } from '../../../lib/metrics';
import { formatBytes, formatNumber } from '../../../lib/format';
import { containerIo } from '../../../lib/systemDetails';
import { ActionButton, SourceBadges, StatePill, emptyMsg, formatPorts, parseContainerStatus, splitImage } from './shared';

const isRunning = (state) => /^(running|up|active|restarting)/i.test(String(state || ''));
const FILTERS = [['all', 'All'], ['running', 'Running'], ['stopped', 'Stopped']];

export function Containers({ latest, filter, overrideOf, onActionContainer, onViewLogs }) {
  const [show, setShow] = useState('all');
  const rows = listOf(latest, 'containers', 'containers').map((c) => {
    const m = c.metrics || {};
    const id = c.id || c.name;
    const changed = overrideOf?.(id);
    const { since, health } = parseContainerStatus(c.status);
    const stateText = changed || c.phase || c.state || c.status;
    const running = isRunning(stateText);
    return {
      ...c,
      id,
      stateText,
      running,
      since: changed ? (running ? 'Started just now' : 'Stopped just now') : since,
      health: changed ? null : health,
      imageParts: splitImage(c.image || c.containers?.[0]?.image),
      portList: formatPorts(c.ports),
      // A container that has just been stopped is not using anything.
      cpu: running && typeof m.cpu_percent === 'number' ? m.cpu_percent : null,
      mem: running && typeof m.memory_usage_bytes === 'number' ? m.memory_usage_bytes : null,
      memLimit: typeof m.memory_limit_bytes === 'number' ? m.memory_limit_bytes : null,
      io: running ? containerIo(m, c.networks) : containerIo(null, null),
    };
  });
  const running = rows.filter((r) => r.running).length;
  const shown = rows.filter((r) => show === 'all' || (show === 'running' ? r.running : !r.running));

  const cols = [
    {
      key: 'name', label: 'Container',
      render: (r) => (
        <>
          <span className="cell-mono" style={{ fontWeight: 600 }} title={[r.command, r.networks?.length ? `network: ${r.networks.join(', ')}` : ''].filter(Boolean).join('\n')}>{r.namespace ? `${r.namespace}/` : ''}{r.name}</span>
          <span className="cell-sub">{String(r.id).slice(0, 12)}{r.networks?.length ? ` · ${r.networks[0]}` : ''}</span>
        </>
      ),
    },
    {
      key: 'image', label: 'Image', value: (r) => `${r.imageParts.repo}:${r.imageParts.tag || ''}`,
      render: (r) => (
        <>
          <span className="cell-mono clip" title={r.imageParts.repo} style={{ maxWidth: 150 }}>{r.imageParts.repo}</span>
          {r.imageParts.tag && <span className="cell-sub">{r.imageParts.tag}</span>}
        </>
      ),
    },
    {
      key: 'stateText', label: 'State',
      render: (r) => (
        <>
          <StatePill state={r.stateText} />
          <span className="cell-sub">{r.since || '—'}{r.health && <span className={`health ${r.health}`}> · {r.health}</span>}</span>
        </>
      ),
    },
    {
      key: 'portList', label: 'Ports', value: (r) => r.portList.join(' '),
      render: (r) => r.portList.length
        ? <span className="port-list" title={r.portList.join('\n')}>{r.portList.slice(0, 2).map((p) => <span key={p}>{p}</span>)}{r.portList.length > 2 && <span className="cell-sub">+{r.portList.length - 2} more</span>}</span>
        : <span className="cell-sub">none</span>,
    },
    {
      key: 'cpu', label: 'CPU', num: true,
      render: (r) => <span className="cell-mono">{r.cpu === null ? '—' : `${formatNumber(r.cpu, 1)}%`}</span>,
    },
    {
      key: 'mem', label: 'Memory', num: true,
      render: (r) => (
        <>
          <span className="cell-mono">{r.mem === null ? '—' : formatBytes(r.mem)}</span>
          {r.mem !== null && r.memLimit ? <span className="cell-sub">of {formatBytes(r.memLimit)}</span> : null}
        </>
      ),
    },
    { key: 'net', label: 'Network', value: (r) => r.io.net, render: (r) => <span className="cell-mono">{r.io.net}</span> },
    { key: 'disk', label: 'Disk', value: (r) => r.io.disk, render: (r) => <span className="cell-mono">{r.io.disk}</span> },
    { key: 'pids', label: 'Processes', num: true, value: (r) => Number(r.io.pids.replace(/,/g, '')) || 0, render: (r) => <span className="cell-mono">{r.io.pids}</span> },
    {
      key: 'actions', label: 'Actions', search: false, sortable: false,
      render: (r) => (
        <div className="row-actions">
          {/* The host agent controls containers only through the Docker/Podman API. */}
          {r.runtime && r.runtime !== 'docker' ? <span className="cell-sub">—</span> : r.running ? (
            <>
              <ActionButton icon={Square} label="Stop" tone="danger" onClick={() => onActionContainer?.({ action: 'stop', container: r })} />
              <ActionButton icon={RotateCw} label="Restart" tone="warn" onClick={() => onActionContainer?.({ action: 'restart', container: r })} />
            </>
          ) : (
            <ActionButton icon={Play} label="Start" tone="ok" onClick={() => onActionContainer?.({ action: 'start', container: r })} />
          )}
          <ActionButton icon={ScrollText} label="Logs" onClick={() => onViewLogs?.(r)} />
        </div>
      ),
    },
  ];

  return (
    <>
      <SourceBadges sources={containerSources(latest)} />
      {rows.length > 0 && (
        <div className="inv-summary">
          <span><strong className="ok">{running}</strong> running</span>
          <span><strong>{rows.length - running}</strong> stopped</span>
          <div className="ev-subtabs inv-filter" role="group" aria-label="Show containers">
            {FILTERS.map(([key, label]) => <button key={key} type="button" className={`chip-btn ${show === key ? 'on' : ''}`} aria-pressed={show === key} onClick={() => setShow(key)}>{label}</button>)}
          </div>
        </div>
      )}
      <DataTable
        columns={cols}
        rows={shown}
        rowKey={(r, i) => `${r.runtime}-${r.id}-${i}`}
        filter={filter}
        initialSort={{ key: 'stateText', dir: 'desc' }}
        empty={emptyMsg(latest, 'containers', 'containers')}
      />
    </>
  );
}
