import { Play, RotateCw, ScrollText, Square } from 'lucide-react';
import { DataTable } from '../../ui/ui';
import { containerSources, listOf } from '../../../lib/metrics';
import { formatBytes, formatNumber } from '../../../lib/format';
import { ActionButton, SourceBadges, StatePill, emptyMsg, formatPorts, parseContainerStatus, splitImage } from './shared';

const isRunning = (c) => /^(running|up|active)/i.test(String(c.state || c.phase || c.status || ''));

export function Containers({ latest, filter, onActionContainer, onViewLogs }) {
  const rows = listOf(latest, 'containers', 'containers').map((c) => {
    const m = c.metrics || {};
    const { since, health } = parseContainerStatus(c.status);
    const imageParts = splitImage(c.image || c.containers?.[0]?.image);
    return {
      ...c,
      id: c.id || c.name,
      stateText: c.phase || c.state || c.status,
      since, health, imageParts,
      portList: formatPorts(c.ports),
      cpu: typeof m.cpu_percent === 'number' ? m.cpu_percent : null,
      mem: typeof m.memory_usage_bytes === 'number' ? m.memory_usage_bytes : null,
      memLimit: typeof m.memory_limit_bytes === 'number' ? m.memory_limit_bytes : null,
    };
  });

  const cols = [
    {
      key: 'name', label: 'Container',
      render: (r) => (
        <>
          <span className="cell-mono" style={{ fontWeight: 600 }}>{r.namespace ? `${r.namespace}/` : ''}{r.name}</span>
          <span className="cell-sub">{String(r.id).slice(0, 12)} · {r.runtime === 'kubernetes' ? 'k8s pod' : r.runtime}</span>
        </>
      ),
    },
    {
      key: 'image', label: 'Image', value: (r) => `${r.imageParts.repo}:${r.imageParts.tag || ''}`,
      render: (r) => (
        <>
          <span className="cell-mono clip" title={r.imageParts.repo} style={{ maxWidth: 220 }}>{r.imageParts.repo}</span>
          {r.imageParts.tag && <span className="cell-sub">tag {r.imageParts.tag}</span>}
        </>
      ),
    },
    {
      key: 'stateText', label: 'State',
      render: (r) => (
        <>
          <StatePill state={r.stateText} />
          <span className="cell-sub">{r.since || '—'}{r.health ? ` · ${r.health}` : ''}</span>
        </>
      ),
    },
    {
      key: 'portList', label: 'Ports', value: (r) => r.portList.join(' '),
      render: (r) => r.portList.length
        ? <span className="port-list">{r.portList.map((p) => <span key={p}>{p}</span>)}</span>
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
          {r.memLimit ? <span className="cell-sub">of {formatBytes(r.memLimit)}</span> : null}
        </>
      ),
    },
    {
      key: 'command', label: 'Command / network', value: (r) => `${r.command || ''} ${(r.networks || []).join(' ')}`,
      render: (r) => (
        <>
          <span className="cell-mono" title={r.command || ''} style={{ display: 'block', maxWidth: 150, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{r.command || '—'}</span>
          {r.networks?.length ? <span className="cell-sub">{r.networks.join(', ')}</span> : null}
        </>
      ),
    },
    {
      key: 'actions', label: 'Actions', search: false,
      render: (r) => (
        <div className="row-actions">
          {/* The host agent controls containers only through the Docker/Podman API. */}
          {r.runtime && r.runtime !== 'docker' ? <span className="cell-sub">—</span> : isRunning(r) ? (
            <>
              <ActionButton icon={Square} label="Stop" tone="danger" onClick={() => onActionContainer?.({ action: 'stop', container: r })} />
              <ActionButton icon={RotateCw} label="Restart" onClick={() => onActionContainer?.({ action: 'restart', container: r })} />
            </>
          ) : (
            <ActionButton icon={Play} label="Start" onClick={() => onActionContainer?.({ action: 'start', container: r })} />
          )}
          <ActionButton icon={ScrollText} label="Logs" onClick={() => onViewLogs?.(r)} />
        </div>
      ),
    },
  ];

  return (
    <>
      <SourceBadges sources={containerSources(latest)} />
      <DataTable
        columns={cols}
        rows={rows}
        rowKey={(r, i) => `${r.runtime}-${r.id}-${i}`}
        filter={filter}
        initialSort={{ key: 'stateText', dir: 'desc' }}
        empty={emptyMsg(latest, 'containers', 'containers')}
      />
    </>
  );
}
