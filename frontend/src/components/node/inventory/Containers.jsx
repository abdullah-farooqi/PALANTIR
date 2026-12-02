import { DataTable } from '../../ui/ui';
import { containerSources, listOf } from '../../../lib/metrics';
import { formatBytes, formatNumber } from '../../../lib/format';
import { SourceBadges, emptyMsg, renderStateBadge } from './shared';

export function Containers({ latest, filter, onActionContainer, onViewLogs }) {
  const rows = listOf(latest, 'containers', 'containers').map((c) => {
    const id = c.id || c.name;
    const name = c.name || id;
    let state = c.state;
    let status = c.status;
    return {
      ...c,
      state,
      status,
      cpu: c.metrics && typeof c.metrics.cpu_percent === 'number' ? c.metrics.cpu_percent : null,
      mem: c.metrics && typeof c.metrics.memory_usage_bytes === 'number' ? c.metrics.memory_usage_bytes : null,
      memLimit: c.metrics && typeof c.metrics.memory_limit_bytes === 'number' ? c.metrics.memory_limit_bytes : null,
    };
  });

  const cols = [
    {
      key: 'name',
      label: 'Name',
      render: (r) => (
        <span style={{ color: '#E8EAED', fontWeight: 600, fontFamily: 'JetBrains Mono, monospace' }}>
          {r.namespace ? (
            <>
              <span style={{ color: '#E8EAED', fontSize: 12, marginRight: 6, fontWeight: 600 }}>[{r.namespace}]</span>
              {r.name}
            </>
          ) : (
            r.name
          )}
        </span>
      ),
    },
    {
      key: 'runtime',
      label: 'Runtime',
      render: (r) => {
        const isK8s = String(r.runtime || '').toLowerCase() === 'kubernetes';
        return (
          <span
            style={{
              color: isK8s ? '#38bdf8' : '#E8EAED',
              fontWeight: 600,
              fontSize: 12,
              background: isK8s ? 'rgba(56, 189, 248, 0.1)' : 'transparent',
              padding: isK8s ? '1px 5px' : '0',
              borderRadius: isK8s ? 4 : 0,
              border: isK8s ? '1px solid #0369a1' : 'none',
            }}
          >
            {isK8s ? 'K8S POD' : (r.runtime || 'container')}
          </span>
        );
      },
    },
    {
      key: 'image',
      label: 'Image',
      render: (r) => {
        const img = r.image || (r.containers && r.containers[0] && r.containers[0].image) || '—';
        return (
          <span style={{ color: '#8B93A0', fontSize: 12 }} title={img}>
            {img}
          </span>
        );
      },
    },
    {
      key: 'state',
      label: 'State',
      render: (r) => renderStateBadge(r.phase || r.state || r.status),
    },
    {
      key: 'cpu',
      label: 'CPU %',
      num: true,
      render: (r) => (
        <span style={{ color: '#E8EAED', fontWeight: 600 }}>
          {r.cpu === null ? '—' : `${formatNumber(r.cpu, 1)}%`}
        </span>
      ),
    },
    {
      key: 'mem',
      label: 'Memory',
      num: true,
      render: (r) => (
        <span style={{ color: '#E8EAED', fontWeight: 600 }}>
          {r.mem === null ? '—' : formatBytes(r.mem)}
        </span>
      ),
    },
    {
      key: 'status',
      label: 'Status',
      render: (r) => <span style={{ color: '#8B93A0', fontSize: 12 }}>{r.status || '—'}</span>,
    },
    {
      key: 'actions',
      label: 'Actions',
      render: (r) => {
        const stateStr = String(r.state || r.status || '').toLowerCase();
        const isRunning = stateStr.includes('running') || stateStr === 'active' || stateStr === 'up';
        return (
          <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
            {isRunning ? (
              <>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={(e) => {
                    e.stopPropagation();
                    onActionContainer && onActionContainer({ action: 'stop', container: r });
                  }}
                  style={{
                    background: 'rgba(229, 72, 77, 0.12)',
                    border: '1px solid #3A1F21',
                    color: '#E5484D',
                    padding: '2px 7px',
                    fontSize: 12,
                    fontWeight: 600,
                    borderRadius: 4,
                  }}
                  title="Stop this running container"
                >
                  Stop
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={(e) => {
                    e.stopPropagation();
                    onActionContainer && onActionContainer({ action: 'restart', container: r });
                  }}
                  style={{
                    background: 'rgba(245, 158, 11, 0.12)',
                    border: '1px solid #78350f',
                    color: '#F5A524',
                    padding: '2px 7px',
                    fontSize: 12,
                    fontWeight: 600,
                    borderRadius: 4,
                  }}
                  title="Restart container"
                >
                  Restart
                </button>
              </>
            ) : (
              <button
                type="button"
                className="btn btn-sm"
                onClick={(e) => {
                  e.stopPropagation();
                  onActionContainer && onActionContainer({ action: 'start', container: r });
                }}
                style={{
                  background: 'rgba(76, 195, 138, 0.12)',
                  border: '1px solid #30363D',
                  color: '#4CC38A',
                  padding: '2px 7px',
                  fontSize: 12,
                  fontWeight: 600,
                  borderRadius: 4,
                }}
                title="Start container"
              >
                Start
              </button>
            )}
            <button
              type="button"
              className="btn btn-sm"
              onClick={(e) => {
                e.stopPropagation();
                onViewLogs && onViewLogs(r);
              }}
              style={{
                background: 'rgba(139, 147, 160, 0.12)',
                border: '1px solid #164e63',
                color: '#E8EAED',
                padding: '2px 7px',
                fontSize: 12,
                fontWeight: 600,
                borderRadius: 4,
              }}
              title="View container logs"
            >
              Logs
            </button>
          </div>
        );
      },
    },
  ];

  return (
    <>
      <SourceBadges sources={containerSources(latest)} />
      <DataTable
        columns={cols}
        rows={rows}
        rowKey={(r, i) => `${r.runtime}-${r.id || r.name}-${i}`}
        filter={filter}
        initialSort={{ key: 'state', dir: 'desc' }}
        empty={emptyMsg(latest, 'containers', 'containers')}
      />
    </>
  );
}
