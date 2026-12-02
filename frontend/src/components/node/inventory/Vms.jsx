import { DataTable } from '../../ui/ui';
import { listOf, vmSources } from '../../../lib/metrics';
import { formatBytes } from '../../../lib/format';
import { SourceBadges, emptyMsg, renderStateBadge } from './shared';

export function Vms({ latest, filter, onActionVm }) {
  const rows = listOf(latest, 'vms', 'vms').map((v) => {
    const targetId = v.name || (v.vmid ? String(v.vmid) : '');
    let state = v.state;
    let status = v.status;
    return {
      ...v,
      state,
      status,
    };
  });
  const cols = [
    {
      key: 'name',
      label: 'VM name',
      render: (r) => (
        <span style={{ color: '#E8EAED', fontWeight: 600, fontFamily: 'JetBrains Mono, monospace' }}>
          {r.name}
        </span>
      ),
    },
    {
      key: 'state',
      label: 'State',
      render: (r) => renderStateBadge(r.state || r.status),
    },
    {
      key: 'runtime',
      label: 'Hypervisor',
      render: (r) => {
        const rt = (r.runtime || 'VM').toUpperCase();
        return (
          <span
            style={{
              background: 'rgba(34, 211, 238, 0.1)',
              border: '1px solid #164e63',
              color: '#E8EAED',
              fontWeight: 600,
              padding: '1px 6px',
              borderRadius: 4,
              fontSize: 12,
            }}
          >
            {rt}
          </span>
        );
      },
    },
    {
      key: 'cpu_count',
      label: 'Vcpu',
      num: true,
      render: (r) => <span style={{ color: '#E8EAED', fontWeight: 600 }}>{r.cpu_count ?? '—'}</span>,
    },
    {
      key: 'max_memory',
      label: 'Max memory',
      render: (r) => <span style={{ color: '#8B93A0' }}>{r.max_memory ? formatBytes(r.max_memory) : '—'}</span>,
    },
    {
      key: 'used_memory',
      label: 'Used memory',
      render: (r) => <span style={{ color: '#E8EAED', fontWeight: 600 }}>{r.used_memory ? formatBytes(r.used_memory) : '—'}</span>,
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
                    onActionVm && onActionVm({ action: 'stop', vm: r });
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
                  title="Stop virtual machine"
                >
                  Stop
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={(e) => {
                    e.stopPropagation();
                    onActionVm && onActionVm({ action: 'restart', vm: r });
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
                  title="Restart virtual machine"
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
                  onActionVm && onActionVm({ action: 'start', vm: r });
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
                title="Start virtual machine"
              >
                Start
              </button>
            )}
          </div>
        );
      },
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
