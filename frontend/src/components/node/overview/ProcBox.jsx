import { useMemo, useState } from 'react';
import { ChevronDown, ChevronRight } from 'lucide-react';
import { Box, Chips, DataTable } from '../../ui/ui';
import { processSummary } from '../../../lib/metrics';
import { formatBytes, formatNumber } from '../../../lib/format';
import { api } from '../../../api';
import ConfirmDialog from '../../ui/ConfirmDialog';
import { clickable } from '../../../lib/a11y';

// Helper for mapping numeric UIDs to clean usernames
const mapUsername = (user) => {
  if (user === null || user === undefined || user === '') return '—';
  const u = String(user).trim();
  if (u === '0' || u === 'root') return 'root';
  if (u === '1000' || u === 'user') return 'user';
  if (u === '70' || u === 'postgres') return 'postgres';
  if (u === '957' || u === 'libvirt-qemu') return 'libvirt-qemu';
  if (u === '101' || u === 'systemd-resolve') return 'systemd-resolve';
  if (/^\d+$/.test(u)) return `uid:${u}`;
  return u;
};

// Micro badge / dot indicator for process state
const renderStateBadge = (stateStr) => {
  if (!stateStr) return <span className="tone-dim">—</span>;
  const s = String(stateStr).trim().toUpperCase();
  const first = s.charAt(0);

  if (first === 'R') {
    return (
      <span className="badge" style={{ background: 'rgba(139, 147, 160, 0.15)', borderColor: '#E8EAED', color: '#E8EAED', fontWeight: 600, padding: '1px 5px', borderRadius: 4 }}>
        R
      </span>
    );
  }
  if (first === 'S') {
    return (
      <span className="badge" style={{ background: 'rgba(76, 195, 138, 0.12)', borderColor: '#15803d', color: '#4CC38A', fontWeight: 600, padding: '1px 5px', borderRadius: 4 }}>
        S
      </span>
    );
  }
  if (first === 'Z') {
    return (
      <span className="badge" style={{ background: 'rgba(229, 72, 77, 0.2)', borderColor: '#E5484D', color: '#E5484D', fontWeight: 600, padding: '1px 5px', borderRadius: 4 }}>
        Z
      </span>
    );
  }
  if (first === 'D' || first === 'T' || first === 'I') {
    return (
      <span className="badge" style={{ background: 'rgba(229, 192, 123, 0.15)', borderColor: '#F5A524', color: '#F5A524', fontWeight: 600, padding: '1px 5px', borderRadius: 4 }}>
        {first}
      </span>
    );
  }
  return <span className="badge tone-dim">{first}</span>;
};

export function ProcBox({ data, nodeId, onToast, onRefresh }) {
  const proc = useMemo(() => processSummary(data.latest), [data.latest]);
  const [mode, setMode] = useState(proc.host.length > 0 ? 'host' : 'apps');
  const [filter, setFilter] = useState('');
  const [expandedGroups, setExpandedGroups] = useState(new Set());
  const [pendingKill, setPendingKill] = useState(null);
  const [killSignal, setKillSignal] = useState('SIGTERM');
  const [killing, setKilling] = useState(false);
  const toggleGroup = (groupName) => {
    setExpandedGroups((prev) => {
      const next = new Set(prev);
      if (next.has(groupName)) next.delete(groupName);
      else next.add(groupName);
      return next;
    });
  };

  const hostProcList = proc.host;
  const appProcList = proc.host.length > 0 ? proc.host : proc.apps;

  // Group processes by program name for [apps] tab
  const { groupedApps, sortedGroupList } = useMemo(() => {
    const rawList = appProcList;
    const map = new Map();

    rawList.forEach((item) => {
      const prog = item.name || 'unknown';
      if (!map.has(prog)) {
        map.set(prog, {
          name: prog,
          procs: [],
          totalMem: 0,
          totalCpu: null,
          totalThreads: 0,
          users: new Set(),
        });
      }
      const g = map.get(prog);
      g.procs.push(item);
      const memVal = item.rss ?? item.mem ?? 0;
      g.totalMem += memVal;
      if (item.cpu !== null && item.cpu !== undefined) g.totalCpu = (g.totalCpu ?? 0) + item.cpu;
      g.totalThreads += item.threads ?? 1;
      if (item.user) g.users.add(item.user);
    });

    const groupList = [];
    map.forEach((g) => {
      groupList.push({
        isGroup: true,
        key: `group-${g.name}`,
        name: g.name,
        count: g.procs.length,
        mem: g.totalMem,
        cpu: g.totalCpu,
        threads: g.totalThreads,
        user: [...g.users].map(mapUsername).join(', ') || 'not reported',
        children: g.procs,
      });
    });

    // Sort parent groups by Memory descending by default
    groupList.sort((a, b) => b.mem - a.mem);

    // Build flat row list preserving exact tree hierarchy
    const result = [];
    groupList.forEach((group) => {
      const isExpanded = expandedGroups.has(group.name);
      result.push({
        ...group,
        isExpanded,
      });

      if (isExpanded) {
        // Sort children by RAM descending within group
        const sortedChildren = [...group.children].sort((a, b) => (b.rss ?? b.mem ?? 0) - (a.rss ?? a.mem ?? 0));
        sortedChildren.forEach((child, idx) => {
          result.push({
            isChild: true,
            parentName: group.name,
            key: `child-${group.name}-${child.pid || idx}`,
            pid: child.pid || '—',
            name: child.name,
            user: child.user,
            threads: child.threads ?? 1,
            mem: child.rss ?? child.mem ?? 0,
            cpuTime: child.cpuTime,
            status: child.status,
            cpu: child.cpu,
          });
        });
      }
    });

    return { groupedApps: result, sortedGroupList: groupList };
  }, [proc.host, proc.apps, expandedGroups]);

  const totalProcCount = mode === 'host' ? (proc.count ?? proc.host.length) : proc.host.length || proc.apps.length;
  const oomKillsCount = mode === 'host' ? Object.values(proc.oom || {}).reduce((a, b) => a + (Number(b) || 0), 0) : 0;

  const appCols = [
    {
      key: 'name',
      label: 'Program',
      sortable: false,
      value: (r) => r.name,
      render: (r) => {
        if (r.isChild) {
          return (
            <span style={{ paddingLeft: 20, color: '#8B93A0', fontSize: 12, fontFamily: 'JetBrains Mono, monospace' }}>
              └ PID {r.pid}
            </span>
          );
        }
        return (
          <div
            {...clickable((e) => {
              e.stopPropagation();
              toggleGroup(r.name);
            })}
            style={{ cursor: 'pointer', display: 'flex', alignItems: 'center', gap: 6, fontWeight: 600, color: '#E8EAED', userSelect: 'none' }}
          >
            <span style={{ color: '#8B93A0', width: 12, display: 'inline-flex' }}>{r.isExpanded ? <ChevronDown size={12} strokeWidth={1.5} /> : <ChevronRight size={12} strokeWidth={1.5} />}</span>
            <span>{r.name}</span>
            <span style={{ fontSize: 12, fontWeight: 600, color: '#8B93A0', background: 'rgba(27, 31, 36, 0.6)', padding: '1px 6px', borderRadius: 4 }}>
              ({r.count} procs)
            </span>
          </div>
        );
      },
    },
    {
      key: 'threads',
      label: 'Threads',
      num: true,
      sortable: false,
      value: (r) => r.threads,
      render: (r) => <span style={{ color: r.isChild ? '#8B93A0' : '#E8EAED', fontWeight: 600 }}>{r.threads ?? '—'}</span>,
    },
    {
      key: 'mem',
      label: 'Mem',
      num: true,
      sortable: false,
      value: (r) => r.mem,
      render: (r) => <span style={{ color: r.isChild ? '#8B93A0' : '#E8EAED', fontWeight: 600 }}>{formatBytes(r.mem)}</span>,
    },
  ];

  const hostCols = [
    {
      key: 'pid',
      label: 'PID',
      num: false,
      value: (r) => r.pid,
      render: (r) => <span style={{ color: '#8B93A0', fontFamily: 'JetBrains Mono, monospace', fontSize: 12 }}>{r.pid}</span>,
    },
    {
      key: 'name',
      label: 'Program',
      value: (r) => r.name,
      render: (r) => (
        <span
          style={{
            fontWeight: 600,
            color: '#E8EAED',
            display: 'inline-block',
            maxWidth: 180,
            overflow: 'hidden',
            textOverflow: 'ellipsis',
            verticalAlign: 'bottom',
          }}
          title={r.name}
        >
          {r.name}
        </span>
      ),
    },
    {
      key: 'user',
      label: 'User',
      value: (r) => mapUsername(r.user),
      render: (r) => <span style={{ color: '#8B93A0', fontFamily: 'JetBrains Mono, monospace', fontSize: 12 }}>{mapUsername(r.user)}</span>,
    },
    {
      key: 'threads',
      label: 'Threads',
      num: true,
      value: (r) => r.threads,
      render: (r) => <span style={{ color: '#E8EAED', fontWeight: 600 }}>{r.threads ?? '—'}</span>,
    },
    {
      key: 'rss',
      label: 'Mem',
      num: true,
      value: (r) => r.rss,
      render: (r) => <span style={{ color: '#E8EAED', fontWeight: 600 }}>{formatBytes(r.rss)}</span>,
    },
    {
      key: 'cpu',
      label: 'CPU %',
      num: true,
      value: (r) => r.cpu,
      render: (r) => (
        <span style={{ color: '#E8EAED', fontWeight: 600 }}>
          {r.cpu === null || r.cpu === undefined ? '—' : `${r.cpu > 0 && r.cpu < 0.1 ? r.cpu.toFixed(2) : formatNumber(r.cpu, 1)}%`}
        </span>
      ),
    },
    {
      key: 'status',
      label: 'State',
      num: true,
      value: (r) => r.status,
      render: (r) => renderStateBadge(r.status),
    },
    {
      key: 'action',
      label: 'Action',
      sortable: false,
      render: (r) => (
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            setPendingKill({ pid: r.pid, name: r.name });
          }}
          className="btn-quiet-danger"
          title={`Terminate process ${r.name} (PID ${r.pid})`}
        >
          Terminate
        </button>
      ),
    },
  ];

  const handleConfirmKill = async () => {
    if (!pendingKill || !nodeId) return;
    setKilling(true);
    const target = pendingKill;
    try {
      await api.killProcess(nodeId, target.pid, killSignal);
      if (onToast) onToast(`${killSignal} sent to ${target.name} (PID ${target.pid}). It leaves the list once the host reports it gone.`);
      setPendingKill(null);
      if (onRefresh) onRefresh();
    } catch (err) {
      if (onToast) onToast(`Failed to kill ${target.name}: ${err.message}`, true);
    } finally {
      setKilling(false);
    }
  };

  const displayRows = mode === 'host' ? hostProcList : groupedApps;

  return (
    <Box
      n={5}
      title="Process table"
      controls={
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <Chips
            value={mode}
            onChange={setMode}
            options={[
              { value: 'host', label: 'host', title: 'Process list from the PALANTIR host collector (by RSS)' },
              { value: 'apps', label: 'apps', title: 'Per-application aggregated process grouping' },
            ]}
          />
          <input
            className="in"
            style={{
              width: 140,
              background: '#0A0B0D',
              border: '1px solid #1B1F24',
              borderRadius: 6,
              padding: '2px 8px',
              fontSize: 12,
              color: '#E8EAED',
              outline: 'none',
              fontFamily: 'JetBrains Mono, monospace',
            }}
            aria-label="Filter processes"
                placeholder="filter..."
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
          />
        </div>
      }
      right={
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <span
            style={{
              background: 'rgba(20, 23, 27, 0.8)',
              border: '1px solid #262B32',
              borderRadius: 4,
              padding: '1px 7px',
              fontSize: 12,
              fontWeight: 600,
              color: '#4CC38A',
            }}
          >
            Tasks: {displayRows.length}/{totalProcCount}
          </span>
          {mode === 'host' && (
            <span
              style={{
                background: oomKillsCount > 0 ? 'rgba(229, 72, 77, 0.15)' : 'rgba(16, 18, 21, 0.6)',
                border: oomKillsCount > 0 ? '1px solid #E5484D' : '1px solid #21262D',
                borderRadius: 4,
                padding: '1px 7px',
                fontSize: 12,
                fontWeight: 600,
                color: oomKillsCount > 0 ? '#E5484D' : '#8B93A0',
              }}
            >
              OOM Kills: {oomKillsCount}
            </span>
          )}
        </div>
      }
      className="a-proc"
    >
      <div
        className="box-scroll"
        style={{
          flex: 1,
          maxHeight: 460,
          border: '1px solid #1D2126',
          borderRadius: 8,
          background: 'rgba(6, 12, 8, 0.6)',
          overflowY: 'auto',
          marginTop: 4,
          paddingBottom: 10,
        }}
      >
        <DataTable
          key={mode}
          columns={mode === 'host' ? hostCols : appCols}
          rows={displayRows}
          rowKey={(r, i) => (r.key ? r.key : mode === 'host' ? `${r.pid}` : `${r.name}-${i}`)}
          filter={filter}
          initialSort={mode === 'host' ? { key: 'cpu', dir: 'desc' } : null}
          onRowClick={(r) => {
            if (mode === 'apps' && r.isGroup) {
              toggleGroup(r.name);
            }
          }}
          empty="No data available"
        />
      </div>

      {pendingKill && (
        <ConfirmDialog
          title={`Terminate process ${pendingKill.name}?`}
          facts={[['Process', pendingKill.name], ['PID', String(pendingKill.pid)]]}
          confirmLabel={`Send ${killSignal}`}
          busyLabel="Sending…"
          busy={killing}
          onConfirm={handleConfirmKill}
          onClose={() => setPendingKill(null)}
        >
          <fieldset className="confirm-signals" disabled={killing}>
            <legend>Signal</legend>
            <label className="confirm-check"><input type="radio" name="signal" value="SIGTERM" checked={killSignal === 'SIGTERM'} onChange={(e) => setKillSignal(e.target.value)} />SIGTERM: asks the process to exit. It may ignore this.</label>
            <label className="confirm-check"><input type="radio" name="signal" value="SIGKILL" checked={killSignal === 'SIGKILL'} onChange={(e) => setKillSignal(e.target.value)} />SIGKILL: ends it at once. Unsaved work is lost.</label>
          </fieldset>
        </ConfirmDialog>
      )}
    </Box>
  );
}
