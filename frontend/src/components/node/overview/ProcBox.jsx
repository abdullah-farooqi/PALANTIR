import { useMemo, useState } from 'react';
import { ChevronDown, ChevronRight } from 'lucide-react';
import { Box, Chips, DataTable } from '../../ui/ui';
import { descendantsOf, processSummary, processTree } from '../../../lib/metrics';
import { formatBytes, formatNumber } from '../../../lib/format';
import { api } from '../../../api';
import ConfirmDialog from '../../ui/ConfirmDialog';
import { clickable } from '../../../lib/a11y';
import { useRecentChanges } from '../../../hooks/useRecentChanges';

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

const cpuText = (cpu) => (cpu === null || cpu === undefined ? '—' : `${cpu > 0 && cpu < 0.1 ? cpu.toFixed(2) : formatNumber(cpu, 1)}%`);

export function ProcBox({ data, nodeId, onToast, onRefresh, updatedAt }) {
  const proc = useMemo(() => processSummary(data.latest), [data.latest]);
  // A process the host has just confirmed it terminated leaves the list at once, not at the next collection.
  const recent = useRecentChanges();
  const [mode, setMode] = useState('tree');
  const [filter, setFilter] = useState('');
  const [collapsed, setCollapsed] = useState(new Set());
  const [pendingKill, setPendingKill] = useState(null);
  const [killSignal, setKillSignal] = useState('SIGTERM');
  const [killTree, setKillTree] = useState(false);
  const [killing, setKilling] = useState(false);
  const toggle = (pid) => {
    setCollapsed((prev) => {
      const next = new Set(prev);
      if (next.has(pid)) next.delete(pid);
      else next.add(pid);
      return next;
    });
  };

  const hostProcList = useMemo(() => proc.host.filter((p) => recent.current(p.pid, updatedAt) !== 'gone'), [proc.host, recent, updatedAt]);
  const hiddenCount = proc.host.length - hostProcList.length;
  const tree = useMemo(() => processTree(hostProcList, collapsed), [hostProcList, collapsed]);

  const askKill = (r) => {
    const parent = tree.byPid.get(r.ppid);
    setKillTree(false);
    setPendingKill({ ...r, parent, descendants: descendantsOf(r.pid, tree.kids) });
  };

  const totalProcCount = Math.max(0, (proc.count ?? proc.host.length) - hiddenCount);
  const oomKillsCount = Object.values(proc.oom || {}).reduce((a, b) => a + (Number(b) || 0), 0);

  const terminateCol = {
    key: 'action',
    label: 'Action',
    sortable: false,
    render: (r) => (
      <button
        type="button"
        onClick={(e) => {
          e.stopPropagation();
          askKill(r);
        }}
        className="btn-quiet-danger"
        title={`Terminate process ${r.name} (PID ${r.pid})`}
      >
        Terminate
      </button>
    ),
  };

  const treeCols = [
    {
      key: 'name',
      label: 'Name',
      sortable: false,
      value: (r) => `${r.name} ${r.command}`,
      render: (r) => (
        <div style={{ display: 'flex', alignItems: 'center', gap: 6, paddingLeft: r.depth * 16, whiteSpace: 'nowrap' }}>
          {r.childCount > 0 ? (
            <span
              {...clickable((e) => {
                e.stopPropagation();
                toggle(r.pid);
              })}
              aria-label={`${r.collapsed ? 'Expand' : 'Collapse'} ${r.name} (${r.childCount} child processes)`}
              aria-expanded={!r.collapsed}
              style={{ cursor: 'pointer', color: '#8B93A0', width: 12, display: 'inline-flex' }}
            >
              {r.collapsed ? <ChevronRight size={12} strokeWidth={1.5} /> : <ChevronDown size={12} strokeWidth={1.5} />}
            </span>
          ) : (
            <span style={{ width: 12, display: 'inline-flex' }} />
          )}
          <span style={{ fontWeight: 600, color: '#E8EAED' }} title={r.command || r.name}>{r.name}</span>
          {r.collapsed && <span className="tone-dim" style={{ fontSize: 12 }}>(+{r.childCount})</span>}
        </div>
      ),
    },
    {
      key: 'pid',
      label: 'PID',
      sortable: false,
      value: (r) => r.pid,
      render: (r) => <span style={{ color: '#8B93A0', fontFamily: 'JetBrains Mono, monospace', fontSize: 12 }}>{r.pid}</span>,
    },
    {
      key: 'cpu',
      label: 'CPU %',
      num: true,
      sortable: false,
      value: (r) => r.cpu,
      render: (r) => <span style={{ color: '#E8EAED', fontWeight: 600 }}>{cpuText(r.cpu)}</span>,
    },
    {
      key: 'rss',
      label: 'Mem',
      num: true,
      sortable: false,
      value: (r) => r.rss,
      render: (r) => <span style={{ color: '#E8EAED', fontWeight: 600 }}>{formatBytes(r.rss)}</span>,
    },
    {
      key: 'user',
      label: 'User',
      sortable: false,
      value: (r) => mapUsername(r.user),
      render: (r) => (
        <span style={{ color: r.elevated ? '#F5A524' : '#8B93A0', fontFamily: 'JetBrains Mono, monospace', fontSize: 12 }} title={r.elevated ? 'Runs as root (elevated)' : undefined}>
          {mapUsername(r.user)}
        </span>
      ),
    },
    {
      key: 'command',
      label: 'Command',
      sortable: false,
      value: (r) => r.command,
      render: (r) => (
        <span className="tone-dim" style={{ display: 'inline-block', maxWidth: 260, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', verticalAlign: 'bottom', fontSize: 12 }} title={r.command}>
          {r.command || '—'}
        </span>
      ),
    },
    terminateCol,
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
      render: (r) => <span style={{ color: '#E8EAED', fontWeight: 600 }}>{cpuText(r.cpu)}</span>,
    },
    {
      key: 'status',
      label: 'State',
      num: true,
      value: (r) => r.status,
      render: (r) => renderStateBadge(r.status),
    },
    terminateCol,
  ];

  const handleConfirmKill = async () => {
    if (!pendingKill || !nodeId) return;
    setKilling(true);
    const target = pendingKill;
    try {
      const res = await api.killProcess(nodeId, target.pid, killSignal, killTree);
      const count = res?.descendants_signaled;
      const extra = !killTree ? '' : typeof count === 'number' ? ` and ${count} descendant processes` : ' (the host did not confirm its descendants; update the collector)';
      if (onToast) onToast(`${killSignal} sent to ${target.name} (PID ${target.pid})${extra}. They are removed from the list.`);
      const leaving = [target.pid, ...(killTree ? (target.descendants || []).map((d) => (typeof d === 'object' ? d.pid : d)) : [])];
      recent.mark(leaving, 'gone');
      setPendingKill(null);
      if (onRefresh) onRefresh();
    } catch (err) {
      if (onToast) onToast(`Failed to kill ${target.name}: ${err.message}`, true);
    } finally {
      setKilling(false);
    }
  };

  const displayRows = mode === 'host' ? hostProcList : tree.rows;
  const parentFact = (k) => (k.parent ? `${k.parent.name} (PID ${k.parent.pid})` : k.ppid ? `PID ${k.ppid} (not listed)` : 'Non-existent process');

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
              { value: 'tree', label: 'tree', title: 'Parent and child processes, like Process Hacker' },
              { value: 'host', label: 'host', title: 'Flat process list from the PALANTIR host collector, sortable' },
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
          columns={mode === 'host' ? hostCols : treeCols}
          rows={displayRows}
          rowKey={(r) => `${r.pid}`}
          filter={filter}
          initialSort={mode === 'host' ? { key: 'cpu', dir: 'desc' } : null}
          empty="No data available"
        />
      </div>

      {pendingKill && (
        <ConfirmDialog
          facts={[
            ['Process', pendingKill.name],
            ['PID', String(pendingKill.pid)],
            ['Parent', parentFact(pendingKill)],
            ['User', `${mapUsername(pendingKill.user)}${pendingKill.elevated ? ' (elevated: root)' : ''}`],
            ['Command', pendingKill.command || '—'],
          ]}
          title={`Terminate ${killTree ? 'process tree' : 'process'} ${pendingKill.name}?`}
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
            <label className="confirm-check">
              <input type="checkbox" checked={killTree} onChange={(e) => setKillTree(e.target.checked)} />
              Terminate tree: also end every descendant process
              {pendingKill.descendants.length > 0 ? ` (${pendingKill.descendants.length} listed: ${pendingKill.descendants.slice(0, 5).map((d) => `${d.name} ${d.pid}`).join(', ')}${pendingKill.descendants.length > 5 ? ', …' : ''})` : ' (none listed; the host checks again)'}.
            </label>
          </fieldset>
        </ConfirmDialog>
      )}
    </Box>
  );
}
