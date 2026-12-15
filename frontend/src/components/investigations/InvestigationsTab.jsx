import { useEffect, useState } from 'react';
import { api } from '../../api';
import { usePolling } from '../../hooks/usePolling';
import { Badge, Box, Chips, DataTable, Empty, ErrorLine, Spinner } from '../ui/ui';
import NodeHeaderNav from '../layout/NodeHeaderNav';
import PipelineLinks from '../evidence/PipelineLinks';
import DeleteInvestigationModal from '../modals/DeleteInvestigationModal';
import { CAN_WRITE } from '../../lib/role';
import { describeTrigger, severityTone, statusTone } from '../../lib/events';
import { formatDateTime, formatDuration, formatRelative, formatNumber, formatBytes, scoreToPercent } from '../../lib/format';
import { clickable } from '../../lib/a11y';
import { caseLabel, caseTone, filterByCase } from '../../lib/cases';

function formatMetricValue(key, val) {
  if (val === null || val === undefined) return { label: key, value: '—' };

  // Memory in MB -> convert to bytes and format dynamically as GB or MB
  if (['ram_used_mb', 'ram_total_mb', 'swap_used_mb'].includes(key)) {
    const bytes = Number(val) * 1024 * 1024;
    const labelMap = {
      ram_used_mb: 'RAM Used',
      ram_total_mb: 'RAM Total',
      swap_used_mb: 'Swap Used',
    };
    return { label: labelMap[key] || key, value: formatBytes(bytes) };
  }

  // Percentage values
  if (key === 'cpu_pct') {
    return { label: 'CPU Usage', value: `${formatNumber(val, 1)}%` };
  }
  if (key === 'root_used_pct') {
    return { label: 'Root Disk Used', value: `${formatNumber(val, 1)}%` };
  }

  // System Load
  if (key === 'load_avg') {
    return { label: '1m Load', value: formatNumber(val, 2) };
  }

  // Clean labels for count keys
  const countLabels = {
    process_count: 'Processes',
    oom_kills: 'OOM Kills',
    sockets_count: 'Active Sockets',
    containers_total: 'Containers Total',
    containers_running: 'Containers Running',
    vms_total: 'VMs Total',
    vms_running: 'VMs Running',
    services_total: 'Services Total',
    active: 'Active Services',
    failed: 'Failed Services',
    filesystems: 'Filesystems',
    disk_devices: 'Disks',
    interfaces_count: 'Network Interfaces',
  };

  const label = countLabels[key] || key.replace(/_/g, ' ');
  return { label, value: typeof val === 'number' ? formatNumber(val, 0) : String(val) };
}

function Evidence({ inv }) {
  const out = inv.raw_output;
  if (!out || !out.evidence) return null;
  const ev = out.evidence;

  return (
    <div style={{ marginTop: 14 }}>
      {/* Assessment banner */}
      {out.assessment && (
        <div
          style={{
            background: 'rgba(76, 175, 80, 0.08)',
            border: '1px solid #3C3C3C',
            borderRadius: 6,
            padding: '8px 12px',
            color: '#B5B5B5',
            fontSize: 12,
            marginBottom: 12,
            display: 'flex',
            alignItems: 'center',
            gap: 8,
          }}
        >
          <span style={{ color: '#4CAF50', fontWeight: 600 }}>ASSESSMENT:</span>
          <span style={{ color: '#fff', fontWeight: 600 }}>{out.assessment.result}</span>
          {out.assessment.root_cause_inferred === false && (
            <span style={{ color: '#B5B5B5' }}>— telemetry evidence captured, no automated root cause inferred</span>
          )}
        </div>
      )}

      {/* Trigger info */}
      {out.trigger && out.trigger.type !== 'manual' && (
        <div
          style={{
            background: 'rgba(245, 158, 11, 0.08)',
            border: '1px solid #7A4A00',
            borderRadius: 6,
            padding: '8px 12px',
            color: '#FFFFFF',
            fontSize: 12,
            marginBottom: 14,
            display: 'flex',
            alignItems: 'center',
            gap: 8,
            flexWrap: 'wrap',
          }}
        >
          <span style={{ color: '#FB8C00', fontWeight: 600 }}>INCIDENT TRIGGER:</span>
          <span>{out.trigger.type} #{out.trigger.id}</span>
          {out.trigger.alert_name && (
            <>
              <b style={{ color: '#fff' }}>{out.trigger.alert_name}</b>
              <span style={{ color: '#B5B5B5', fontFamily: 'JetBrains Mono, monospace' }}>{out.trigger.chart}</span>
            </>
          )}
          {out.trigger.severity && <Badge tone={severityTone(out.trigger.severity)}>{out.trigger.severity}</Badge>}
        </div>
      )}

      {/* Telemetry Evidence Grid */}
      <div style={{ fontSize: 12, fontWeight: 600, color: '#B5B5B5', marginBottom: 8 }}>
        Telemetry evidence snapshot
      </div>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 6, marginBottom: 14 }}>
        {(ev.latest_metrics || []).map((m, i) => {
          const metricEntries = Object.entries(m.metrics || {});
          return (
            <div
              key={i}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: 12,
                padding: '7px 12px',
                background: 'rgba(6, 12, 8, 0.5)',
                border: '1px solid #2A2A2A',
                borderRadius: 6,
                flexWrap: 'wrap',
                fontSize: 12,
              }}
            >
              <span
                style={{
                  color: '#FFFFFF',
                  fontWeight: 600,
                  minWidth: 110,
                  fontFamily: 'JetBrains Mono, monospace',
                }}
              >
                {m.category}
              </span>
              <div style={{ flex: 1, display: 'flex', flexWrap: 'wrap', gap: 10, alignItems: 'center' }}>
                {metricEntries.length > 0 ? (
                  metricEntries.map(([k, v]) => {
                    const formatted = formatMetricValue(k, v);
                    return (
                      <span
                        key={k}
                        style={{
                          background: 'rgba(255, 255, 255, 0.03)',
                          border: '1px solid #2B2B2B',
                          padding: '2px 8px',
                          borderRadius: 5,
                          fontSize: 12,
                          fontFamily: 'JetBrains Mono, monospace',
                        }}
                      >
                        <span style={{ color: '#B5B5B5', marginRight: 4 }}>{formatted.label}:</span>
                        <span style={{ color: '#4CAF50', fontWeight: 600 }}>
                          {formatted.value}
                        </span>
                      </span>
                    );
                  })
                ) : (
                  <span style={{ color: '#B5B5B5' }}>—</span>
                )}
              </div>
            </div>
          );
        })}
      </div>

      {/* Active alerts during incident */}
      <div style={{ fontSize: 12, fontWeight: 600, color: '#B5B5B5', marginBottom: 6 }}>
        CONCURRENT ACTIVE ALERTS ({(ev.active_alerts || []).length})
      </div>
      {(ev.active_alerts || []).length === 0 ? (
        <div style={{ color: '#B5B5B5', fontSize: 12, marginBottom: 14 }}>No other active alerts recorded during incident window.</div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 4, marginBottom: 14 }}>
          {(ev.active_alerts || []).map((a) => (
            <div key={a.id} className="row" style={{ gap: 8, fontSize: 12 }}>
              <Badge tone={severityTone(a.severity)}>{a.severity}</Badge>
              <b style={{ color: '#fff' }}>{a.alert_name}</b>
              <span style={{ color: '#B5B5B5', fontFamily: 'JetBrains Mono, monospace' }}>{a.chart}</span>
            </div>
          ))}
        </div>
      )}

      {/* Recent anomalies */}
      <div style={{ fontSize: 12, fontWeight: 600, color: '#B5B5B5', marginBottom: 6 }}>
        RECENT ANOMALOUS CONTEXTS ({(ev.recent_anomalies || []).length})
      </div>
      {(ev.recent_anomalies || []).length === 0 ? (
        <div style={{ color: '#B5B5B5', fontSize: 12 }}>No recent anomaly events in evaluation baseline.</div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
          {(ev.recent_anomalies || []).map((a) => (
            <div key={a.id} className="row" style={{ gap: 8, fontSize: 12 }}>
              <span style={{ color: '#B5B5B5', fontFamily: 'JetBrains Mono, monospace' }}>{formatDateTime(a.detected_at)}</span>
              <Badge tone="purple">{Math.round(scoreToPercent(a.max_score))}%</Badge>
              <span style={{ color: '#FFFFFF' }}>{(a.contexts || []).join(', ')}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export default function InvestigationsTab({ node, scope, setScope, refreshMs, focusId, onOpenCase, onToast, onBack, onChangeView, fleet, onPivot }) {
  const [status, setStatus] = useState('');
  const [selected, setSelected] = useState(null);
  const [creating, setCreating] = useState(false);

  const params = { node_id: scope === 'node' && node ? node.id : '', status, limit: 100 };
  const key = JSON.stringify(params);
  // Poll quickly while something is queued/running so progress feels live.
  const [fast, setFast] = useState(false);
  const state = usePolling(() => api.searchInvestigations(params), [key], fast ? Math.min(3000, refreshMs || 3000) : refreshMs, true);
  const [caseFilter, setCaseFilter] = useState('open');
  const loaded = state.data ? state.data.items : [];
  const items = filterByCase(loaded, caseFilter);
  useEffect(() => { setFast(loaded.some((i) => i.status === 'queued' || i.status === 'running')); }, [loaded]);
  useEffect(() => { if (focusId) setSelected(focusId); }, [focusId]);
  useEffect(() => { if (!selected && items.length > 0) setSelected(items[0].id); }, [items, selected]);

  const current = loaded.find((i) => i.id === selected) || null; // stays open when saving moves it out of the list

  async function create() {
    if (!node) return;
    setCreating(true);
    try {
      const inv = await api.triggerInvestigation(node.id, 'manual');
      onToast(`investigation #${inv.id} queued`);
      setSelected(inv.id);
      state.refresh();
    } catch (err) {
      onToast(err.message, true);
    } finally {
      setCreating(false);
    }
  }

  const nodesList = fleet?.data?.nodes || [];
  const getNodeName = (r) => {
    if (r.node_hostname) return r.node_hostname;
    const found = nodesList.find((n) => n.id === r.node_id);
    return found ? found.hostname : (r.node_id ? `#${r.node_id}` : '—');
  };

  const cols = [
    {
      key: 'id',
      label: 'ID',
      num: true,
      render: (r) => <span style={{ color: '#FFFFFF', fontWeight: 600, fontFamily: 'JetBrains Mono, monospace' }}>#{r.id}</span>,
    },
    ...(scope === 'fleet' ? [{
      key: 'host',
      label: 'Host',
      render: (r) => (
        <span title={getNodeName(r)} style={{ display: 'inline-block', maxWidth: 150, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', verticalAlign: 'bottom', color: '#FFFFFF', fontWeight: 600, fontFamily: 'JetBrains Mono, monospace', fontSize: 12 }}>
          {getNodeName(r)}
        </span>
      ),
    }] : []),
    { key: 'status', label: 'Status', render: (r) => <Badge tone={statusTone(r.status)}>{r.status}</Badge> },
    { key: 'case_status', label: 'Case', render: (r) => <Badge tone={caseTone(r.case_status)}>{caseLabel(r.case_status)}</Badge> },
    { key: 'assignee', label: 'Assignee', value: (r) => r.assignee || '', render: (r) => r.assignee || '—' },
    {
      key: 'trigger',
      label: 'Trigger',
      value: (r) => describeTrigger(r),
      render: (r) => (
        <span style={{ color: '#FFFFFF', fontWeight: 600 }}>
          {describeTrigger(r)}
        </span>
      ),
    },
    {
      key: 'progress',
      label: 'Progress',
      num: true,
      render: (r) => (
        <span style={{ color: r.progress >= 100 ? '#4CAF50' : '#FB8C00', fontWeight: 600 }}>
          {r.progress}%
        </span>
      ),
    },
    {
      key: 'queued_at',
      label: 'Queued',
      render: (r) => (
        <span style={{ color: '#B5B5B5', fontFamily: 'JetBrains Mono, monospace', fontSize: 12 }}>
          {formatRelative(r.queued_at)}
        </span>
      ),
    },
  ];

  const [pendingDelete, setPendingDelete] = useState(null);
  const [deleting, setDeleting] = useState(false);

  async function handleConfirmDelete() {
    if (!pendingDelete) return;
    setDeleting(true);
    const targetId = pendingDelete.id;
    try {
      await api.deleteInvestigation(targetId);
      onToast(`Investigation #${targetId} deleted`);
      setPendingDelete(null);
      if (selected === targetId) setSelected(null);
      state.refresh();
    } catch (err) {
      onToast(`Failed to delete investigation #${targetId}: ${err.message}`, true);
    } finally {
      setDeleting(false);
    }
  }

  return (
    <>
      {scope === 'node' && node && <NodeHeaderNav node={node} currentView="investigations" onViewChange={onChangeView} onBack={onBack} />}

      <div className="two-col investigation-layout" style={{ alignItems: 'stretch' }}>
        {/* Left Box: Investigations List */}
        <Box
          title="Investigations"
          hot
          controls={
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <select
                aria-label="Filter investigations by status"
                className="in"
                style={{
                  background: '#1E1E1E',
                  border: '1px solid #2B2B2B',
                  borderRadius: 6,
                  padding: '2px 8px',
                  fontSize: 12,
                  color: '#FFFFFF',
                  outline: 'none',
                  fontFamily: 'JetBrains Mono, monospace',
                }}
                value={status}
                onChange={(e) => setStatus(e.target.value)}
              >
                {['', 'queued', 'running', 'complete', 'failed'].map((s) => (
                  <option key={s} value={s}>
                    {s ? s.charAt(0).toUpperCase() + s.slice(1).replace(/_/g, ' ') : 'Any status'}
                  </option>
                ))}
              </select>
              <Chips
                value={caseFilter}
                onChange={setCaseFilter}
                options={[{ value: 'open', label: 'Open' }, { value: 'closed', label: 'Closed' }, { value: 'all', label: 'All' }]}
              />
              <Chips
                value={scope}
                onChange={setScope}
                options={[...(node ? [{ value: 'node', label: 'This node' }] : []), { value: 'fleet', label: 'Fleet' }]}
              />
              {CAN_WRITE && (
                <button
                  className="btn sm primary"
                  onClick={create}
                  disabled={creating || !node}
                  style={{ padding: '3px 10px', fontSize: 12 }}
                >
                  {creating ? 'queuing…' : '+ Trigger Investigation'}
                </button>
              )}
            </div>
          }
          right={
            <span
              style={{
                background: 'rgba(20, 23, 27, 0.8)',
                border: '1px solid #3C3C3C',
                borderRadius: 5,
                padding: '2px 8px',
                color: '#4CAF50',
                fontWeight: 600,
                fontSize: 12,
              }}
            >
              {items.length} JOBS{fast ? ' • LIVE' : ''}
            </span>
          }
        >
          {state.error && <ErrorLine>{state.error}</ErrorLine>}
          {state.loading && !state.data ? (
            <Empty><Spinner /> loading jobs…</Empty>
          ) : (
            <div className="box-scroll" style={{ maxHeight: 'calc(100vh - 210px)' }}>
              <DataTable
                columns={cols}
                rows={items}
                rowKey={(r) => r.id}
                onRowClick={(r) => setSelected(r.id)}
                selectedKey={selected}
                initialSort={{ key: 'id', dir: 'desc' }}
                empty="No investigations yet. Alerts and anomalies trigger one automatically."
              />
            </div>
          )}
        </Box>

        {/* Right Box: Selected Job Details */}
        <Box
          title={current ? `INCIDENT INVESTIGATION #${current.id}` : 'JOB DETAILS'}
          right={current ? <Badge tone={statusTone(current.status)}>{current.status}</Badge> : ''}
        >
          {!current ? (
            <Empty>Select an investigation to view incident evidence.</Empty>
          ) : (
            <div className="box-scroll" style={{ maxHeight: 'calc(100vh - 210px)' }}>
              <PipelineLinks key={current.id} investigation={current} refreshMs={refreshMs} />
              <div className="investigation-summary-detail">
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))',
                  gap: 10,
                  marginBottom: 12,
                  background: 'rgba(6, 12, 8, 0.6)',
                  border: '1px solid #2A2A2A',
                  borderRadius: 8,
                  padding: '12px 14px',
                }}
              >
                <div>
                  <div style={{ fontSize: 12, color: '#B5B5B5', }}>Target host</div>
                  <div
                    style={{
                      color: '#FFFFFF',
                      fontWeight: 600,
                      fontSize: 13,
                      marginTop: 2,
                      fontFamily: 'JetBrains Mono, monospace',
                      cursor: onPivot ? 'pointer' : 'default',
                      textDecoration: onPivot ? 'underline' : 'none',
                      textUnderlineOffset: '3px',
                    }}
                    {...clickable(() => {
                      const target = current.node_hostname || (node ? node.hostname : '');
                      if (target && onPivot) onPivot(target, 'Domain');
                    })}
                    title={onPivot ? 'Correlate in Pivot Forensic Drawer' : undefined}
                  >
                    {current.node_hostname || (node ? node.hostname : `Node #${current.node_id}`)}
                  </div>
                </div>
                <div>
                  <div style={{ fontSize: 12, color: '#B5B5B5', }}>Host IP / endpoint</div>
                  <div style={{ color: '#FFFFFF', fontSize: 12, fontWeight: 600, fontFamily: 'JetBrains Mono, monospace', marginTop: 2 }}>
                    {current.node_ip || (node && node.collector_url ? node.collector_url.replace(/^https?:\/\//, '').replace(/:\d+.*$/, '') : '—')}
                  </div>
                </div>
                <div>
                  <div style={{ fontSize: 12, color: '#B5B5B5', }}>Trigger</div>
                  <div style={{ color: '#fff', fontWeight: 600, fontSize: 13, marginTop: 2 }}>{describeTrigger(current)}</div>
                </div>
                <div>
                  <div style={{ fontSize: 12, color: '#B5B5B5', }}>Job ID</div>
                  <div style={{ color: '#FFFFFF', fontSize: 12, fontFamily: 'JetBrains Mono, monospace', marginTop: 2 }}>
                    {current.job_id ? current.job_id.slice(0, 16) + '…' : '—'}
                  </div>
                </div>
                <div>
                  <div style={{ fontSize: 12, color: '#B5B5B5', }}>Queued at</div>
                  <div style={{ color: '#FFFFFF', fontSize: 12, marginTop: 2 }}>{formatDateTime(current.queued_at)}</div>
                </div>
                <div>
                  <div style={{ fontSize: 12, color: '#B5B5B5', }}>Completed at</div>
                  <div style={{ color: '#FFFFFF', fontSize: 12, marginTop: 2 }}>{formatDateTime(current.completed_at)}</div>
                </div>
                <div>
                  <div style={{ fontSize: 12, color: '#B5B5B5', }}>Queue delay</div>
                  <div style={{ color: '#4CAF50', fontWeight: 600, fontSize: 12, marginTop: 2 }}>
                    {current.queue_delay_ms === null || current.queue_delay_ms === undefined ? '—' : formatDuration(current.queue_delay_ms)}
                  </div>
                </div>
                <div>
                  <div style={{ fontSize: 12, color: '#B5B5B5', }}>Progress</div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginTop: 2 }}>
                    <div className="pbar" style={{ width: 80 }}>
                      <i style={{ width: `${current.progress}%`, background: current.status === 'failed' ? 'var(--red)' : '#4CAF50' }} />
                    </div>
                    <span style={{ color: '#fff', fontWeight: 600, fontSize: 12 }}>{current.progress}%</span>
                  </div>
                </div>
              </div>

              {current.error_code && <ErrorLine>{current.error_code}: {current.error_message}</ErrorLine>}
              {current.summary && (
                <div style={{ fontSize: 12.5, color: '#FFFFFF', lineHeight: 1.5, margin: '8px 0' }}>
                  {current.summary}
                </div>
              )}
              <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap', margin: '8px 0 12px', fontSize: 12.5, color: '#FFFFFF' }}>
                <Badge tone={caseTone(current.case_status)}>{caseLabel(current.case_status)}</Badge>
                <span style={{ overflowWrap: 'anywhere' }}>Assigned to {current.assignee || 'nobody'}{(current.tags || []).length ? ` · ${current.tags.join(', ')}` : ''}</span>
                {onOpenCase && <button type="button" className="btn sm" onClick={() => onOpenCase(current.id)}>Open case</button>}
              </div>
              <Evidence inv={current} />

              {current.raw_output && (
                <details style={{ marginTop: 14 }}>
                  <summary style={{ color: '#B5B5B5', fontSize: 12, cursor: 'pointer', userSelect: 'none' }}>
                    ▸ View Raw JSON Evidence
                  </summary>
                  <pre className="pre" style={{ marginTop: 6, maxHeight: 250, fontSize: 12 }}>
                    {JSON.stringify(current.raw_output, null, 2)}
                  </pre>
                </details>
              )}
              </div>

              {/* Bottom Right Actions */}
              {CAN_WRITE && (
                <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: 24, paddingTop: 14, borderTop: '1px solid #2A2A2A' }}>
                  <button
                    type="button"
                    onClick={() => setPendingDelete(current)}
                    className="btn-quiet-danger"
                    title="Permanently delete this investigation"
                  >
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="#FF5252" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                      <polyline points="3 6 5 6 21 6"/>
                      <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/>
                      <line x1="10" y1="11" x2="10" y2="17"/>
                      <line x1="14" y1="11" x2="14" y2="17"/>
                    </svg>
                    <span>Delete Investigation</span>
                  </button>
                </div>
              )}
            </div>
          )}
        </Box>
      </div>

      <DeleteInvestigationModal
        isOpen={Boolean(pendingDelete)}
        onClose={() => setPendingDelete(null)}
        investigation={pendingDelete}
        hostname={pendingDelete ? (pendingDelete.node_hostname || (fleet?.data?.nodes || []).find((n) => n.id === pendingDelete.node_id)?.hostname) : undefined}
        onSuccess={(deletedId) => {
          if (selected === deletedId) setSelected(null);
          state.refresh();
        }}
        onToast={onToast}
      />
    </>
  );
}
