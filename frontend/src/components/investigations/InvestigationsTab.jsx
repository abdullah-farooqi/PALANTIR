import { useEffect, useState } from 'react';
import { api } from '../../api';
import { usePolling } from '../../hooks/usePolling';
import { Plus, Trash2 } from 'lucide-react';
import { Badge, Box, Chips, DataTable, Empty, ErrorLine, Meter, Spinner } from '../ui/ui';
import { hostAddress } from '../fleet/hostList';
import NodeHeaderNav from '../layout/NodeHeaderNav';
import PipelineLinks from '../evidence/PipelineLinks';
import DeleteInvestigationModal from '../modals/DeleteInvestigationModal';
import { CAN_WRITE } from '../../lib/role';
import { describeTrigger, severityTone, statusTone } from '../../lib/events';
import { formatDateTime, formatDuration, formatRelative, formatNumber, formatBytes, scoreToPercent } from '../../lib/format';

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

const titleCase = (v) => (v ? String(v).charAt(0).toUpperCase() + String(v).slice(1).replace(/_/g, ' ') : '—');
const triggerLabel = (inv) => titleCase(describeTrigger(inv));

function Section({ title, children }) {
  return (
    <section className="invd-section">
      <h3 className="inv-heading">{title}</h3>
      {children}
    </section>
  );
}

function Evidence({ inv }) {
  const out = inv.raw_output;
  if (!out || !out.evidence) return null;
  const ev = out.evidence;
  const alerts = ev.active_alerts || [];
  const anomalies = ev.recent_anomalies || [];

  return (
    <>
      <Section title="Telemetry at the time">
        <div className="invd-metrics">
          {(ev.latest_metrics || []).map((m, i) => {
            const entries = Object.entries(m.metrics || {});
            return (
              <div key={i} className="invd-metric-group">
                <span className="invd-metric-cat">{m.category === 'vms' ? 'Virtual machines' : titleCase(m.category)}</span>
                {entries.length ? (
                  <dl>
                    {entries.map(([k, v]) => {
                      const f = formatMetricValue(k, v);
                      return <div key={k}><dt>{f.label}</dt><dd>{f.value}</dd></div>;
                    })}
                  </dl>
                ) : <span className="inv-dim">No values</span>}
              </div>
            );
          })}
        </div>
      </Section>

      <Section title={`Other alerts firing (${alerts.length})`}>
        {alerts.length === 0 ? <p className="inv-dim invd-none">None.</p> : (
          <ul className="invd-list">
            {alerts.map((a) => (
              <li key={a.id}><Badge tone={severityTone(a.severity)}>{titleCase(String(a.severity || '').toLowerCase())}</Badge><b>{a.alert_name}</b><span className="cell-mono inv-dim">{a.chart}</span></li>
            ))}
          </ul>
        )}
      </Section>

      <Section title={`Recent anomalies (${anomalies.length})`}>
        {anomalies.length === 0 ? <p className="inv-dim invd-none">None.</p> : (
          <ul className="invd-list">
            {anomalies.map((a) => (
              <li key={a.id}><span className="cell-mono inv-dim">{formatDateTime(a.detected_at)}</span><Badge tone="purple">{Math.round(scoreToPercent(a.max_score))}%</Badge><span>{(a.contexts || []).join(', ')}</span></li>
            ))}
          </ul>
        )}
      </Section>
    </>
  );
}

export default function InvestigationsTab({ node, scope, setScope, refreshMs, focusId, onToast, onBack, onChangeView, fleet, onPivot }) {
  const [status, setStatus] = useState('');
  const [selected, setSelected] = useState(null);
  const [creating, setCreating] = useState(false);
  const [pendingDelete, setPendingDelete] = useState(null);

  const params = { node_id: scope === 'node' && node ? node.id : '', status, limit: 100 };
  const key = JSON.stringify(params);
  // Poll quickly while something is queued/running so progress feels live.
  const [fast, setFast] = useState(false);
  const state = usePolling(() => api.searchInvestigations(params), [key], fast ? Math.min(3000, refreshMs || 3000) : refreshMs, true);
  const items = state.data ? state.data.items : [];
  useEffect(() => { setFast(items.some((i) => i.status === 'queued' || i.status === 'running')); }, [items]);
  useEffect(() => { if (focusId) setSelected(focusId); }, [focusId]);
  useEffect(() => { if (!selected && items.length > 0) setSelected(items[0].id); }, [items, selected]);

  const current = items.find((i) => i.id === selected) || null;

  async function create() {
    if (!node) return;
    setCreating(true);
    try {
      const inv = await api.triggerInvestigation(node.id, 'manual');
      onToast(`Investigation #${inv.id} started`);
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
  const statusLabel = (r) => (r.status === 'running' ? `Running ${r.progress}%` : titleCase(r.status));

  const cols = [
    { key: 'id', label: 'ID', num: true, render: (r) => <span className="cell-mono">#{r.id}</span> },
    ...(scope === 'fleet' ? [{ key: 'host', label: 'Host', value: getNodeName, render: (r) => getNodeName(r) }] : []),
    { key: 'status', label: 'Status', render: (r) => <Badge tone={statusTone(r.status)}>{statusLabel(r)}</Badge> },
    { key: 'trigger', label: 'Trigger', value: (r) => describeTrigger(r), render: (r) => triggerLabel(r) },
    { key: 'queued_at', label: 'Started', render: (r) => <span className="inv-dim" title={formatDateTime(r.queued_at)}>{formatRelative(r.queued_at)}</span> },
  ];

  const hostName = current ? (current.node_hostname || (node ? node.hostname : `Host #${current.node_id}`)) : '';
  const out = current?.raw_output;

  return (
    <>
      {scope === 'node' && node && <NodeHeaderNav node={node} currentView="investigations" onViewChange={onChangeView} onBack={onBack} />}

      <div className="evt-toolbar">
        <div className="ev-filters">
          <label className="hosts-sort">
            <span>Status</span>
            <select value={status} onChange={(e) => setStatus(e.target.value)}>
              {['', 'queued', 'running', 'complete', 'failed'].map((s) => <option key={s} value={s}>{s ? titleCase(s) : 'Any'}</option>)}
            </select>
          </label>
          {node && (
            <span className="ev-group" role="group" aria-label="Hosts">
              <span className="ev-group-label">Host</span>
              <Chips value={scope} onChange={setScope} options={[{ value: 'node', label: node.hostname }, { value: 'fleet', label: 'All hosts' }]} />
            </span>
          )}
        </div>
        {CAN_WRITE && node && (
          <button type="button" className="ev-primary" onClick={create} disabled={creating} title={`Collect evidence from ${node.hostname} now`}>
            <Plus size={14} aria-hidden="true" /> {creating ? 'Starting…' : 'Start investigation'}
          </button>
        )}
      </div>

      <div className="invx-layout">
        <Box
          title="Investigations"
          right={<span className="evt-count" role="status">{items.length} {items.length === 1 ? 'investigation' : 'investigations'}{fast ? ' · updating' : ''}</span>}
        >
          {state.error && <ErrorLine>{state.error}</ErrorLine>}
          {state.loading && !state.data ? (
            <Empty><Spinner /> Loading investigations…</Empty>
          ) : (
            <div className="evt-table"><DataTable
              columns={cols}
              rows={items}
              rowKey={(r) => r.id}
              onRowClick={(r) => setSelected(r.id)}
              selectedKey={selected}
              initialSort={{ key: 'id', dir: 'desc' }}
              empty={status ? 'No investigations with this status.' : 'No investigations yet. Warning and critical alerts start one automatically.'}
            /></div>
          )}
        </Box>

        <Box
          title={current ? `Investigation #${current.id}` : 'Investigation'}
          right={current ? <Badge tone={statusTone(current.status)}>{statusLabel(current)}</Badge> : ''}
        >
          {!current ? (
            <Empty>Select an investigation in the list to see its evidence.</Empty>
          ) : (
            <div className="invd">
              {current.error_code && <ErrorLine>{current.error_code}: {current.error_message}</ErrorLine>}
              {current.summary && <p className="invd-summary">{current.summary}</p>}
              {out?.assessment && (
                <p className="invd-assess">
                  <b>Result:</b> {titleCase(out.assessment.result)}
                  {out.assessment.root_cause_inferred === false && <span className="inv-dim"> · evidence collected, no root cause was inferred automatically</span>}
                </p>
              )}

              <dl className="invd-facts">
                <div><dt>Host</dt><dd>{onPivot ? <button type="button" className="ev-host" title="Look this host up across logs, alerts and captures" onClick={() => onPivot(hostName, 'Domain')}>{hostName}</button> : hostName}</dd></div>
                <div><dt>Address</dt><dd className="cell-mono">{current.node_ip || (node ? hostAddress(node.collector_url) : '—')}</dd></div>
                <div><dt>Trigger</dt><dd>
                  {triggerLabel(current)}
                  {out?.trigger?.alert_name && <> · <b>{out.trigger.alert_name}</b> <span className="cell-mono inv-dim">{out.trigger.chart}</span></>}
                  {out?.trigger?.severity && <> <Badge tone={severityTone(out.trigger.severity)}>{titleCase(String(out.trigger.severity).toLowerCase())}</Badge></>}
                </dd></div>
                <div><dt>Started</dt><dd>{formatDateTime(current.queued_at)}</dd></div>
                <div><dt>Finished</dt><dd>{current.completed_at ? formatDateTime(current.completed_at) : '—'}</dd></div>
                <div><dt>Waited in queue</dt><dd>{current.queue_delay_ms == null ? '—' : formatDuration(current.queue_delay_ms)}</dd></div>
                {current.status !== 'complete' && <div><dt>Progress</dt><dd className="invd-progress"><Meter pct={current.progress} label="Progress" /> {current.progress}%</dd></div>}
                <div><dt>Job ID</dt><dd className="cell-mono clip" title={current.job_id || ''}>{current.job_id || '—'}</dd></div>
              </dl>

              <Section title="Network evidence">
                <PipelineLinks key={current.id} investigation={current} refreshMs={refreshMs} />
              </Section>

              <Evidence inv={current} />

              {current.raw_output && (
                <details className="invd-raw">
                  <summary>Raw evidence (JSON)</summary>
                  <pre className="pre">{JSON.stringify(current.raw_output, null, 2)}</pre>
                </details>
              )}

              {CAN_WRITE && (
                <div className="invd-foot">
                  <button type="button" onClick={() => setPendingDelete(current)} className="btn-quiet-danger">
                    <Trash2 size={14} aria-hidden="true" /> Delete investigation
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
        hostname={pendingDelete ? (pendingDelete.node_hostname || nodesList.find((n) => n.id === pendingDelete.node_id)?.hostname) : undefined}
        onSuccess={(deletedId) => {
          if (selected === deletedId) setSelected(null);
          state.refresh();
        }}
        onToast={onToast}
      />
    </>
  );
}
