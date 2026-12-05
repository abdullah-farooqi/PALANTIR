import { useEffect, useState } from 'react';
import { Check, CheckCheck, Download, FileDown, Shield } from 'lucide-react';
import { api } from '../../api';
import { usePolling } from '../../hooks/usePolling';
import { Badge, Box, Chips, Empty, ErrorLine, Spinner } from '../ui/ui';
import NodeHeaderNav from '../layout/NodeHeaderNav';
import RuleMatrixModal from '../settings/RuleMatrixModal';
import { CAN_WRITE } from '../../lib/role';
import { severityTone } from '../../lib/events';
import { acknowledgeable } from '../../lib/a11y';
import { formatAlertValue, formatDateTime, formatRelative, scoreToPercent } from '../../lib/format';

function InvestigateBtn({ onInvestigate, type, id, existing }) {
  if (existing) {
    return (
      <button className="evt-link" onClick={() => onInvestigate(null, null, existing)} title="Open the linked investigation">
        Investigation #{existing}
      </button>
    );
  }
  if (!CAN_WRITE) return null;
  return <button className="ev-action" onClick={() => onInvestigate(type, id)}>Investigate</button>;
}

const sevLabel = (s) => (s ? s.charAt(0) + s.slice(1).toLowerCase() : '—');

// ------------------------------------------------------------------ [1] active alerts (per node)
function ActiveAlerts({ state, onInvestigate, onPivot }) {
  const list = Array.isArray(state.data?.active)
    ? state.data.active
    : Array.isArray(state.data)
      ? state.data
      : [];
  const err = state.data && state.data.errors && state.data.errors.active;

  return (
    <Box
      title="Firing now"
      right={<span className={list.length ? 'evt-count is-bad' : 'evt-count'}>{list.length ? `${list.length} firing` : 'None firing'}</span>}
    >
      {err && <ErrorLine>{err}</ErrorLine>}
      {list.length === 0 && !err ? (
        <p className="ev-calm"><Check size={14} aria-hidden="true" /> No warning or critical alert is firing on this host.</p>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
          {list.map((a) => {
            const isCrit = (a.status || '').toUpperCase() === 'CRITICAL';
            return (
              <div key={a.id} className={`ev-firing ${isCrit ? 'is-crit' : ''}`}>
                <Badge tone={severityTone(a.status)}>{sevLabel(a.status)}</Badge>
                <b>{a.alert_name}</b>
                <span className="cell-mono inv-dim">{a.chart}</span>
                <span className="cell-mono">{formatAlertValue(a.value, a.units)}</span>
                <span className="grow" />
                <span className="inv-dim" title={formatDateTime(a.received_at)}>{formatRelative(a.received_at)}</span>
                <InvestigateBtn onInvestigate={onInvestigate} type="alert" id={a.id} existing={a.investigation_id} />
              </div>
            );
          })}
        </div>
      )}
    </Box>
  );
}

// ------------------------------------------------------------------ [2] event feed (/events, cursor paged)
function EventFeed({ node, scope, setScope, onInvestigate, refreshMs, onPivot, onToast }) {
  const [type, setType] = useState('all');
  const [severity, setSeverity] = useState('');
  const [more, setMore] = useState([]);
  const [loadingMore, setLoadingMore] = useState(false);
  const [moreError, setMoreError] = useState('');

  const [ruleMatrixOpen, setRuleMatrixOpen] = useState(false);
  const [selectedAlertIds, setSelectedAlertIds] = useState(new Set());
  const [acknowledging, setAcknowledging] = useState(false);
  const [exporting, setExporting] = useState(false);

  const params = {
    event_type: type,
    severity: type === 'anomaly' ? '' : severity,
    node_id: scope === 'node' && node ? node.id : '',
    limit: 100,
  };
  const key = JSON.stringify(params);
  const first = usePolling(() => api.getEvents(params), [key], refreshMs, true);
  useEffect(() => { setMore([]); setMoreError(''); setSelectedAlertIds(new Set()); }, [key]);

  const items = first.data ? first.data.items : [];
  const seen = new Set(items.map((e) => `${e.event_type}-${e.id}`));
  const all = items.concat(more.filter((e) => !seen.has(`${e.event_type}-${e.id}`)));
  const lastCursor = more.length > 0 ? more.cursor : first.data && first.data.next_cursor;
  const hasMore = more.length > 0 ? more.hasMore : first.data && first.data.has_more;

  async function loadMore() {
    setLoadingMore(true);
    setMoreError('');
    try {
      const page = await api.getEvents({ ...params, cursor: lastCursor });
      const merged = more.concat(page.items);
      merged.cursor = page.next_cursor;
      merged.hasMore = page.has_more;
      setMore(merged);
    } catch (err) {
      setMoreError(err.message);
    } finally {
      setLoadingMore(false);
    }
  }

  async function handleAcknowledgeSelected() {
    if (selectedAlertIds.size === 0) return;
    setAcknowledging(true);
    try {
      const ids = Array.from(selectedAlertIds);
      const result = await api.acknowledgeEvents(ids);
      onToast?.(`Acknowledged ${result.acknowledged_count} ${result.acknowledged_count === 1 ? "alert" : "alerts"}`);
      setMore([]);  // older pages are reloaded so their state is current
      setSelectedAlertIds(new Set());
      first.refresh();
    } catch (err) {
      onToast?.(err.message || 'Failed to acknowledge events', true);
    } finally {
      setAcknowledging(false);
    }
  }

  async function handleExportEvents(format = 'stix') {
    setExporting(true);
    try {
      const res = await api.exportEvents(format);
      const blob = new Blob([JSON.stringify(res, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `palantir-events-${format}-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
      onToast?.(`Exported events feed as ${format.toUpperCase()}`);
    } catch (err) {
      onToast?.(err.message || 'Failed to export events', true);
    } finally {
      setExporting(false);
    }
  }

  const ackable = acknowledgeable(all);

  return (
    <>
      <div className="evt-toolbar">
        <div className="ev-filters">
          <Chips value={type} onChange={setType} options={[{ value: 'all', label: 'All' }, { value: 'alert', label: 'Alerts' }, { value: 'anomaly', label: 'Anomalies' }]} />
          {type !== 'anomaly' && (
            <select aria-label="Severity" className="evt-select" value={severity} onChange={(e) => setSeverity(e.target.value)}>
              <option value="">Any severity</option>
              <option value="CRITICAL">Critical</option>
              <option value="WARNING">Warning</option>
              <option value="CLEAR">Clear</option>
            </select>
          )}
          {node && (
            <span className="ev-group" role="group" aria-label="Hosts">
              <span className="ev-group-label">Host</span>
              <Chips value={scope} onChange={setScope} options={[{ value: 'node', label: node.hostname }, { value: 'fleet', label: 'All hosts' }]} />
            </span>
          )}
        </div>
        <div className="evt-actions">
          <button type="button" className="ev-action" onClick={() => setRuleMatrixOpen(true)} title="What the server checks and when it raises an alert">
            <Shield size={13} aria-hidden="true" /> Detection rules
          </button>
          <button type="button" className="ev-action" onClick={() => handleExportEvents('stix')} disabled={exporting} title="Download the newest 100 alerts as a STIX 2.1 bundle">
            <FileDown size={13} aria-hidden="true" /> {exporting ? 'Exporting…' : 'Export STIX'}
          </button>
          <button type="button" className="ev-action" onClick={() => handleExportEvents('json')} disabled={exporting} title="Download the newest 100 alerts as JSON">
            <Download size={13} aria-hidden="true" /> Export JSON
          </button>
        </div>
      </div>

      <Box
        title={type === 'anomaly' ? 'Anomalies' : type === 'alert' ? 'Alerts' : 'Alerts and anomalies'}
        right={<span className="evt-count">{all.length}{hasMore ? '+' : ''} {all.length === 1 ? 'event' : 'events'}</span>}
      >
        {CAN_WRITE && selectedAlertIds.size > 0 && (
          <div className="ev-selbar" role="status">
            <span>{selectedAlertIds.size} selected</span>
            <button type="button" className="ev-primary" onClick={handleAcknowledgeSelected} disabled={acknowledging}>
              <CheckCheck size={13} aria-hidden="true" /> {acknowledging ? 'Acknowledging…' : `Acknowledge ${selectedAlertIds.size}`}
            </button>
            <button type="button" className="ev-action" onClick={() => setSelectedAlertIds(new Set())}>Clear selection</button>
          </div>
        )}
        {first.error && <ErrorLine>{first.error}</ErrorLine>}
        {first.loading && !first.data ? (
          <Empty><Spinner /> Loading events…</Empty>
        ) : all.length === 0 ? (
          <div className="evt-empty">
            <b>No events match these filters.</b>
            <span>Alerts are recorded when a metric crosses a warning or critical threshold, and again when it clears. Anomalies are recorded when several metrics move unusually at the same time.</span>
          </div>
        ) : (
          <div className="evt-table">
            <table className="tbl">
              <thead>
                <tr>
                  <th style={{ width: 36, textAlign: 'center' }}>
                    <input
                      type="checkbox"
                      aria-label="Select all alerts not yet acknowledged"
                      disabled={!CAN_WRITE || ackable.length === 0}
                      checked={selectedAlertIds.size > 0 && selectedAlertIds.size === ackable.length}
                      onChange={(e) => {
                        if (e.target.checked) {
                          setSelectedAlertIds(new Set(ackable.map((x) => x.id)));
                        } else {
                          setSelectedAlertIds(new Set());
                        }
                      }}
                    />
                  </th>
                  <th scope="col">Time</th>
                  {scope === 'fleet' && <th scope="col">Host</th>}
                  <th scope="col">Severity</th>
                  <th scope="col">What happened</th>
                  <th scope="col"><span className="sr-only">Investigation</span></th>
                </tr>
              </thead>
              <tbody>
                {all.map((e) => (
                  <tr key={`${e.event_type}-${e.id}`}>
                    <td style={{ textAlign: 'center' }}>
                      {e.event_type === 'alert' && !e.acknowledged_at && (
                      <input
                        type="checkbox"
                        aria-label={`Select alert ${e.alert_name} on ${e.hostname}, ${formatDateTime(e.occurred_at)}`}
                        disabled={!CAN_WRITE}
                        checked={selectedAlertIds.has(e.id)}
                        onChange={(ev) => {
                          ev.stopPropagation();
                          setSelectedAlertIds((prev) => {
                            const next = new Set(prev);
                            if (next.has(e.id)) next.delete(e.id);
                            else next.add(e.id);
                            return next;
                          });
                        }}
                      />
                      )}
                      {e.acknowledged_at && <span title={`Acknowledged ${formatDateTime(e.acknowledged_at)}`} aria-label={`Acknowledged ${formatDateTime(e.acknowledged_at)}`} role="img"><Check size={14} strokeWidth={1.5} /></span>}
                    </td>
                    <td className="cell-mono inv-dim" title={formatRelative(e.occurred_at)}>
                      {formatDateTime(e.occurred_at)}
                    </td>
                    {scope === 'fleet' && (
                      <td>
                        {onPivot ? <button type="button" className="ev-host" title="Look this host up across logs, alerts and captures" onClick={(ev) => { ev.stopPropagation(); onPivot(e.hostname, 'Domain'); }}>{e.hostname}</button> : e.hostname}
                      </td>
                    )}
                    <td>
                      {e.event_type === 'alert' ? (
                        <Badge tone={severityTone(e.severity)}>{sevLabel(e.severity)}</Badge>
                      ) : (
                        <Badge tone="purple">Anomaly {Math.round(scoreToPercent(e.max_score) || 0)}%</Badge>
                      )}
                    </td>
                    <td style={{ maxWidth: 560 }}>
                      {e.event_type === 'alert' ? (
                        <>
                          <b className="ev-name">{e.alert_name}</b>{' '}
                          <span className="cell-mono inv-dim">{e.chart}</span>{' '}
                          <span className="cell-mono">{formatAlertValue(e.value, e.units)}</span>
                        </>
                      ) : (
                        <span title={JSON.stringify(e.scores)}>
                          {(e.contexts || []).slice(0, 4).map((c) => `${c} ${e.scores && e.scores[c] !== undefined ? `(${Math.round(scoreToPercent(e.scores[c]))}%)` : ''}`).join(' · ')}
                          {(e.contexts || []).length > 4 ? ` +${e.contexts.length - 4}` : ''}
                        </span>
                      )}
                    </td>
                    <td>
                      {(e.event_type === 'anomaly' || e.severity === 'WARNING' || e.severity === 'CRITICAL') && (
                        <InvestigateBtn
                          onInvestigate={(t, id, existing) => onInvestigate(t, id, existing, e.node_id)}
                          type={e.event_type}
                          id={e.id}
                          existing={e.investigation_id}
                        />
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {moreError && <ErrorLine>{moreError}</ErrorLine>}
            {hasMore && (
              <div className="evt-more">
                <button className="ev-action" onClick={loadMore} disabled={loadingMore}>
                  {loadingMore ? 'Loading older events…' : 'Load older events'}
                </button>
              </div>
            )}
          </div>
        )}
      </Box>

      <RuleMatrixModal
        isOpen={ruleMatrixOpen}
        onClose={() => setRuleMatrixOpen(false)}
        onToast={onToast}
      />
    </>
  );
}

export default function AlertsTab({ node, state, scope, setScope, onInvestigate, refreshMs, onBack, onChangeView, onPivot, onToast }) {
  return (
    <>
      {scope === 'node' && node && <NodeHeaderNav node={node} currentView="events" onViewChange={onChangeView} onBack={onBack} />}

      <div style={{ display: 'grid', gap: 14 }}>
        {scope === 'node' && node && <ActiveAlerts state={state} onInvestigate={onInvestigate} onPivot={onPivot} />}
        <EventFeed node={node} scope={scope} setScope={setScope} onInvestigate={onInvestigate} refreshMs={refreshMs} onPivot={onPivot} onToast={onToast} />
      </div>
    </>
  );
}
