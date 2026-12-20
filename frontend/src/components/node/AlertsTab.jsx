import { useEffect, useState } from 'react';
import { Check, CheckCheck, Download, FileDown, Layers, Shield, Sliders } from 'lucide-react';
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
      <button
        className="btn sm"
        onClick={() => onInvestigate(null, null, existing)}
        title="Open the linked investigation"
        style={{
          background: 'rgba(76, 175, 80, 0.12)',
          borderColor: '#4D4D4D',
          color: '#4CAF50',
          fontWeight: 600,
          borderRadius: 4,
          padding: '2px 8px',
        }}
      >
        inv #{existing}
      </button>
    );
  }
  if (!CAN_WRITE) return null;
  return (
    <button
      className="btn sm"
      onClick={() => onInvestigate(type, id)}
      style={{
        background: '#212121',
        borderColor: '#3C3C3C',
        color: '#B5B5B5',
        borderRadius: 4,
        padding: '2px 8px',
      }}
    >
      investigate
    </button>
  );
}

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
      title="Active alerts"
      hot
      right={
        <span
          style={{
            background: list.length > 0 ? 'rgba(255, 82, 82, 0.2)' : 'rgba(76, 175, 80, 0.12)',
            border: `1px solid ${list.length > 0 ? '#FF5252' : '#4D4D4D'}`,
            borderRadius: 5,
            padding: '2px 8px',
            color: list.length > 0 ? '#FF5252' : '#4CAF50',
            fontWeight: 600,
            fontSize: 12,
          }}
        >
          {list.length} {list.length === 1 ? 'Alert firing' : 'Alerts firing'}
        </span>
      }
    >
      {err && <ErrorLine>{err}</ErrorLine>}
      {list.length === 0 && !err ? (
        <div
          style={{
            background: 'rgba(6, 12, 8, 0.6)',
            border: '1px solid #2A2A2A',
            borderRadius: 8,
            padding: '14px 16px',
            color: '#B5B5B5',
            fontSize: 12,
            display: 'flex',
            alignItems: 'center',
            gap: 10,
          }}
        >
          <Check size={14} strokeWidth={1.5} color="#4CAF50" aria-hidden="true" />
          <span>No WARNING or CRITICAL alert is currently firing on this node.</span>
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
          {list.map((a) => {
            const isCrit = (a.status || '').toUpperCase() === 'CRITICAL';
            return (
              <div
                key={a.id}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: 12,
                  padding: '8px 12px',
                  background: isCrit ? 'rgba(255, 82, 82, 0.08)' : 'rgba(245, 158, 11, 0.08)',
                  border: `1px solid ${isCrit ? '#ef444444' : '#f59e0b44'}`,
                  borderRadius: 6,
                  flexWrap: 'wrap',
                }}
              >
                <Badge tone={severityTone(a.status)}>{a.status}</Badge>
                <b style={{ color: '#fff', fontSize: 12.5 }}>{a.alert_name}</b>
                <span style={{ color: '#B5B5B5', fontFamily: 'JetBrains Mono, monospace', fontSize: 12 }}>
                  {a.chart}
                </span>
                <span style={{ color: '#FFFFFF', fontWeight: 600, fontFamily: 'JetBrains Mono, monospace' }}>
                  {formatAlertValue(a.value, a.units)}
                </span>
                <span className="grow" />
                <span style={{ color: '#B5B5B5', fontSize: 12 }} title={formatDateTime(a.received_at)}>
                  {formatRelative(a.received_at)}
                </span>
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
      onToast?.(`Acknowledged ${result.acknowledged_count} alert(s)`);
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
      const res = await api.exportEvents(format, { node_id: params.node_id });
      const blob = new Blob([JSON.stringify(res, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `palantir-events-${format}-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
      const cut = res.truncated || res.x_palantir_truncated;
      onToast?.(cut ? `Exported the newest alerts as ${format.toUpperCase()}; older ones matched too and were left out` : `Exported events feed as ${format.toUpperCase()}`, cut);
    } catch (err) {
      onToast?.(err.message || 'Failed to export events', true);
    } finally {
      setExporting(false);
    }
  }

  return (
    <>
      <Box
        title="Events & anomaly timeline"
        controls={
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <Chips
              value={type}
              onChange={setType}
              options={[
                { value: 'all', label: 'All' },
                { value: 'alert', label: 'Alerts' },
                { value: 'anomaly', label: 'Anomalies' },
              ]}
            />
            {type !== 'anomaly' && (
              <select
                aria-label="Filter by severity"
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
                value={severity}
                onChange={(e) => setSeverity(e.target.value)}
              >
                <option value="">Any severity</option>
                <option value="CRITICAL">Critical</option>
                <option value="WARNING">Warning</option>
                <option value="CLEAR">Clear</option>
              </select>
            )}
            <Chips
              value={scope}
              onChange={setScope}
              options={[...(node ? [{ value: 'node', label: 'This node' }] : []), { value: 'fleet', label: 'Fleet' }]}
            />

            <button
              type="button"
              className="btn sm"
              onClick={() => setRuleMatrixOpen(true)}
              style={{
                background: '#212121',
                border: '1px solid #3C3C3C',
                color: '#2196F3',
                fontWeight: 600,
                borderRadius: 4,
                display: 'inline-flex',
                alignItems: 'center',
                gap: 5,
                fontSize: 12,
                padding: '2px 8px',
                cursor: 'pointer',
              }}
              title="What the server checks"
            >
              <Shield size={12} aria-hidden="true" />
              <span>Detection rules</span>
            </button>

            <button
              type="button"
              className="btn sm"
              onClick={() => handleExportEvents('stix')}
              disabled={exporting}
              style={{
                background: '#212121',
                border: '1px solid #3C3C3C',
                color: '#B5B5B5',
                borderRadius: 4,
                display: 'inline-flex',
                alignItems: 'center',
                gap: 5,
                fontSize: 12,
                padding: '2px 8px',
                cursor: 'pointer',
              }}
              title="The newest 100 alerts as a STIX 2.1 bundle"
            >
              <FileDown size={12} aria-hidden="true" />
              <span>{exporting ? 'Exporting…' : 'STIX 2.1'}</span>
            </button>
            <button
              type="button"
              className="btn sm"
              onClick={() => handleExportEvents('json')}
              disabled={exporting}
              style={{ background: '#212121', border: '1px solid #3C3C3C', color: '#B5B5B5', borderRadius: 4, display: 'inline-flex', alignItems: 'center', gap: 5, fontSize: 12, padding: '2px 8px', cursor: 'pointer', whiteSpace: 'nowrap' }}
              title="The newest 100 alerts as JSON"
            >
              <FileDown size={12} aria-hidden="true" />
              <span>JSON</span>
            </button>

            {selectedAlertIds.size > 0 && CAN_WRITE && (
              <button
                type="button"
                className="btn sm primary"
                onClick={handleAcknowledgeSelected}
                disabled={acknowledging}
                style={{
                  background: '#2196F3',
                  color: '#1E1E1E',
                  fontWeight: 600,
                  borderRadius: 4,
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: 5,
                  fontSize: 12,
                  padding: '2px 10px',
                  cursor: 'pointer',
                }}
              >
                <CheckCheck size={13} />
                <span>Acknowledge ({selectedAlertIds.size})</span>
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
            {all.length}{hasMore ? '+' : ''} EVENTS
          </span>
        }
      >
        {first.error && <ErrorLine>{first.error}</ErrorLine>}
        {first.loading && !first.data ? (
          <Empty><Spinner /> loading events…</Empty>
        ) : all.length === 0 ? (
          <div
            style={{
              background: 'rgba(6, 12, 8, 0.6)',
              border: '1px solid #2A2A2A',
              borderRadius: 8,
              padding: '16px 18px',
              color: '#B5B5B5',
              fontSize: 12,
              lineHeight: 1.6,
            }}
          >
            <div style={{ color: '#B5B5B5', fontWeight: 600, marginBottom: 4 }}>
              No events match current filter.
            </div>
            <div>
              • <b>Alert events</b> are recorded when threshold triggers transition (WARNING / CRITICAL / CLEAR).<br />
              • <b>Anomaly records</b> are saved when the multi-context engine detects concurrent deviant metrics across evaluation cycles.
            </div>
          </div>
        ) : (
          <div
            className="box-scroll"
            style={{
              maxHeight: 'calc(100vh - 230px)',
              border: '1px solid #2A2A2A',
              borderRadius: 8,
              background: 'rgba(6, 12, 8, 0.6)',
              overflowY: 'auto',
              marginTop: 4,
            }}
          >
            <table className="tbl">
              <thead>
                <tr>
                  <th style={{ width: 36, textAlign: 'center' }}>
                    <input
                      type="checkbox"
                      aria-label="Select all alerts not yet acknowledged"
                      disabled={!CAN_WRITE || acknowledgeable(all).length === 0}
                      checked={selectedAlertIds.size > 0 && selectedAlertIds.size === acknowledgeable(all).length}
                      onChange={(e) => {
                        if (e.target.checked) {
                          setSelectedAlertIds(new Set(acknowledgeable(all).map((x) => x.id)));
                        } else {
                          setSelectedAlertIds(new Set());
                        }
                      }}
                    />
                  </th>
                  <th>Timestamp</th>
                  {scope === 'fleet' && <th>Host</th>}
                  <th>Type</th>
                  <th>Level / score</th>
                  <th>Incident context & value</th>
                  <th style={{ width: 100 }} />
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
                    <td style={{ color: '#B5B5B5', fontFamily: 'JetBrains Mono, monospace', fontSize: 12 }} title={formatRelative(e.occurred_at)}>
                      {formatDateTime(e.occurred_at)}
                    </td>
                    {scope === 'fleet' && (
                      <td
                        style={{
                          color: '#FFFFFF',
                          fontWeight: 600,
                          cursor: onPivot ? 'pointer' : 'default',
                          textDecoration: onPivot ? 'underline' : 'none',
                          textUnderlineOffset: '3px',
                        }}
                        title={onPivot ? 'Correlate in Pivot Forensic Drawer' : undefined}
                      >
                        {onPivot ? <button type="button" className="cell-button" aria-label={`Look up ${e.hostname} across captures`} onClick={(ev) => { ev.stopPropagation(); onPivot(e.hostname, 'Domain'); }}>{e.hostname}</button> : e.hostname}
                      </td>
                    )}
                    <td>
                      <span
                        style={{
                          color: '#B5B5B5',
                          fontWeight: 600,
                          fontSize: 12,
                        }}
                      >
                        {e.event_type}
                      </span>
                    </td>
                    <td>
                      {e.event_type === 'alert' ? (
                        <Badge tone={severityTone(e.severity)}>{e.severity}</Badge>
                      ) : (
                        <Badge tone="fg">{Math.round(scoreToPercent(e.max_score) || 0)}%</Badge>
                      )}
                    </td>
                    <td style={{ maxWidth: 560 }}>
                      {e.event_type === 'alert' ? (
                        <>
                          <b style={{ color: '#fff' }}>{e.alert_name}</b>{' '}
                          <span style={{ color: '#B5B5B5', fontFamily: 'JetBrains Mono, monospace' }}>{e.chart}</span>{' '}
                          <span style={{ color: '#FFFFFF', fontWeight: 600 }}>{formatAlertValue(e.value, e.units)}</span>
                        </>
                      ) : (
                        <span title={JSON.stringify(e.scores)} style={{ color: '#FFFFFF' }}>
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
              <div style={{ padding: '8px 12px', borderTop: '1px solid #2A2A2A' }}>
                <button
                  className="btn primary sm"
                  onClick={loadMore}
                  disabled={loadingMore}
                  style={{ padding: '4px 12px' }}
                >
                  {loadingMore ? 'loading older events…' : 'Load Older Events'}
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
