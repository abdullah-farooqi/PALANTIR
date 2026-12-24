import { useEffect, useState } from 'react';
import { ChevronDown, ChevronRight, Pause, Play } from 'lucide-react';
import { api } from '../../api';
import { usePolling } from '../../hooks/usePolling';
import { useDebounced } from '../../hooks/useDebounced';
import { Box, Chips, Empty, ErrorLine, Spinner } from '../ui/ui';
import NodeHeaderNav from '../layout/NodeHeaderNav';
import { logTone } from '../../lib/events';
import { formatTime, formatDateTime } from '../../lib/format';

const SEVERITIES = [
  { value: '', label: 'Any severity' },
  { value: 'critical', label: 'Critical' },
  { value: 'error', label: 'Error' },
  { value: 'warning', label: 'Warning' },
  { value: 'notice', label: 'Notice' },
  { value: 'info', label: 'Info' },
  { value: 'debug', label: 'Debug' },
];

const RANGES = [
  { value: '', label: 'Any time', ms: 0 },
  { value: '15m', label: 'Last 15 min', ms: 15 * 60_000 },
  { value: '1h', label: 'Last hour', ms: 60 * 60_000 },
  { value: '6h', label: 'Last 6 hours', ms: 6 * 60 * 60_000 },
  { value: '24h', label: 'Last 24 hours', ms: 24 * 60 * 60_000 },
  { value: '7d', label: 'Last 7 days', ms: 7 * 24 * 60 * 60_000 },
];

export default function LogsTab({ node, scope, setScope, refreshMs, onBack, onChangeView }) {
  const [q, setQ] = useState('');
  const [service, setService] = useState('');
  const [source, setSource] = useState('');
  const [severity, setSeverity] = useState('');
  const [range, setRange] = useState('1h');
  const [paused, setPaused] = useState(false);
  const [more, setMore] = useState([]);
  const [moreMeta, setMoreMeta] = useState(null);
  const [loadingMore, setLoadingMore] = useState(false);
  const [open, setOpen] = useState(null);
  const dq = useDebounced(q);
  const ds = useDebounced(service);
  const rangeMs = RANGES.find((r) => r.value === range)?.ms || 0;

  const params = {
    node_id: scope === 'node' && node ? node.id : '',
    q: dq,
    service: ds,
    source,
    severity,
    limit: 200,
  };
  const key = JSON.stringify({ ...params, range });
  // The window is recomputed on every poll so "last hour" keeps rolling while the view is live.
  const windowed = () => ({ ...params, since: rangeMs ? new Date(Date.now() - rangeMs).toISOString() : '' });
  const first = usePolling(() => api.getLogs(windowed()), [key], refreshMs, !paused);
  useEffect(() => { setMore([]); setMoreMeta(null); setOpen(null); }, [key]);

  const items = first.data ? first.data.items : [];
  const seen = new Set(items.map((e) => e.id));
  const all = items.concat(more.filter((e) => !seen.has(e.id)));
  const cursor = moreMeta ? moreMeta.next_cursor : first.data && first.data.next_cursor;
  const hasMore = moreMeta ? moreMeta.has_more : first.data && first.data.has_more;
  const filtered = Boolean(q || service || source || severity || range);
  const fleet = scope === 'fleet';

  async function loadMore() {
    setLoadingMore(true);
    try {
      const page = await api.getLogs({ ...windowed(), cursor });
      setMore((m) => m.concat(page.items));
      setMoreMeta({ next_cursor: page.next_cursor, has_more: page.has_more });
    } catch (err) {
      setMoreMeta({ next_cursor: cursor, has_more: true, error: err.message });
    } finally {
      setLoadingMore(false);
    }
  }

  const toggle = (id) => setOpen(open === id ? null : id);

  return (
    <>
      {scope === 'node' && node && <NodeHeaderNav node={node} currentView="logs" onViewChange={onChangeView} onBack={onBack} />}

      <Box
        title="System logs"
        hot
        controls={
          <div className="log-toolbar">
            <input className="log-input" style={{ width: 200 }} aria-label="Search log messages" placeholder="Search messages" value={q} onChange={(e) => setQ(e.target.value)} />
            <input className="log-input" style={{ width: 130 }} aria-label="Filter logs by service" placeholder="Service" value={service} onChange={(e) => setService(e.target.value)} />
            <input className="log-input" style={{ width: 110 }} aria-label="Filter logs by source" placeholder="Source" value={source} onChange={(e) => setSource(e.target.value.trim())} />
            <select className="log-input" aria-label="Filter by severity" value={severity} onChange={(e) => setSeverity(e.target.value)}>
              {SEVERITIES.map((s) => <option key={s.value} value={s.value}>{s.label}</option>)}
            </select>
            <select className="log-input" aria-label="Time range" value={range} onChange={(e) => setRange(e.target.value)}>
              {RANGES.map((r) => <option key={r.value} value={r.value}>{r.label}</option>)}
            </select>
            <Chips value={scope} onChange={setScope} options={[...(node ? [{ value: 'node', label: 'This node' }] : []), { value: 'fleet', label: 'Fleet' }]} />
            <button type="button" className="row-action" onClick={() => setPaused(!paused)} aria-pressed={paused}>
              {paused ? <Play size={14} strokeWidth={1.5} aria-hidden="true" /> : <Pause size={14} strokeWidth={1.5} aria-hidden="true" />}
              <span>{paused ? 'Resume' : 'Pause'}</span>
            </button>
          </div>
        }
        right={
          <span className="cell-mono" style={{ color: '#B5B5B5' }}>
            {paused ? 'Paused · ' : 'Live · '}{all.length}{hasMore ? '+' : ''} lines · kept {first.data ? first.data.retention_days : '?'} days
          </span>
        }
      >
        {first.error && <ErrorLine>{first.error}</ErrorLine>}
        {moreMeta && moreMeta.error && <ErrorLine>{moreMeta.error}</ErrorLine>}
        {first.loading && !first.data ? (
          <Empty><Spinner /> Loading logs…</Empty>
        ) : all.length === 0 ? (
          <div className="log-empty">
            <strong>{filtered ? 'No log lines match these filters' : 'No log lines stored yet'}</strong>
            <p>
              {filtered
                ? 'Widen the time range or clear a filter. Search matches whole words in the message.'
                : 'The host collector reads the systemd journal where there is one, and allow-listed log files such as syslog and the audit log. If this stays empty, check the collector log source on the host.'}
            </p>
          </div>
        ) : (
          <div className="log-scroll box-scroll">
            <table className="tbl log-table">
              <thead>
                <tr>
                  <th style={{ width: 92 }}>Time</th>
                  <th style={{ width: 92 }}>Level</th>
                  {fleet && <th style={{ width: 130 }}>Host</th>}
                  <th style={{ width: 200 }}>Service</th>
                  <th>Message</th>
                </tr>
              </thead>
              <tbody>
                {all.map((e) => {
                  const tone = logTone(e.severity);
                  const expanded = open === e.id;
                  return (
                    <tr key={e.id} className={`log-row ${tone}`} onClick={() => toggle(e.id)}>
                      <td className="cell-mono" title={formatDateTime(e.event_at)}>
                        <button type="button" className="cell-button" aria-expanded={expanded} aria-label={`${expanded ? 'Hide' : 'Show'} details of the ${e.severity || ''} log line at ${formatTime(e.event_at)}`} onClick={(ev) => { ev.stopPropagation(); toggle(e.id); }}>
                          {expanded ? <ChevronDown size={12} strokeWidth={1.5} aria-hidden="true" /> : <ChevronRight size={12} strokeWidth={1.5} aria-hidden="true" />}
                          {formatTime(e.event_at)}
                        </button>
                      </td>
                      <td><span className={`log-sev ${tone}`}>{e.severity || '—'}</span></td>
                      {fleet && <td className="cell-mono">{e.hostname}</td>}
                      <td>
                        <span className="cell-mono clip" title={e.service || ''} style={{ maxWidth: 190 }}>{e.service || '—'}{e.pid ? <span style={{ color: '#B5B5B5' }}>[{e.pid}]</span> : null}</span>
                        <span className="cell-sub">{e.source}</span>
                      </td>
                      <td className="log-msg">
                        {e.message}
                        {expanded && (
                          <div className="log-fields" onClick={(ev) => ev.stopPropagation()}>
                            <dl>
                              <dt>Host</dt><dd>{e.hostname || '—'}</dd>
                              <dt>Source</dt><dd>{e.source || '—'}</dd>
                              <dt>Parser</dt><dd>{e.parser || '—'}</dd>
                              <dt>Time</dt><dd>{formatDateTime(e.event_at)}</dd>
                              {Object.entries(e.fields || {}).map(([k, v]) => (
                                <span key={k} style={{ display: 'contents' }}><dt>{k}</dt><dd>{typeof v === 'object' ? JSON.stringify(v) : String(v)}</dd></span>
                              ))}
                            </dl>
                          </div>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>

            {hasMore && (
              <div className="log-more">
                <button type="button" className="row-action" onClick={loadMore} disabled={loadingMore}>
                  <span>{loadingMore ? 'Loading older lines…' : 'Load older lines'}</span>
                </button>
              </div>
            )}
          </div>
        )}
      </Box>
    </>
  );
}
