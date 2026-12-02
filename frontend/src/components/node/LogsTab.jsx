import { useEffect, useState } from 'react';
import { api } from '../../api';
import { usePolling } from '../../hooks/usePolling';
import { useDebounced } from '../../hooks/useDebounced';
import { Badge, Box, Chips, Empty, ErrorLine, Spinner } from '../ui/ui';
import NodeHeaderNav from '../layout/NodeHeaderNav';
import { logTone } from '../../lib/events';
import { formatTime, formatDateTime } from '../../lib/format';

const SEVERITIES = [
  { value: '', label: 'Any severity' },
  { value: 'error', label: 'Error' },
  { value: 'warning', label: 'Warning' },
  { value: 'notice', label: 'Notice' },
  { value: 'info', label: 'Info' },
  { value: 'debug', label: 'Debug' },
];

export default function LogsTab({ node, scope, setScope, refreshMs, onBack, onChangeView }) {
  const [q, setQ] = useState('');
  const [service, setService] = useState('');
  const [severity, setSeverity] = useState('');
  const [paused, setPaused] = useState(false);
  const [more, setMore] = useState([]);
  const [moreMeta, setMoreMeta] = useState(null);
  const [loadingMore, setLoadingMore] = useState(false);
  const [open, setOpen] = useState(null);
  const dq = useDebounced(q);
  const ds = useDebounced(service);

  const params = {
    node_id: scope === 'node' && node ? node.id : '',
    q: dq,
    service: ds,
    severity,
    limit: 200,
  };
  const key = JSON.stringify(params);
  const first = usePolling(() => api.getLogs(params), [key], refreshMs, !paused);
  useEffect(() => { setMore([]); setMoreMeta(null); setOpen(null); }, [key]);

  const items = first.data ? first.data.items : [];
  const seen = new Set(items.map((e) => e.id));
  const all = items.concat(more.filter((e) => !seen.has(e.id)));
  const cursor = moreMeta ? moreMeta.next_cursor : first.data && first.data.next_cursor;
  const hasMore = moreMeta ? moreMeta.has_more : first.data && first.data.has_more;

  async function loadMore() {
    setLoadingMore(true);
    try {
      const page = await api.getLogs({ ...params, cursor });
      setMore((m) => m.concat(page.items));
      setMoreMeta({ next_cursor: page.next_cursor, has_more: page.has_more });
    } catch (err) {
      setMoreMeta({ next_cursor: cursor, has_more: true, error: err.message });
    } finally {
      setLoadingMore(false);
    }
  }

  return (
    <>
      {scope === 'node' && node && <NodeHeaderNav node={node} currentView="logs" onViewChange={onChangeView} onBack={onBack} />}

      {/* Main Logs Panel */}
      <Box
        n={4}
        title="Structured system logs"
        hot
        controls={
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <input
              className="in"
              style={{
                width: 190,
                background: '#0A0B0D',
                border: '1px solid #1B1F24',
                borderRadius: 6,
                padding: '2px 8px',
                fontSize: 12,
                color: '#E8EAED',
                outline: 'none',
                fontFamily: 'JetBrains Mono, monospace',
              }}
              aria-label="Search log messages"
                placeholder="search message..."
              value={q}
              onChange={(e) => setQ(e.target.value)}
            />
            <input
              className="in"
              style={{
                width: 120,
                background: '#0A0B0D',
                border: '1px solid #1B1F24',
                borderRadius: 6,
                padding: '2px 8px',
                fontSize: 12,
                color: '#E8EAED',
                outline: 'none',
                fontFamily: 'JetBrains Mono, monospace',
              }}
              aria-label="Filter logs by service"
                placeholder="service..."
              value={service}
              onChange={(e) => setService(e.target.value)}
            />
            <select
              aria-label="Filter by severity"
              className="in"
              style={{
                background: '#0A0B0D',
                border: '1px solid #1B1F24',
                borderRadius: 6,
                padding: '2px 8px',
                fontSize: 12,
                color: '#E8EAED',
                outline: 'none',
                fontFamily: 'JetBrains Mono, monospace',
              }}
              value={severity}
              onChange={(e) => setSeverity(e.target.value)}
            >
              {SEVERITIES.map((s) => (
                <option key={s.value} value={s.value}>
                  {s.label}
                </option>
              ))}
            </select>
            <Chips
              value={scope}
              onChange={setScope}
              options={[...(node ? [{ value: 'node', label: 'This node' }] : []), { value: 'fleet', label: 'Fleet' }]}
            />
            <Chips
              value={paused ? 'p' : 'l'}
              onChange={(v) => setPaused(v === 'p')}
              options={[
                { value: 'l', label: 'Live' },
                { value: 'p', label: 'Paused' },
              ]}
            />
          </div>
        }
        right={
          <span
            style={{
              background: 'rgba(20, 23, 27, 0.8)',
              border: '1px solid #262B32',
              borderRadius: 5,
              padding: '2px 8px',
              color: '#4CC38A',
              fontWeight: 600,
              fontSize: 12,
              fontFamily: 'JetBrains Mono, monospace',
            }}
          >
            {all.length}{hasMore ? '+' : ''} lines • keep {first.data ? first.data.retention_days : '?'}d
          </span>
        }
      >
        {first.error && <ErrorLine>{first.error}</ErrorLine>}
        {moreMeta && moreMeta.error && <ErrorLine>{moreMeta.error}</ErrorLine>}
        {first.loading && !first.data ? (
          <Empty><Spinner /> streaming system journal…</Empty>
        ) : all.length === 0 ? (
          <div
            style={{
              background: 'rgba(6, 12, 8, 0.6)',
              border: '1px solid #1D2126',
              borderRadius: 8,
              padding: '16px 18px',
              color: '#8B93A0',
              fontSize: 12,
              lineHeight: 1.6,
            }}
          >
            <div style={{ color: '#8B93A0', fontWeight: 600, marginBottom: 4 }}>
              No log events found.
            </div>
            <div>
              Logs are pulled via systemd journald and application log files by the host collector.
            </div>
          </div>
        ) : (
          <div
            className="box-scroll"
            style={{
              maxHeight: 'calc(100vh - 210px)',
              border: '1px solid #1D2126',
              borderRadius: 8,
              background: 'rgba(6, 12, 8, 0.6)',
              overflowY: 'auto',
              marginTop: 4,
            }}
          >
            <table className="tbl">
              <thead>
                <tr>
                  <th style={{ width: 100 }}>Time</th>
                  <th style={{ width: 110 }}>{scope === 'fleet' ? 'HOST' : 'SOURCE'}</th>
                  <th style={{ width: 90 }}>Level</th>
                  <th style={{ width: 170 }}>SERVICE [PID]</th>
                  <th>Message</th>
                </tr>
              </thead>
              <tbody>
                {all.map((e) => {
                  const tone = logTone(e.severity);
                  const isErr = tone === 'red';
                  const isWarn = tone === 'yellow';
                  const sevBg = isErr
                    ? 'rgba(229, 72, 77, 0.15)'
                    : isWarn
                    ? 'rgba(245, 158, 11, 0.15)'
                    : 'rgba(34, 211, 238, 0.12)';
                  const sevBorder = isErr ? '#E5484D' : isWarn ? '#f59e0b' : '#E8EAED';
                  const sevColor = isErr ? '#E5484D' : isWarn ? '#F5A524' : '#E8EAED';

                  return (
                    <tr
                      key={e.id}
                      onClick={() => setOpen(open === e.id ? null : e.id)}
                      style={{ cursor: 'pointer' }}
                    >
                      <td style={{ color: '#8B93A0', fontFamily: 'JetBrains Mono, monospace', fontSize: 12 }} title={formatDateTime(e.event_at)}>
                        <button type="button" className="cell-button" aria-expanded={open === e.id} aria-label={`${open === e.id ? 'Hide' : 'Show'} details of the ${e.severity || ''} log line at ${formatTime(e.event_at)}`} onClick={(ev) => { ev.stopPropagation(); setOpen(open === e.id ? null : e.id); }}>
                          <span aria-hidden="true">{open === e.id ? '▾' : '▸'}</span>{formatTime(e.event_at)}
                        </button>
                      </td>
                      <td style={{ color: '#8B93A0', fontWeight: 600, fontFamily: 'JetBrains Mono, monospace', fontSize: 12 }}>
                        {scope === 'fleet' ? e.hostname : e.source}
                      </td>
                      <td>
                        <span
                          style={{
                            background: sevBg,
                            border: `1px solid ${sevBorder}`,
                            color: sevColor,
                            fontWeight: 600,
                            fontSize: 12,
                            padding: '1px 6px',
                            borderRadius: 4,
                          }}
                        >
                          {e.severity || '—'}
                        </span>
                      </td>
                      <td>
                        <span style={{ color: '#E8EAED', fontWeight: 600, fontFamily: 'JetBrains Mono, monospace', fontSize: 12 }}>
                          {e.service || '—'}
                          {e.pid ? <span style={{ color: '#8B93A0' }}>[{e.pid}]</span> : ''}
                        </span>
                      </td>
                      <td style={{ wordBreak: 'break-word', whiteSpace: 'pre-wrap', color: '#E8EAED', fontSize: 12 }}>
                        {e.message}
                        {open === e.id && (
                          <div
                            style={{
                              marginTop: 8,
                              marginBottom: 4,
                              background: '#0A0B0D',
                              border: '1px solid #262B32',
                              borderRadius: 6,
                              padding: '8px 12px',
                            }}
                          >
                            <div style={{ color: '#4CC38A', fontSize: 12, fontWeight: 600, marginBottom: 4 }}>
                              Raw structured log payload
                            </div>
                            <pre className="pre" style={{ margin: 0, maxHeight: 220, fontSize: 12 }}>
                              {JSON.stringify({ source: e.source, parser: e.parser, fields: e.fields }, null, 2)}
                            </pre>
                          </div>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>

            {hasMore && (
              <div style={{ padding: '10px 14px', borderTop: '1px solid #1D2126', display: 'flex', justifyContent: 'center' }}>
                <button
                  className="btn primary sm"
                  onClick={loadMore}
                  disabled={loadingMore}
                  style={{ padding: '5px 16px', fontSize: 12 }}
                >
                  {loadingMore ? 'loading older log lines…' : 'Load Older Log Lines'}
                </button>
              </div>
            )}
          </div>
        )}
      </Box>
    </>
  );
}
