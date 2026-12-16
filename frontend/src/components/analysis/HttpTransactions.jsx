import { Fragment, useState } from 'react';
import { Download } from 'lucide-react';
import { api } from '../../api';
import { usePolling } from '../../hooks/usePolling';
import { formatBytes, formatTime } from '../../lib/format';
import { serviceName } from '../../lib/analysis';
import { Badge, Chips, Empty, ErrorLine, Spinner } from '../ui/ui';
import { LocalTrafficToggle, Pager, SearchBox, ViewsMenu } from './tableControls';
import { rowKeys } from '../../lib/a11y';
import { defang } from './analysisShared';

const LIMIT = 100;
const VIEWS = [
  ['all', 'All'], ['files', 'Rebuilt files'], ['errors', 'Errors (4xx/5xx)'],
  ['unanswered', 'No response'], ['signatures', 'Attack signatures'],
];
const MONO = { fontFamily: "'JetBrains Mono', monospace" };
const DIM = { color: '#B5B5B5', fontSize: 12 };

function statusTone(status) {
  if (status >= 500) return 'red';
  if (status >= 400) return 'yellow';
  return status >= 200 && status < 300 ? 'green' : 'dim';
}

const MAX_PARTS = 5; // a form can carry many files; the Files list has them all

// What the exchange carried: the files the client uploaded and the file or body the server sent back.
function carved(exchange) {
  const { request, response, uploads = [] } = exchange;
  const received = response?.artifact_type === 'http_file' && response.has_file ? response : null;
  if (uploads.length) return received ? [...uploads, received] : uploads;
  if (received) return [received];
  const body = request?.has_file ? request : response?.has_file ? response : null;
  return body ? [body] : [];
}

function Part({ exchange, part, onDownload }) {
  const uploaded = part === exchange.request || exchange.uploads?.includes(part);
  return (
    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
      <div style={{ minWidth: 0 }}>
        <div style={{ color: part.artifact_type === 'http_file' ? '#2196F3' : '#FFFFFF', overflowWrap: 'anywhere' }}>
          {part.filename || (uploaded ? 'Uploaded request body' : 'Response body')}
        </div>
        <div style={{ ...DIM, overflowWrap: 'anywhere' }}>
          {uploaded ? 'Uploaded · ' : ''}{part.detected_type || part.content_type || 'type unknown'} · {formatBytes(part.size_bytes)}
          {part.max_size_exceeded ? ' · cut at size limit' : part.is_complete === false ? ' · incomplete' : ''}
        </div>
      </div>
      <button
        type="button"
        className="btn sm"
        aria-label={`Download ${part.filename || `body ${part.artifact_id}`}`}
        onClick={(e) => { e.stopPropagation(); onDownload({ ...part, id: part.artifact_id, source_uri: exchange.url }); }}
        style={{ display: 'inline-flex', alignItems: 'center', gap: 4, minHeight: 32, flexShrink: 0 }}
      >
        <Download size={12} /> {part.artifact_type === 'http_file' ? 'Download file' : 'Download body'}
      </button>
    </div>
  );
}

function BodyCell({ exchange, onDownload }) {
  const parts = carved(exchange);
  if (parts.length) {
    return (
      <div style={{ display: 'grid', gap: 8 }}>
        {parts.slice(0, MAX_PARTS).map((part) => <Part key={part.artifact_id} exchange={exchange} part={part} onDownload={onDownload} />)}
        {parts.length > MAX_PARTS && <span style={DIM}>and {parts.length - MAX_PARTS} more, listed under Files</span>}
      </div>
    );
  }
  const reason = exchange.response?.body_missing;
  return <span style={DIM}>{reason ? `Not recoverable. ${reason}` : '—'}</span>;
}

function Headers({ title, part }) {
  if (!part) return <div><strong>{title}</strong><div style={DIM}>Not in this capture.</div></div>;
  return (
    <div style={{ minWidth: 0 }}>
      <strong>{title}{part.headers_truncated ? ' (cut off by the capture)' : ''}</strong>
      <pre style={{ margin: '4px 0 0', whiteSpace: 'pre-wrap', wordBreak: 'break-all', fontSize: 12 }}>
        {Object.entries(part.headers).map(([name, value]) => `${name}: ${value}`).join('\n') || 'No complete header line was captured.'}
        {part.sha256 ? `\n\nSHA-256: ${part.sha256}\nMD5: ${part.md5 || '—'}` : ''}
      </pre>
    </div>
  );
}

export default function HttpTransactions({ investigationId, runId, recordsDropped = false, refreshMs, initialView = 'all', initialQuery = '', onDownload, onPivot, defangActive = false, setDefangActive }) {
  const [view, setView] = useState(initialView);
  const [query, setQuery] = useState(initialQuery);
  const [showLocal, setShowLocal] = useState(false);
  const [offset, setOffset] = useState(0);
  const [openId, setOpenId] = useState(null);
  const reset = (setter) => (value) => { setter(value); setOffset(0); setOpenId(null); };
  const state = usePolling(
    () => api.getAnalysisHttp(investigationId, runId, { view, q: query, include_internal: showLocal, limit: LIMIT, offset }),
    [investigationId, runId, view, query, showLocal, offset],
    refreshMs,
    Boolean(runId),
  );
  const data = state.data;
  const items = data?.items || [];

  return (
    <div className="analysis-records" style={{ marginTop: 14 }}>
      <div className="analysis-filter-row">
        <SearchBox key={query} initial={query} label="Search URL, status, IP, file name or hash" onSearch={reset(setQuery)} />
        <ViewsMenu tab="http" filters={{ view, q: query, include_internal: showLocal }}
          onApply={(f) => { setView(VIEWS.some(([value]) => value === f.view) ? f.view : 'all'); setQuery(String(f.q ?? '')); setShowLocal(Boolean(f.include_internal)); setOffset(0); setOpenId(null); }} />
        <Chips options={VIEWS.map(([value, label]) => ({ value, label: `${label}${data ? ` ${data.counts[value]}` : ''}` }))} value={view} onChange={reset(setView)} />
        <LocalTrafficToggle show={showLocal} hidden={data?.hidden_internal} noun="requests" onChange={reset(setShowLocal)} />
        {setDefangActive && (
          <label className="defang-toggle">
            <input type="checkbox" checked={defangActive} onChange={(event) => setDefangActive(event.target.checked)} />
            <span>Defang URLs (hxxp://, [.])</span>
          </label>
        )}
      </div>
      {data?.headers_cut > 0 && (
        <p style={{ ...DIM, fontSize: 12 }}>
          {data.headers_cut.toLocaleString('en-US')} request(s) have headers cut off by the capture length, so their URL or host may be shortened or missing.
        </p>
      )}
      {state.error && <ErrorLine>{state.error}</ErrorLine>}
      <div className="analysis-table-wrap">
        <table className="analysis-table">
          <thead>
            <tr>
              <th scope="col">Time</th><th scope="col">Client → Server</th><th scope="col">Request</th>
              <th scope="col">Response</th><th scope="col">File / body</th>
            </tr>
          </thead>
          <tbody>
            {items.map((exchange) => {
              const open = openId === exchange.id;
              return (
                <Fragment key={exchange.id}>
                  <tr {...rowKeys(() => setOpenId(open ? null : exchange.id))} className={open ? 'selected' : ''}>
                    <td style={{ whiteSpace: 'nowrap' }}>{formatTime(exchange.time)}</td>
                    <td style={{ ...MONO, whiteSpace: 'nowrap' }}>
                      <div>{exchange.client_ip || '—'}</div>
                      <div style={DIM}>→ {exchange.server_ip || '—'}:{exchange.server_port ?? '—'} {serviceName(exchange.server_port)}</div>
                    </td>
                    <td style={{ minWidth: 240, maxWidth: 420, whiteSpace: 'normal', overflow: 'visible' }}>
                      <button type="button" aria-expanded={open} aria-label={`Show headers for ${exchange.method || 'response'} ${exchange.url || ''}`} style={{ background: 'transparent', border: 0, padding: 0, cursor: 'pointer', textAlign: 'left', color: 'inherit', font: 'inherit', ...MONO, overflowWrap: 'anywhere' }}>
                        <strong style={{ color: '#FFFFFF' }}>{exchange.method || 'Request not captured'}</strong> {defangActive ? defang(exchange.url) : exchange.url || ''}{exchange.url_truncated ? '…' : ''}
                      </button>
                      <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap', marginTop: 3 }}>
                        {exchange.cves.map((cve) => <Badge key={cve} tone="red">{cve}</Badge>)}
                        {exchange.request?.headers_truncated && <Badge tone="yellow">headers cut</Badge>}
                      </div>
                    </td>
                    <td style={{ whiteSpace: 'nowrap' }}>
                      {exchange.response
                        ? <><Badge tone={statusTone(exchange.status)}>{exchange.status}</Badge> <span style={DIM}>{exchange.reason}</span></>
                        : <span style={DIM}>none captured</span>}
                    </td>
                    <td style={{ minWidth: 300, maxWidth: 380, whiteSpace: 'normal', overflow: 'visible' }}><BodyCell exchange={exchange} onDownload={onDownload} /></td>
                  </tr>
                  {open && (
                    <tr>
                      <td colSpan={5}>
                        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: 16, fontSize: 12 }}>
                          <Headers title="Request headers" part={exchange.request} />
                          <Headers title="Response headers" part={exchange.response} />
                        </div>
                        {onPivot && exchange.server_ip && (
                          <button type="button" className="btn sm" onClick={() => onPivot(exchange.server_ip, 'IPv4')} style={{ marginTop: 8 }}>Pivot on {exchange.server_ip}</button>
                        )}
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
          </tbody>
        </table>
      </div>
      {state.loading && !data && <Empty><Spinner /> Loading HTTP transactions…</Empty>}
      {data && !items.length && (
        <Empty>
          {data.counts.all || data.hidden_internal
            ? 'No HTTP transaction matches this view. Try “All”, clear the search, or show local traffic.'
            : recordsDropped
              ? 'No HTTP was stored, but this capture may contain some: records were left out because the limit for one run was reached.'
              : 'No unencrypted HTTP was found. HTTPS is encrypted, so its requests and files cannot be read from a capture.'}
        </Empty>
      )}
      <Pager offset={offset} limit={LIMIT} total={data?.total || 0} onChange={setOffset} />
    </div>
  );
}
