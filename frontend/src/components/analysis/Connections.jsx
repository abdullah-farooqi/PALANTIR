import { useState } from 'react';
import { api } from '../../api';
import { usePolling } from '../../hooks/usePolling';
import { formatBytes, formatNumber, formatTime } from '../../lib/format';
import { formatSpan, serviceName } from '../../lib/analysis';
import { Badge, Chips, Empty, ErrorLine, Spinner } from '../ui/ui';
import { LocalTrafficToggle, Pager, SearchBox, ViewsMenu } from './tableControls';

const LIMIT = 100;
const MONO = { fontFamily: "'JetBrains Mono', monospace" };
const DIM = { color: '#B5B5B5', fontSize: 12 };

// Programs on the host that held the socket. Nothing is shown when the samples caught none.
function Programs({ list }) {
  if (!list?.length) return null;
  return <div style={DIM}>Program: {list.map((p) => (p.pid == null ? p.name : `${p.name} (PID ${p.pid})`)).join(', ')}</div>;
}

export default function Connections({ investigationId, runId, refreshMs, initialProblemsOnly = false, onPivot }) {
  const [problemsOnly, setProblemsOnly] = useState(initialProblemsOnly);
  const [query, setQuery] = useState('');
  const [showLocal, setShowLocal] = useState(false);
  const [offset, setOffset] = useState(0);
  const reset = (setter) => (value) => { setter(value); setOffset(0); };
  const state = usePolling(
    () => api.getAnalysisConnections(investigationId, runId, { q: query, problems_only: problemsOnly, include_internal: showLocal, limit: LIMIT, offset }),
    [investigationId, runId, query, problemsOnly, showLocal, offset],
    refreshMs,
    Boolean(runId),
  );
  const data = state.data;
  const items = data?.items || [];
  const ip = (value) => (
    <button type="button" onClick={() => onPivot?.(value, 'IPv4')} disabled={!onPivot} style={{ background: 'transparent', border: 0, padding: 0, color: onPivot ? '#2196F3' : 'inherit', cursor: onPivot ? 'pointer' : 'default', font: 'inherit' }}>
      {value}
    </button>
  );

  return (
    <div className="analysis-records" style={{ marginTop: 14 }}>
      <div className="analysis-filter-row">
        <SearchBox key={query} initial={query} label="Search IP address, port or protocol" onSearch={reset(setQuery)} />
        <ViewsMenu tab="connections" filters={{ q: query, problems_only: problemsOnly, include_internal: showLocal }}
          onApply={(f) => { setQuery(String(f.q ?? '')); setProblemsOnly(Boolean(f.problems_only)); setShowLocal(Boolean(f.include_internal)); setOffset(0); }} />
        <Chips options={[{ value: false, label: 'All connections' }, { value: true, label: 'With problems' }]} value={problemsOnly} onChange={reset(setProblemsOnly)} />
        <LocalTrafficToggle show={showLocal} hidden={data?.hidden_internal_flows} noun="flows" onChange={reset(setShowLocal)} />
        <span className="analysis-record-count">{formatNumber(data?.total, 0)} groups</span>
      </div>
      <p style={{ ...DIM, fontSize: 12 }}>One row per client, server and port, however many times they connected. Largest transfers first. Programs come from the host's periodic samples, so a short connection may show none.</p>
      {state.error && <ErrorLine>{state.error}</ErrorLine>}
      <div className="analysis-table-wrap">
        <table className="analysis-table">
          <thead>
            <tr>
              <th scope="col">Client</th><th scope="col">Server and service</th><th scope="col">Connections</th>
              <th scope="col">Sent / Received</th><th scope="col">Problems</th><th scope="col">When</th><th scope="col">Longest</th>
            </tr>
          </thead>
          <tbody>
            {items.map((row) => (
              <tr key={`${row.client_ip}-${row.server_ip}-${row.server_port}-${row.protocol}`}>
                <td style={MONO}>
                  <div>{ip(row.client_ip)}</div>
                  {row.client_geo && <div style={{ ...DIM, overflowWrap: 'anywhere' }}>{row.client_geo}</div>}
                  <Programs list={row.client_programs} />
                </td>
                <td style={MONO}>
                  {row.server_names?.length > 0 && <div style={{ color: '#FFFFFF', overflowWrap: 'anywhere' }}>{row.server_names.join(', ')}</div>}
                  <div>{ip(row.server_ip)}{row.server_port != null ? `:${row.server_port}` : ''}</div>
                  {row.server_geo && <div style={{ ...DIM, overflowWrap: 'anywhere' }}>{row.server_geo}</div>}
                  <div style={DIM}>{row.protocol.toUpperCase()} {serviceName(row.server_port)}</div>
                  <Programs list={row.server_programs} />
                </td>
                <td><strong style={{ color: '#FFFFFF' }}>{formatNumber(row.connections, 0)}</strong> <span style={DIM}>{formatNumber(row.packets, 0)} packets</span></td>
                <td style={{ whiteSpace: 'nowrap' }}>↑ {formatBytes(row.bytes_sent)} <span style={{ color: '#B5B5B5' }}>↓ {formatBytes(row.bytes_received)}</span></td>
                <td>
                  <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                    {row.unanswered > 0 && <Badge tone="yellow">{row.unanswered} no reply</Badge>}
                    {row.resets > 0 && <Badge tone="dim" title="A reset can be a refused connection or just an abrupt but normal close">{row.resets} reset</Badge>}
                    {!row.unanswered && !row.resets && <span style={DIM}>none seen</span>}
                  </div>
                </td>
                <td style={{ whiteSpace: 'nowrap' }}>{formatTime(row.first_seen)}<div style={DIM}>to {formatTime(row.last_seen)}</div></td>
                <td style={{ whiteSpace: 'nowrap' }}>{formatSpan(row.longest_seconds)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {state.loading && !data && <Empty><Spinner /> Loading connections…</Empty>}
      {data && !items.length && <Empty>No connection matches. Clear the search or filter, or show local traffic.</Empty>}
      <Pager offset={offset} limit={LIMIT} total={data?.total || 0} onChange={setOffset} />
    </div>
  );
}
