import { useEffect, useMemo, useRef, useState } from 'react';
import { AlertTriangle, Check, Clock3, Grid2X2, List, X } from 'lucide-react';
import { usePolling } from '../../hooks/usePolling';
import { formatBytes, formatRelative, formatNetworkSpeed } from '../../lib/format';
import { systemSummary, storageSummary, networkFromSeries } from '../../lib/metrics';
import { fetchNodeSummary } from '../../hooks/useNodeData';
import { distroFor } from '../../lib/a11y';
import { HOST_FILTERS, hostAddress, hostCounts, hostState, visibleHosts } from './hostList';

const STATE_ICON = { good: Check, warn: Clock3, bad: X };

function StatusPill({ node }) {
  const state = hostState(node);
  const Icon = STATE_ICON[state.tone];
  return <span className={`host-status is-${state.tone}`}><Icon size={13} aria-hidden="true" />{state.label}</span>;
}

function AlertSummary({ count }) {
  if (!count) return <span className="host-alerts">No active alerts</span>;
  return <span className="host-alerts has-alerts"><AlertTriangle size={13} aria-hidden="true" />{count} active alert{count === 1 ? '' : 's'}</span>;
}

function Metric({ label, value, pct, detail, title }) {
  return (
    <div className="host-metric" title={title}>
      <span className="host-metric-label">{label}</span>
      <span className="host-metric-value">{value ?? '—'}</span>
      {pct !== undefined
        ? <span className="host-metric-bar" aria-hidden="true"><i style={{ width: `${pct == null ? 0 : Math.min(100, Math.max(0, pct))}%` }} /></span>
        : <span className="host-metric-detail">{detail ?? ''}</span>}
    </div>
  );
}

function silentNote(node, state, telemetry) {
  const seen = node.last_seen_at ? `Last reading ${formatRelative(node.last_seen_at)}.` : 'It has never reported.';
  if (state.tone === 'good') {
    if (telemetry.error) return 'Could not load the latest reading. Retrying automatically.';
    // Before the first fetch finishes (or while the card is off screen) there is nothing to judge yet.
    return telemetry.updatedAt ? 'Online, but no readings have arrived yet.' : 'Loading latest reading…';
  }
  if (state.tone === 'warn') return `Readings are late. ${seen}`;
  return `Collector not reachable. ${seen}`;
}

function HostCard({ node, onSelect, onRemove, canWrite, refreshMs }) {
  const cardRef = useRef(null);
  const [inView, setInView] = useState(false);

  useEffect(() => {
    const element = cardRef.current;
    if (!element || typeof IntersectionObserver === 'undefined') {
      setInView(true);
      return undefined;
    }
    const observer = new IntersectionObserver(([entry]) => setInView(entry.isIntersecting), { rootMargin: '320px 0px' });
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  const state = hostState(node);
  const online = state.tone === 'good';
  // Only nearby, online cards poll; the rest show their last-seen note.
  const telemetry = usePolling(() => fetchNodeSummary(node.id), [node.id], refreshMs, inView && online);

  const latest = telemetry.data?.latest || null;
  const sys = useMemo(() => (latest ? systemSummary(latest) : null), [latest]);
  const st = useMemo(() => (latest ? storageSummary(latest) : null), [latest]);
  const net = useMemo(() => {
    const points = networkFromSeries(telemetry.data?.networkHistory || []).points;
    return points.length ? points[points.length - 1] : null;
  }, [telemetry.data?.networkHistory]);
  const rootFs = useMemo(() => {
    const list = st?.filesystems || [];
    return list.find((f) => (f.mount === '/' || f.mount === '/host') && f.totalBytes > 0)
      || list.find((f) => f.totalBytes > 0 && f.pct !== null)
      || list[0] || null;
  }, [st]);

  const hasData = online && (sys?.cpuPct != null || sys?.mem?.pct != null || rootFs || net);
  const os = distroFor(sys?.osRelease, node.os_type);
  const pct = (v) => (v == null ? null : `${Math.round(v)}%`);
  const diskSize = rootFs?.usedBytes != null && rootFs?.totalBytes != null ? `${formatBytes(rootFs.usedBytes)} of ${formatBytes(rootFs.totalBytes)} used` : undefined;

  return (
    <article ref={cardRef} className={`host-card ${online ? '' : 'is-silent'}`}>
      <header className="host-card-head">
        <img
          src={os.img}
          alt=""
          className="host-card-os"
          onError={(e) => {
            if (os.fallbackImg && !e.target.src.endsWith(os.fallbackImg)) e.target.src = os.fallbackImg;
            else e.target.style.visibility = 'hidden';
          }}
        />
        <div className="host-card-id">
          <h2><button type="button" className="host-card-link" title={node.hostname} onClick={() => onSelect(node.id)}>{node.hostname}</button></h2>
          <span className="host-card-addr">{hostAddress(node.collector_url)}</span>
        </div>
        <StatusPill node={node} />
      </header>

      {hasData ? (
        <div className="host-card-metrics">
          <Metric label="CPU" value={pct(sys?.cpuPct)} pct={sys?.cpuPct} />
          <Metric label="Memory" value={pct(sys?.mem?.pct)} pct={sys?.mem?.pct} />
          <Metric label="Disk" value={pct(rootFs?.pct)} pct={rootFs?.pct} title={diskSize} />
          <Metric label="Network" value={net?.rx != null ? `↓ ${formatNetworkSpeed(net.rx)}` : null} detail={net?.tx != null ? `↑ ${formatNetworkSpeed(net.tx)}` : null} />
        </div>
      ) : (
        <p className="host-card-note">{silentNote(node, state, telemetry)}</p>
      )}

      <footer className="host-card-foot">
        <AlertSummary count={Number(node.active_alerts_count || 0)} />
        {canWrite && (
          <button type="button" className="host-deactivate" onClick={() => onRemove(node)} aria-label={`Deactivate ${node.hostname}`}>
            Deactivate
          </button>
        )}
      </footer>
    </article>
  );
}

function HostRow({ node, onSelect, onRemove, canWrite }) {
  const count = Number(node.active_alerts_count || 0);
  return (
    <div className="host-row" role="row">
      <span className="host-row-name" role="cell">
        <button type="button" className="host-card-link" onClick={() => onSelect(node.id)}>{node.hostname}</button>
        <small>{hostAddress(node.collector_url)}</small>
      </span>
      <span role="cell"><StatusPill node={node} /></span>
      <span className="host-row-muted" role="cell">{node.last_seen_at ? formatRelative(node.last_seen_at) : 'Never'}</span>
      <span role="cell" className={count ? 'host-row-alerts has-alerts' : 'host-row-alerts'}>{count || 'None'}</span>
      <span className="host-row-actions" role="cell">
        {canWrite && <button type="button" className="host-deactivate" onClick={() => onRemove(node)} aria-label={`Deactivate ${node.hostname}`}>Deactivate</button>}
      </span>
    </div>
  );
}

export default function FleetGridTab({ nodes, query, setQuery, onSelectNode, onAddNode, onRemoveNode, CAN_WRITE, refreshMs, initialFilter = 'all' }) {
  const [filter, setFilter] = useState(HOST_FILTERS.some((f) => f.key === initialFilter) ? initialFilter : 'all');
  const [sort, setSort] = useState('name');
  const [displayMode, setDisplayMode] = useState('grid');

  const counts = useMemo(() => hostCounts(nodes), [nodes]);
  const rows = useMemo(() => visibleHosts(nodes, { query: query || '', filter, sort }), [nodes, query, filter, sort]);
  const filterLabel = HOST_FILTERS.find((f) => f.key === filter).label;

  let emptyText = null;
  if (nodes.length === 0) {
    emptyText = `No hosts are registered yet.${CAN_WRITE ? ' Use Register host above to add one.' : ' Ask an administrator to register one.'}`;
  } else if (rows.length === 0) {
    emptyText = `No hosts match${query ? ` "${query}"` : ''}${filter !== 'all' ? ` in ${filterLabel}` : ''}.`;
  }

  return (
    <div className="fleet-grid-wrapper">
      <section className="fleet-page-heading">
        <div>
          <h1>Hosts</h1>
          <p>Every registered machine with its latest collector reading. Select a host name to open its telemetry.</p>
        </div>
        {CAN_WRITE && <button className="fleet-primary-button" onClick={onAddNode}><span aria-hidden="true">+</span>Register host</button>}
      </section>

      <div className="hosts-toolbar">
        <div className="hosts-filters" role="group" aria-label="Show hosts">
          {HOST_FILTERS.map((f) => (
            <button key={f.key} type="button" className="hosts-filter" aria-pressed={filter === f.key} onClick={() => setFilter(f.key)}>
              {f.label}<span className="hosts-filter-count">{counts[f.key]}</span>
            </button>
          ))}
        </div>
        <div className="hosts-toolbar-end">
          <label className="hosts-sort">
            <span>Sort</span>
            <select value={sort} onChange={(e) => setSort(e.target.value)}>
              <option value="name">Name</option>
              <option value="attention">Needs attention first</option>
            </select>
          </label>
          <div className="host-view-toggle" role="group" aria-label="Layout">
            <button type="button" onClick={() => setDisplayMode('grid')} aria-pressed={displayMode === 'grid'} aria-label="Cards" title="Cards"><Grid2X2 size={15} aria-hidden="true" /></button>
            <button type="button" onClick={() => setDisplayMode('list')} aria-pressed={displayMode === 'list'} aria-label="Table" title="Table"><List size={16} aria-hidden="true" /></button>
          </div>
        </div>
      </div>

      <p className="sr-only" role="status">{emptyText || `Showing ${rows.length} of ${nodes.length} hosts.`}</p>

      {emptyText ? (
        <div className="hosts-empty">
          <p>{emptyText}</p>
          {nodes.length > 0 && <button type="button" className="hosts-clear" onClick={() => { setQuery(''); setFilter('all'); }}>Clear filters</button>}
        </div>
      ) : displayMode === 'grid' ? (
        <div className="hosts-grid">
          {rows.map((n) => <HostCard key={n.id} node={n} onSelect={onSelectNode} onRemove={onRemoveNode} canWrite={CAN_WRITE} refreshMs={refreshMs} />)}
        </div>
      ) : (
        <div className="host-table" role="table" aria-label="Hosts">
          <div className="host-row host-row-head" role="row">
            <span role="columnheader">Host</span><span role="columnheader">Status</span><span role="columnheader">Last reading</span><span role="columnheader">Alerts</span><span role="columnheader"><span className="sr-only">Actions</span></span>
          </div>
          {rows.map((n) => <HostRow key={n.id} node={n} onSelect={onSelectNode} onRemove={onRemoveNode} canWrite={CAN_WRITE} />)}
        </div>
      )}
    </div>
  );
}
