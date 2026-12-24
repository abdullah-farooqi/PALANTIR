import { useEffect, useMemo, useRef, useState } from 'react';
import { AlertTriangle, Check, Grid2X2, List, X } from 'lucide-react';
import { api } from '../../api';
import { usePolling } from '../../hooks/usePolling';
import { ErrorLine } from '../ui/ui';
import { formatBytes, formatRelative, formatNetworkSpeed } from '../../lib/format';

import { fetchCpuHistory } from '../../hooks/useNodeData';
import { distroFor } from '../../lib/a11y';
import { cloudLabel, hostNotices } from '../../lib/hostFacts';

const num = (value) => (typeof value === 'number' && Number.isFinite(value) ? value : null);

// `host` is this card's row from GET /fleet/hosts, which the grid asks for once per refresh.
function NodeCard({ node, host, onSelect, onRemove, CAN_WRITE, refreshMs }) {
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

  // Only nearby cards ask for their CPU history; cards outside the viewport pause.
  const cpuHistory = usePolling(() => fetchCpuHistory(node.id), [node.id], refreshMs, inView);
  const history = cpuHistory.data || [];
  const t = host?.telemetry || {};
  const cpuPct = num(t.cpu_pct);
  const ramPct = num(t.ram_pct);
  const diskPct = num(t.disk_root_pct);
  const diskUsed = num(t.disk_root_used_bytes);
  const diskTotal = num(t.disk_root_total_bytes);

  const reachability = node.reachability || 'unknown';
  const isOnline = reachability === 'reachable';
  const isStale = reachability === 'stale';

  let statusLabel = 'Offline';
  let badgeTone = 'red';
  if (isOnline) {
    statusLabel = 'Online';
    badgeTone = 'green';
  } else if (isStale) {
    statusLabel = 'Stale';
    badgeTone = 'yellow';
  }

  const osInfo = distroFor(host?.os_release, node.os_type);
  const cloud = cloudLabel(host?.cloud);
  const notices = hostNotices(host);
  const addressUrl = node.collector_url;
  const cleanAddress = addressUrl ? addressUrl.replace(/^https?:\/\//, '').replace(/\/.*$/, '') : '—';
  const ipAddress = cleanAddress.endsWith(':20000') ? cleanAddress.replace(':20000', '') : cleanAddress;

  // Sparkline from real CPU samples only. No samples -> null (the card says "no data").
  const sparklineData = useMemo(() => {
    const width = 320;
    const height = 60;
    const count = 60;

    const rawCpuValues = (history || [])
      .slice()
      .reverse() // API returns newest first
      .map((item) => (item && item.metrics && typeof item.metrics.cpu_pct === 'number' ? item.metrics.cpu_pct : null))
      .filter((val) => val !== null);

    if (!isOnline || rawCpuValues.length < 2) return null;

    const sliced = rawCpuValues.slice(-count);
    const points = sliced.map((v) => Math.min(100, Math.max(0, v)));
    const step = width / (points.length - 1);
    const coords = points.map((val, idx) => ({ x: idx * step, y: height - 6 - (val / 100) * (height - 12) }));

    let pathD = '';
    coords.forEach((pt, i) => {
      if (i === 0) pathD += `M ${pt.x},${pt.y}`;
      else pathD += ` L ${pt.x},${pt.y}`;
    });
    const areaD = `${pathD} L ${width},${height} L 0,${height} Z`;
    return { pathD, areaD, width, height };
  }, [history, isOnline]);

  // Standardize network upload/download formatting (KB/s & MB/s)
  const netRxFormatted = num(t.net_rx_bps) !== null ? formatNetworkSpeed(t.net_rx_bps) : null;
  const netTxFormatted = num(t.net_tx_bps) !== null ? formatNetworkSpeed(t.net_tx_bps) : null;

  return (
    <div
      ref={cardRef}
      role="button"
      tabIndex={0}
      aria-label={`Host ${node.hostname}, IP ${ipAddress}, status ${statusLabel}, CPU ${cpuPct != null ? `${Math.round(cpuPct)} percent` : 'unavailable'}`}
      className={`cyber-node-card ${!isOnline ? 'offline-card' : ''}`}
      style={!isOnline ? { opacity: 0.75 } : {}}
      onClick={() => onSelect(node.id)}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          onSelect(node.id);
        }
      }}
    >
      {/* 1. Header Section */}
      <div className="cyber-card-header">
        <div className="header-left">
          <img
            src={osInfo.img}
            alt={`${osInfo.label} icon`}
            className="cyber-os-logo"
            aria-hidden="true"
            onError={(e) => {
              if (osInfo.fallbackImg && e.target.src !== window.location.origin + osInfo.fallbackImg) {
                e.target.src = osInfo.fallbackImg;
              } else {
                e.target.style.display = 'none';
              }
            }}
          />
          <div className="hostname-ip-block">
            <h3 className="cyber-hostname">{node.hostname}</h3>
            <span className="cyber-ip">{ipAddress}</span>
          </div>
        </div>

        <div className="header-right">
          {CAN_WRITE && (
            <button
              className="cyber-close-btn"
              onClick={(e) => {
                e.stopPropagation();
                onRemove(node);
              }}
              aria-label={`Deactivate host ${node.hostname}`}
              title="Deactivate node"
            >
              <X size={14} strokeWidth={1.5} aria-hidden="true" />
            </button>
          )}
          {node.active_alerts_count > 0 && (
            <div
              className="cyber-status-pill"
              style={{
                background: 'rgba(255, 82, 82, 0.16)',
                border: '1px solid #FF5252',
                color: '#FF8A80',
                padding: '2px 8px',
                borderRadius: '4px',
                fontSize: 12,
                fontWeight: 600,
                display: 'inline-flex',
                alignItems: 'center',
                gap: 5,
              }}
              title={`${node.active_alerts_count} active warning/critical alert(s)`}
            >
              <AlertTriangle size={14} strokeWidth={1.5} aria-hidden="true" />
              <span>{node.active_alerts_count} alert{node.active_alerts_count > 1 ? 's' : ''}</span>
            </div>
          )}
          {/* Multi-modal status badge: Color + Text + Shape */}
          <div className={`cyber-status-pill status-${badgeTone}`}>
            <span aria-hidden="true" style={{ display: 'inline-flex' }}>
              {isOnline ? <Check size={14} strokeWidth={1.5} /> : isStale ? <AlertTriangle size={14} strokeWidth={1.5} /> : <X size={14} strokeWidth={1.5} />}
            </span>
            <span className="status-text">{statusLabel}</span>
          </div>
        </div>
      </div>

      {(cloud || notices.length > 0) && (
        <p className="host-facts">
          {cloud && <span title="Where this host runs, as the collector read it from the cloud's metadata or the hardware labels">{cloud}</span>}
          {isOnline && notices.map((notice) => (
            <span key={notice.key} className="host-notice" title={notice.title}>{notice.text}</span>
          ))}
        </p>
      )}

      {!isOnline ? (
        <p className="host-silent">
          <strong>No telemetry.</strong> {node.last_seen_at ? `Last seen ${formatRelative(node.last_seen_at)}.` : 'This host has never been contacted.'}
        </p>
      ) : (
        <>
      {/* 2. Middle Section: Visual Activity Graph or Offline Telemetry Warning */}
      <div className="cyber-activity-section">
        {isOnline && sparklineData ? (
          <>
            <div className="cyber-graph-wrapper">
              <svg viewBox={`0 0 ${sparklineData.width} ${sparklineData.height}`} className="cyber-sparkline-svg" preserveAspectRatio="none">
                <defs>
                  <linearGradient id={`grad-${node.id}`} x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#4CAF50" stopOpacity="0.18" />
                    <stop offset="100%" stopColor="#4CAF50" stopOpacity="0.0" />
                  </linearGradient>
                </defs>
                {/* Grid overlay lines */}
                <line x1="0" y1="15" x2="320" y2="15" className="graph-grid-line" />
                <line x1="0" y1="30" x2="320" y2="30" className="graph-grid-line" />
                <line x1="0" y1="45" x2="320" y2="45" className="graph-grid-line" />
                <line x1="80" y1="0" x2="80" y2="60" className="graph-grid-line" />
                <line x1="160" y1="0" x2="160" y2="60" className="graph-grid-line" />
                <line x1="240" y1="0" x2="240" y2="60" className="graph-grid-line" />

                <path d={sparklineData.areaD} fill={`url(#grad-${node.id})`} />
                <path d={sparklineData.pathD} className="cyber-waveform-line" />
              </svg>
            </div>
            <div className="cyber-graph-label">Activity</div>
          </>
        ) : (
          <div className="offline-telemetry-block" style={{ height: '60px', display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', width: '100%', background: 'rgba(5, 10, 7, 0.4)', borderRadius: '8px', border: '1px solid rgba(38, 43, 50, 0.3)' }}>
            <span style={{ fontSize: 12, fontWeight: 600, color: '#B5B5B5', }}>{isOnline ? 'No data available' : 'No telemetry signal'}</span>
            <span style={{ fontSize: 12, color: '#B5B5B5', marginTop: '3px' }}>
              {cpuHistory.error ? `Could not load CPU history: ${cpuHistory.error}` : isOnline ? 'CPU history not reported yet' : node.last_seen_at ? `Last seen ${formatRelative(node.last_seen_at)}` : 'Connection lost'}
            </span>
          </div>
        )}
      </div>

      {/* 3. Bottom Section: 2x2 Metrics Grid */}
      <div className="cyber-metrics-grid">
        {/* Top-Left: CPU */}
        <div className="cyber-metric-card">
          <div className="metric-header">
            <span className="metric-tag">CPU</span>
            <span className="metric-value">{isOnline && cpuPct != null ? `${Math.round(cpuPct)}%` : '—'}</span>
          </div>
          <div className="cyber-progress-track">
            <div
              className="cyber-progress-fill fill-cpu"
              style={{ width: `${isOnline && cpuPct != null ? Math.min(100, cpuPct) : 0}%` }}
            />
          </div>
        </div>

        {/* Top-Right: RAM */}
        <div className="cyber-metric-card">
          <div className="metric-header">
            <span className="metric-tag tag-ram">RAM</span>
            <span className="metric-value">{isOnline && ramPct != null ? `${Math.round(ramPct)}%` : '—'}</span>
          </div>
          <div className="cyber-progress-track">
            <div
              className="cyber-progress-fill fill-ram"
              style={{ width: `${isOnline && ramPct != null ? Math.min(100, ramPct) : 0}%` }}
            />
          </div>
        </div>

        {/* Bottom-Left: Disk */}
        <div className="cyber-metric-card">
          <div className="metric-header">
            <span className="metric-tag tag-disk">Disk</span>
            <span className="metric-value">{isOnline && diskPct != null ? `${Math.round(diskPct)}%` : '—'}</span>
          </div>
          <div className="metric-subtext">
            {isOnline && diskUsed != null && diskTotal != null ? `${formatBytes(diskUsed)} / ${formatBytes(diskTotal)}` : '—'}
          </div>
        </div>

        {/* Bottom-Right: Network */}
        <div className="cyber-metric-card">
          <div className="metric-header">
            <span className="metric-tag tag-net">Network</span>
            <span className="metric-value">{isOnline && netRxFormatted ? `${netRxFormatted} ↓` : '—'}</span>
          </div>
          <div className="metric-subtext subtext-right">
            {isOnline && netTxFormatted ? `${netTxFormatted} ↑` : '—'}
          </div>
        </div>
      </div>
        </>
      )}
    </div>
  );
}

export default function FleetGridTab({ nodes, query, setQuery, onSelectNode, onAddNode, onRemoveNode, onHostsChanged, onToast, CAN_WRITE, refreshMs, initialFilter = 'all' }) {
  const [filterState, setFilterState] = useState(initialFilter);
  const [sortBy, setSortBy] = useState('name-asc');
  const [displayMode, setDisplayMode] = useState('grid');
  // One request per refresh for every card's numbers; each card adds only its own CPU history.
  const hosts = usePolling(() => api.getFleetHosts(), [], refreshMs, true);
  const hostById = useMemo(() => new Map((hosts.data?.items || []).map((h) => [h.node_id, h])), [hosts.data]);
  const pending = hosts.data?.pending || [];

  async function approve(host) {
    try {
      await api.approveNode(host.node_id);
      onToast?.(`${host.hostname} approved: it is polled from now on`);
      hosts.refresh();
      onHostsChanged?.();
    } catch (err) {
      onToast?.(err.message, true);
    }
  }

  // Dynamic filter pill counts
  const counts = useMemo(() => {
    const total = nodes.length;
    const online = nodes.filter((n) => n.reachability === 'reachable').length;
    const offline = total - online;
    const alerts = nodes.filter((n) => (n.active_alerts_count || 0) > 0).length;
    const attention = nodes.filter((n) => n.reachability !== 'reachable' || Number(n.active_alerts_count || 0) > 0).length;
    return { total, online, offline, alerts, attention };
  }, [nodes]);

  const processedNodes = useMemo(() => {
    let result = [...nodes];

    // 1. Text Search Filter
    if (query && query.trim()) {
      const q = query.toLowerCase();
      result = result.filter(
        (n) =>
          n.hostname.toLowerCase().includes(q) ||
          (n.collector_url && n.collector_url.toLowerCase().includes(q)) ||
          (n.os_type && n.os_type.toLowerCase().includes(q))
      );
    }

    // 2. Filter Pills
    if (filterState === 'online') {
      result = result.filter((n) => n.reachability === 'reachable');
    } else if (filterState === 'offline') {
      result = result.filter((n) => n.reachability !== 'reachable');
    } else if (filterState === 'alerts') {
      result = result.filter((n) => (n.active_alerts_count || 0) > 0);
    } else if (filterState === 'attention') {
      result = result.filter((n) => n.reachability !== 'reachable' || Number(n.active_alerts_count || 0) > 0);
    }

    // 3. Quick Sorting
    result.sort((a, b) => {
      const aOnline = a.reachability === 'reachable';
      const bOnline = b.reachability === 'reachable';

      if (sortBy === 'name-asc') {
        return a.hostname.localeCompare(b.hostname);
      }
      if (sortBy === 'online-first') {
        if (aOnline !== bOnline) return aOnline ? -1 : 1;
        return a.hostname.localeCompare(b.hostname);
      }
      if (sortBy === 'offline-first') {
        if (aOnline !== bOnline) return aOnline ? 1 : -1;
        return a.hostname.localeCompare(b.hostname);
      }
      return 0;
    });

    return result;
  }, [nodes, query, filterState, sortBy]);

  return (
    <div className="fleet-grid-wrapper">
      <section className="fleet-page-heading">
        <div>
          <h1>Hosts</h1>
          <p>{counts.total} active {counts.total === 1 ? 'host' : 'hosts'}. Browse enabled machines, inspect current collector health, and open host telemetry.</p>
        </div>
        {CAN_WRITE && <button className="fleet-primary-button" onClick={onAddNode}><span aria-hidden="true">+</span>Register host</button>}
      </section>
      {/* Host status filters, sorting, and view density */}
      <div
        className="fleet-controls-bar"
        style={{
          display: 'flex',
          gap: 12,
          alignItems: 'center',
          flexWrap: 'wrap',
          marginBottom: 16,
          background: '#212121',
          border: '1px solid #3C3C3C',
          borderRadius: '6px',
          padding: '8px 12px',
        }}
      >
        {/* Filter Pills */}
        <div className="filter-pills-group" style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
          <button
            className={`filter-pill-btn ${filterState === 'all' ? 'active' : ''}`}
            onClick={() => setFilterState('all')}
          >
            All ({counts.total})
          </button>
          <button
            className={`filter-pill-btn ${filterState === 'online' ? 'active' : ''}`}
            onClick={() => setFilterState('online')}
          >
            Online ({counts.online})
          </button>
          <button
            className={`filter-pill-btn ${filterState === 'offline' ? 'active' : ''}`}
            onClick={() => setFilterState('offline')}
          >
            Stale / offline ({counts.offline})
          </button>
          <button
            className={`filter-pill-btn ${filterState === 'attention' ? 'active' : ''}`}
            onClick={() => setFilterState('attention')}
          >
            Needs attention ({counts.attention})
          </button>
          <button
            className={`filter-pill-btn ${filterState === 'alerts' ? 'active' : ''}`}
            onClick={() => setFilterState('alerts')}
          >
            Alerts ({counts.alerts})
          </button>
        </div>

        {/* Quick Sorting Dropdown */}
        <div className="sort-dropdown-container">
          <select
            className="in sort-select"
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value)}
            aria-label="Sort target hosts"
            style={{ padding: '8px 12px', fontSize: '12px', borderRadius: '4px', background: '#2B2B2B', borderColor: '#3C3C3C', color: '#FFFFFF', fontWeight: 600, cursor: 'pointer', fontFamily: 'JetBrains Mono, monospace' }}
          >
            <option value="name-asc">Name (A-Z)</option>
            <option value="online-first">Status (Online First)</option>
            <option value="offline-first">Status (Offline First)</option>
          </select>
        </div>
        <div className="host-view-toggle" role="group" aria-label="Host display density">
          <button type="button" className={displayMode === 'grid' ? 'active' : ''} onClick={() => setDisplayMode('grid')} aria-pressed={displayMode === 'grid'} aria-label="Grid view"><Grid2X2 size={15} /></button>
          <button type="button" className={displayMode === 'list' ? 'active' : ''} onClick={() => setDisplayMode('list')} aria-pressed={displayMode === 'list'} aria-label="List view"><List size={16} /></button>
        </div>
      </div>

      {hosts.error && <ErrorLine warn>Could not load host readings: {hosts.error}</ErrorLine>}
      {pending.length > 0 && (
        <section className="fleet-host-table-wrap" aria-label="Hosts waiting for approval" style={{ marginBottom: 16 }}>
          <p style={{ margin: '0 0 8px', color: '#B5B5B5', fontSize: 13 }}>
            <strong style={{ color: '#FFFFFF' }}>Waiting for approval.</strong> These hosts enrolled themselves with the install command. PALANTIR does not contact them until an admin approves them.
          </p>
          {pending.map((p) => (
            <div className="fleet-host-table-row" key={p.node_id}>
              <span className="fleet-host-table-name"><strong>{p.hostname}</strong><small>{p.collector_url || '—'}</small></span>
              <span className="fleet-host-table-status unknown"><span className="shell-status-dot" />pending</span>
              <span className="fleet-host-table-time">enrolled {formatRelative(p.registered_at)}</span>
              <span />
              <span className="fleet-host-table-actions">{CAN_WRITE && <button type="button" className="btn primary" onClick={() => approve(p)} aria-label={`Approve ${p.hostname}`}>Approve</button>}</span>
            </div>
          ))}
        </section>
      )}
      {processedNodes.length === 0 ? (
        <div style={{ textAlign: 'center', padding: '36px 16px', background: '#212121', border: '1px dashed #3C3C3C', borderRadius: '6px' }}>
          <div style={{ color: '#B5B5B5', fontSize: '13.5px', marginBottom: '14px' }}>
            {nodes.length === 0 ? 'No hosts are registered in this fleet.' : 'No hosts match your search or active filter.'}
          </div>
          <div style={{ display: 'flex', gap: '10px', justifyContent: 'center' }}>
            {(query || filterState !== 'all') && (
              <button
                type="button"
                className="btn"
                onClick={() => { setQuery(''); setFilterState('all'); }}
                style={{ fontSize: '12px', padding: '6px 14px' }}
              >
                Reset Filters
              </button>
            )}
            {CAN_WRITE && (
              <button
                type="button"
                className="btn primary"
                onClick={onAddNode}
                style={{ fontSize: '12px', padding: '6px 16px', background: '#2196F3', color: '#1E1E1E', fontWeight: 600 }}
              >
                + Add Host
              </button>
            )}
          </div>
        </div>
      ) : (
        <div className={displayMode === 'grid' ? 'fleet-cards-grid' : 'fleet-host-table-wrap'}>
          {displayMode === 'list' && <div className="fleet-host-table-head"><span>Host</span><span>Status</span><span>Last contact</span><span>Alerts</span><span /></div>}
          {processedNodes.map((n) => (
            displayMode === 'grid' ? (
              <NodeCard key={n.id} node={n} host={hostById.get(n.id)} onSelect={onSelectNode} onRemove={() => onRemoveNode(n)} CAN_WRITE={CAN_WRITE} refreshMs={refreshMs} />
            ) : (
              <div className="fleet-host-table-row" key={n.id} role="button" tabIndex={0} onClick={() => onSelectNode(n.id)} onKeyDown={(event) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); onSelectNode(n.id); } }}>
                <span className="fleet-host-table-name"><strong>{n.hostname}</strong><small>{n.collector_url || n.os_type || '—'}</small></span>
                <span className={`fleet-host-table-status ${n.reachability || 'unknown'}`}><span className="shell-status-dot" />{n.reachability || 'unknown'}</span>
                <span className="fleet-host-table-time">{n.last_seen_at ? formatRelative(n.last_seen_at) : '—'}</span>
                <span className={n.active_alerts_count ? 'fleet-host-table-alerts has-alerts' : 'fleet-host-table-alerts'}>{n.active_alerts_count || '—'}</span>
                <span className="fleet-host-table-actions">{CAN_WRITE && <button type="button" className="fleet-host-deactivate" aria-label={`Deactivate ${n.hostname}`} onClick={(event) => { event.stopPropagation(); onRemoveNode(n); }}>Deactivate</button>}</span>
              </div>
            )
          ))}
          {displayMode === 'grid' && CAN_WRITE && filterState === 'all' && !query && (
            <div
              role="button"
              tabIndex={0}
              aria-label="Register a new target host node"
              className="cyber-node-card add-node-card focus-visible:ring-2 focus-visible:ring-[#2196F3]"
              onClick={onAddNode}
              onKeyDown={(e) => (e.key === 'Enter' || e.key === ' ') && onAddNode()}
            >
              <div className="add-node-content">
                <div className="add-node-icon" style={{ color: '#2196F3' }}>+</div>
                <div className="add-node-title" style={{ color: '#FFFFFF' }}>Add Host</div>
                <span style={{ fontSize: 12, color: '#B5B5B5' }}>Press [a] to quickly enroll</span>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
