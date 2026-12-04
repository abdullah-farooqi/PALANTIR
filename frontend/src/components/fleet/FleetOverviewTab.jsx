import { useMemo } from 'react';
import { Activity, AlertTriangle, ArrowRight, CircleDot, Clock3, Server, ShieldAlert } from 'lucide-react';
import { api } from '../../api';
import { usePolling } from '../../hooks/usePolling';
import { formatAgo, formatBytes, formatDateTime, formatNumber, formatRelative } from '../../lib/format';
import { eventHeadline, eventReading, eventStatus, hostStatus, investigationStatus, triggerPhrase } from '../../lib/events';

function StatCard({ label, value, detail, icon: Icon, tone = 'neutral', onClick }) {
  const content = (
    <>
      <div className="fleet-stat-top"><span>{label}</span><Icon size={16} aria-hidden="true" /></div>
      <div className={`fleet-stat-value ${tone}`}>{value}</div>
      <div className="fleet-stat-detail">{detail}</div>
    </>
  );
  return onClick
    ? <button className="fleet-stat-card is-clickable" onClick={onClick}>{content}</button>
    : <section className="fleet-stat-card">{content}</section>;
}

// A small labelled status, so a colour never has to be guessed.
function FleetPill({ tone = 'neutral', icon: Icon, title, children }) {
  return <span className={`fleet-pill ${tone}`} title={title}>{Icon && <Icon size={12} aria-hidden="true" />}{children}</span>;
}

function hostAddress(node) {
  const address = node.collector_url?.replace(/^https?:\/\//, '').replace(/\/.*$/, '') || '';
  return address.endsWith(':20000') ? address.slice(0, -6) : address || '—';
}

function eventDescription(event) {
  if (event.event_type === 'alert') return event.alert_name || event.chart || 'Alert event';
  const contexts = event.contexts || [];
  return contexts.length ? contexts.join(', ') : 'Anomaly event';
}

export default function FleetOverviewTab({ fleet, nodes = [], query = '', onSelectNode, onChangeView, onShowHosts, onSelectInvestigation, onAddNode, canWrite, refreshMs }) {
  const events = usePolling(() => api.getEvents({ event_type: 'all', limit: 8 }), [], refreshMs, true);
  const investigations = usePolling(() => api.searchInvestigations({ limit: 5 }), [], refreshMs, true);
  const cpuTelemetry = usePolling(() => api.getFleetTelemetry(10), [], refreshMs, true);
  const summary = fleet?.data?.summary;
  const counts = summary?.nodes;
  const attentionTotal = nodes.filter((node) => node.reachability !== 'reachable' || Number(node.active_alerts_count || 0) > 0).length;
  const alertingHosts = nodes.filter((node) => Number(node.active_alerts_count || 0) > 0).length;
  const filteredNodes = useMemo(() => {
    const needle = query.trim().toLowerCase();
    if (!needle) return nodes;
    return nodes.filter((node) => [node.hostname, node.collector_url, node.os_type].some((field) => String(field || '').toLowerCase().includes(needle)));
  }, [nodes, query]);
  const attention = useMemo(() => filteredNodes
    .filter((node) => node.reachability !== 'reachable' || Number(node.active_alerts_count || 0) > 0)
    .sort((a, b) => Number(b.active_alerts_count || 0) - Number(a.active_alerts_count || 0) || a.hostname.localeCompare(b.hostname)), [filteredNodes]);
  const latestEvents = events.data?.items || [];
  const recentInvestigations = investigations.data?.items || [];
  const topCpuHosts = (cpuTelemetry.data?.items || []).filter((item) => {
    const needle = query.trim().toLowerCase();
    return !needle || [item.hostname, item.collector_url, item.os_type].some((field) => String(field || '').toLowerCase().includes(needle));
  }).slice(0, 8);

  return (
    <div className="fleet-overview">
      <section className="fleet-page-heading">
        <div>
          <div className="fleet-eyebrow"><span>Operations</span><span className="fleet-heading-divider" /><span>Live fleet state</span></div>
          <h1>Fleet overview</h1>
          <p>Current host reachability, active alerts, and recent activity from the connected PALANTIR services.</p>
        </div>
        <div className="fleet-heading-actions">
          <span className="fleet-updated-at"><Clock3 size={14} />{summary?.generated_at ? `Updated ${formatRelative(summary.generated_at)}` : 'Waiting for fleet summary'}</span>
          {canWrite && <button className="fleet-primary-button" onClick={onAddNode}><Server size={15} />Register host</button>}
        </div>
      </section>

      <section className="fleet-stat-grid" aria-label="Fleet summary">
        <StatCard label="Enabled hosts" value={counts ? counts.enabled : '—'} detail={counts ? `${counts.total} registered in total` : 'Waiting for fleet summary'} icon={Server} />
        <StatCard label="Reachable" value={counts ? counts.reachable : '—'} detail={counts ? 'Reporting within the reachability window' : 'Host status unavailable'} icon={CircleDot} tone="good" onClick={() => onShowHosts('online')} />
        <StatCard label="Needs attention" value={counts ? attentionTotal : '—'} detail={counts ? `${counts.stale} stale · ${counts.unreachable} unreachable · ${alertingHosts} with alerts` : 'Host status unavailable'} icon={AlertTriangle} tone={attentionTotal ? 'warning' : 'neutral'} onClick={() => onShowHosts('attention')} />
        <StatCard label="Active alerts" value={summary?.active_alerts ? summary.active_alerts.count : '—'} detail="Open warning and critical alerts" icon={ShieldAlert} tone={summary?.active_alerts?.count ? 'critical' : 'neutral'} onClick={() => onChangeView('events')} />
        <StatCard label="Anomalies · 24h" value={summary?.recent_anomalies ? summary.recent_anomalies.count : '—'} detail="Detected in the past 24 hours" icon={Activity} onClick={() => onChangeView('events')} />
      </section>

      <section className="fleet-overview-grid">
        <div className="fleet-panel fleet-attention-panel">
          <div className="fleet-panel-header">
            <div><div className="fleet-panel-kicker">Host health</div><h2>Needs attention</h2></div>
            <button className="fleet-text-link" onClick={() => onShowHosts('all')}>All hosts <ArrowRight size={14} /></button>
          </div>
          {fleet?.loading && !fleet?.data ? <div className="fleet-panel-empty">Loading host status…</div> : attention.length ? (
            <div className="fleet-host-list">
              {attention.slice(0, 8).map((node) => {
                const status = hostStatus(node.reachability);
                const alerts = Number(node.active_alerts_count || 0);
                return (
                  <button className="fleet-host-row fleet-host-row-v2" key={node.id} onClick={() => onSelectNode(node.id)}>
                    <span className="fleet-host-main">
                      <strong>{node.hostname}</strong>
                      <small><span className="fleet-address">{hostAddress(node)}</span><span className="fleet-sep" aria-hidden="true">·</span>{node.last_seen_at ? `Last seen ${formatAgo(node.last_seen_at)}` : 'Never contacted'}</small>
                    </span>
                    <span className="fleet-row-end">
                      {alerts > 0 && <FleetPill tone="critical" icon={AlertTriangle} title="Open warning or critical alerts on this host">{alerts} active alert{alerts === 1 ? '' : 's'}</FleetPill>}
                      <FleetPill tone={status.tone} title={status.hint}>{status.label}</FleetPill>
                    </span>
                    <ArrowRight className="fleet-row-arrow" size={14} aria-hidden="true" />
                  </button>
                );
              })}
            </div>
          ) : (
            <div className="fleet-panel-empty"><CircleDot size={17} />{query ? 'No hosts match this search.' : counts?.enabled === 0 ? 'No hosts are registered in this fleet.' : counts ? 'No hosts currently need attention.' : 'Host status is not available yet.'}</div>
          )}
          {attention.length > 8 && <button className="fleet-panel-footer-link" onClick={() => onShowHosts('attention')}>View all {attention.length} hosts needing attention <ArrowRight size={14} /></button>}
        </div>

        <div className="fleet-panel fleet-events-panel">
          <div className="fleet-panel-header">
            <div><div className="fleet-panel-kicker">Latest from event feed</div><h2>Recent events</h2></div>
            <button className="fleet-text-link" onClick={() => onChangeView('events')}>Open feed <ArrowRight size={14} /></button>
          </div>
          {events.error && <div className="fleet-inline-error">{events.error}</div>}
          {events.loading && !events.data ? <div className="fleet-panel-empty">Loading events…</div> : latestEvents.length ? (
            <div className="fleet-event-list">
              {latestEvents.slice(0, 6).map((event) => {
                const status = eventStatus(event);
                const reading = eventReading(event);
                return (
                  <button className="fleet-event-row fleet-event-row-v2" key={`${event.event_type}-${event.id}`} onClick={() => onChangeView('events')}>
                    <span className="fleet-event-copy">
                      <span className="fleet-event-title">{eventHeadline(event)}</span>
                      <span className="fleet-event-meta">
                        <span className="fleet-event-host" title="The host this happened on"><Server size={12} aria-hidden="true" />{event.hostname || 'Whole fleet'}</span>
                        {reading && <><span className="fleet-sep" aria-hidden="true">·</span><span>{status.tone === 'good' ? 'now' : 'at'} {reading}</span></>}
                        <span className="fleet-sep" aria-hidden="true">·</span><time dateTime={event.occurred_at} title={formatDateTime(event.occurred_at)}>{formatAgo(event.occurred_at)}</time>
                      </span>
                    </span>
                    <FleetPill tone={status.tone} title={status.hint}>{status.label}</FleetPill>
                    <ArrowRight className="fleet-row-arrow" size={14} aria-hidden="true" />
                  </button>
                );
              })}
            </div>
          ) : <div className="fleet-panel-empty">{events.data ? 'No events in the current feed.' : 'Event feed is unavailable.'}</div>}
        </div>

        <div className="fleet-panel fleet-cpu-panel">
          <div className="fleet-panel-header">
            <div><div className="fleet-panel-kicker">Latest full system snapshots</div><h2>Top CPU hosts</h2></div>
            <button className="fleet-text-link" onClick={() => onShowHosts('all')}>All hosts <ArrowRight size={14} /></button>
          </div>
          {cpuTelemetry.error && <div className="fleet-inline-error">{cpuTelemetry.error}</div>}
          {cpuTelemetry.loading && !cpuTelemetry.data ? <div className="fleet-panel-empty">Loading host telemetry…</div> : topCpuHosts.length ? (
            <div className="fleet-cpu-list">
              {topCpuHosts.map((host) => {
                const cpu = Math.max(0, Math.min(100, Number(host.cpu_pct)));
                const ram = host.ram_used_mb != null && host.ram_total_mb != null
                  ? `${formatBytes(host.ram_used_mb * 1024 * 1024)} / ${formatBytes(host.ram_total_mb * 1024 * 1024)}`
                  : 'RAM not reported';
                return (
                  <button className="fleet-cpu-row" key={host.node_id} onClick={() => onSelectNode(host.node_id)}>
                    <span className="fleet-cpu-rank">{formatNumber(host.cpu_pct, 1)}<small>% CPU</small></span>
                    <span className="fleet-cpu-main"><strong>{host.hostname}</strong><small>{ram} · {host.os_type || 'OS not reported'}</small><i aria-hidden="true"><b style={{ width: `${cpu}%` }} /></i></span>
                    <time title={formatDateTime(host.collected_at)}>{formatRelative(host.collected_at)}</time>
                  </button>
                );
              })}
            </div>
          ) : <div className="fleet-panel-empty">{query ? 'No reporting hosts match this search.' : 'No full system snapshots with CPU values are available yet.'}</div>}
        </div>

        <div className="fleet-panel fleet-investigations-panel">
          <div className="fleet-panel-header">
            <div><div className="fleet-panel-kicker">Investigation queue</div><h2>Recent investigations</h2></div>
            <button className="fleet-text-link" onClick={() => onChangeView('investigations')}>View queue <ArrowRight size={14} /></button>
          </div>
          {investigations.error && <div className="fleet-inline-error">{investigations.error}</div>}
          {investigations.loading && !investigations.data ? <div className="fleet-panel-empty">Loading investigations…</div> : recentInvestigations.length ? (
            <div className="fleet-investigation-list">
              {recentInvestigations.slice(0, 5).map((item) => {
                const status = investigationStatus(item);
                const host = item.node_hostname || nodes.find((node) => node.id === item.node_id)?.hostname || `Host ${item.node_id}`;
                return (
                  <button className="fleet-investigation-row fleet-investigation-row-v2" key={item.id} onClick={() => onSelectInvestigation(item.id)}>
                    <span className="fleet-investigation-copy">
                      <strong>{host}</strong>
                      <small>#{item.id}<span className="fleet-sep" aria-hidden="true">·</span>{triggerPhrase(item)}{status.when && <><span className="fleet-sep" aria-hidden="true">·</span>{`${status.verb.toLowerCase()} ${formatAgo(status.when)}`}</>}</small>
                    </span>
                    <FleetPill tone={status.tone}>{status.label}</FleetPill>
                    <ArrowRight className="fleet-row-arrow" size={14} aria-hidden="true" />
                  </button>
                );
              })}
            </div>
          ) : <div className="fleet-panel-empty">{investigations.data ? 'No investigations have been recorded.' : 'Investigation queue is unavailable.'}</div>}
        </div>
      </section>
      <div className="fleet-overview-footnote">Host CPU and memory values come from each host’s latest full system snapshot. The sample time is shown beside each value; per second CPU samples are excluded.</div>
    </div>
  );
}
