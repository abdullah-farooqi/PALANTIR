import { useEffect, useRef, useState } from 'react';
import {
  Activity, AlertTriangle, ChevronDown, Clock3, Gauge, LayoutDashboard,
  Logs, Menu, PanelLeftClose, PanelLeftOpen, RefreshCw, Search, Server,
  Settings2, ShieldCheck, Sparkles, X,
} from 'lucide-react';
import { UI_ROLE } from '../../lib/role';
import { formatClock, formatRelative, formatTime } from '../../lib/format';
import { connectionState } from '../../lib/a11y';

export const VIEWS = [
  { key: 'fleet-overview', label: 'Fleet Overview' },
  { key: 'fleet', label: 'Hosts' },
  { key: 'events', label: 'Alerts & Events' },
  { key: 'logs', label: 'Logs' },
  { key: 'investigations', label: 'Investigations' },
  { key: 'agent', label: 'Query Console' },
  { key: 'settings', label: 'Settings' },
  { key: 'overview', label: 'Host Overview', sub: true },
  { key: 'inventory', label: 'Host Inventory', sub: true },
  { key: 'pcap', label: 'Network Evidence', sub: true },
];

export const REFRESH_OPTIONS = [
  { value: 5000, label: '5 sec' },
  { value: 10000, label: '10 sec' },
  { value: 30000, label: '30 sec' },
  { value: 0, label: 'Paused' },
];

const MAIN_NAV = [
  { key: 'fleet-overview', label: 'Fleet Overview', icon: LayoutDashboard },
  { key: 'fleet', label: 'Hosts', icon: Server },
  { key: 'events', label: 'Alerts & Events', icon: AlertTriangle },
  { key: 'logs', label: 'Logs', icon: Logs },
  { key: 'investigations', label: 'Investigations', icon: ShieldCheck },
  { key: 'pcap', label: 'Network Evidence', icon: Activity },
  { key: 'agent', label: 'Query Console', icon: Sparkles },
];

// Network Evidence opens on the host header, so the shell gives it a hidden page heading.
const OWN_HEADING = ['fleet-overview', 'fleet', 'agent', 'settings'];
// The top-bar host filter only changes these views; elsewhere it would do nothing, so it is not shown.
const HOST_FILTER_VIEWS = ['fleet-overview', 'fleet'];

function getPage(view) {
  if (view === 'overview') return 'Host Overview';
  if (view === 'inventory') return 'Host Inventory';
  if (view === 'pcap') return 'Network Evidence';
  return VIEWS.find((item) => item.key === view)?.label || 'Fleet Overview';
}

function StatusDot({ tone = 'ok' }) {
  return <span className={`shell-status-dot ${tone}`} aria-hidden="true" />;
}

export function TopBar({
  view, setView, fleet, refreshMs, setRefreshMs, refreshing, onRefresh,
  query, setQuery, node, scope, onOpenCommandPalette, children,
}) {
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [now, setNow] = useState(Date.now());
  const menuButtonRef = useRef(null);
  const sidebarCloseRef = useRef(null);
  const mainRef = useRef(null);
  const wasMobileOpen = useRef(false);
  const summary = fleet?.data?.summary;
  const opsHealth = fleet?.data?.ops;
  const summaryComponents = [summary?.health?.api, summary?.health?.database, ...Object.values(summary?.health?.workers || {})].filter(Boolean);
  const operationsComponents = [opsHealth?.api, opsHealth?.database, opsHealth?.redis, opsHealth?.celery?.workers, opsHealth?.celery?.beat_dispatch, ...Object.values(opsHealth?.tasks || {})].filter(Boolean);
  const healthComponents = operationsComponents.length ? operationsComponents : summaryComponents;
  const unhealthyComponents = healthComponents.filter((component) => !['running', 'healthy'].includes(component.status)).length;
  const connection = connectionState(fleet);
  const healthTone = connection ? 'warn' : !healthComponents.length ? 'unknown' : opsHealth?.status === 'degraded' || unhealthyComponents ? 'warn' : 'ok';
  const healthDetail = connection ? 'cannot reach the server; health is unknown' : healthTone === 'unknown' ? 'health state unavailable' : healthTone === 'ok' ? 'dependency checks healthy' : unhealthyComponents ? `${unhealthyComponents} health check(s) need attention` : 'the pipeline reports a degraded state';
  const fleetCount = summary?.nodes?.enabled ?? fleet?.data?.nodes?.length ?? 0;
  const hostViews = ['overview', 'inventory'];
  // Alerts, logs and investigations opened from a host header stay "inside" that host.
  const selectedHostView = hostViews.includes(view) || (scope === 'node' && ['events', 'logs', 'investigations', 'pcap'].includes(view));
  const filtersHosts = HOST_FILTER_VIEWS.includes(view);
  const navActive = (key) => (selectedHostView ? key === 'fleet' : view === key);

  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(id);
  }, []);

  useEffect(() => {
    document.title = `${getPage(view)} · PALANTIR`;
  }, [view]);

  // Mobile drawer: focus goes in, Escape closes it, and focus returns to the menu button.
  useEffect(() => {
    if (!mobileOpen) {
      if (wasMobileOpen.current) menuButtonRef.current?.focus();
      wasMobileOpen.current = false;
      return undefined;
    }
    wasMobileOpen.current = true;
    sidebarCloseRef.current?.focus();
    const onKey = (event) => { if (event.key === 'Escape') setMobileOpen(false); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [mobileOpen]);

  function skipToMain(event) {
    event.preventDefault(); // the app routes on the URL hash, so do not change it
    mainRef.current?.focus();
  }

  function navigate(nextView) {
    setView(nextView);
    setMobileOpen(false);
  }

  return (
    <div className={`app-shell ${collapsed ? 'is-collapsed' : ''}`}>
      <a href="#main-content" className="shell-skip-link" onClick={skipToMain}>Skip to main content</a>
      {mobileOpen && <button className="shell-mobile-scrim" aria-label="Close navigation" onClick={() => setMobileOpen(false)} />}
      <aside className={`shell-sidebar ${mobileOpen ? 'mobile-open' : ''}`} aria-label="Primary navigation">
        <div className="shell-brand-row">
          <button className="shell-brand" onClick={() => navigate('fleet-overview')} aria-label="PALANTIR fleet overview">
            <span className="shell-brand-mark">P</span>
            <span className="shell-brand-copy"><strong>PALANTIR</strong><small>Fleet operations</small></span>
          </button>
          <button className="shell-icon-button shell-collapse-button" onClick={() => setCollapsed((value) => !value)} aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'} title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}>
            {collapsed ? <PanelLeftOpen size={16} /> : <PanelLeftClose size={16} />}
          </button>
          <button ref={sidebarCloseRef} className="shell-icon-button shell-close-mobile" onClick={() => setMobileOpen(false)} aria-label="Close navigation"><X size={17} /></button>
        </div>

        <div className="shell-nav-label">Workspace</div>
        <nav className="shell-nav">
          {MAIN_NAV.map(({ key, label, icon: Icon, preview }) => (
            <button key={key} className={`shell-nav-item ${navActive(key) ? 'active' : ''}`} onClick={() => navigate(key)} aria-current={navActive(key) ? 'page' : undefined} aria-label={label} title={`${label} (Alt+${MAIN_NAV.findIndex((item) => item.key === key) + 1})`}>
              <Icon size={17} strokeWidth={1.8} aria-hidden="true" />
              <span className="shell-nav-text">{label}</span>
              {preview && <span className="shell-preview-label">Preview</span>}
            </button>
          ))}
        </nav>

        <div className="shell-sidebar-spacer" />
        <div className="shell-sidebar-status">
          <div className="shell-sidebar-status-head"><Activity size={14} aria-hidden="true" /><span className="shell-nav-text">Pipeline status</span><StatusDot tone={healthTone} /></div>
          <div className="shell-nav-text shell-sidebar-status-copy">{fleetCount} registered {fleetCount === 1 ? 'host' : 'hosts'} · {healthDetail}</div>
        </div>
        <button className={`shell-nav-item shell-settings-item ${view === 'settings' ? 'active' : ''}`} onClick={() => navigate('settings')} aria-current={view === 'settings' ? 'page' : undefined} aria-label="Settings" title="Settings (Alt+8)">
          <Settings2 size={17} strokeWidth={1.8} aria-hidden="true" /><span className="shell-nav-text">Settings</span>
        </button>
        <div className="shell-user-row">
          <span className="shell-user-avatar">{UI_ROLE === 'admin' ? 'A' : 'R'}</span>
          <span className="shell-user-copy"><strong>{UI_ROLE === 'admin' ? 'Administrator' : 'Read only'}</strong><small>{UI_ROLE === 'admin' ? 'Admin access' : 'Read access'}</small></span>
        </div>
      </aside>

      <div className="shell-main-column" inert={mobileOpen ? '' : undefined}>
        <header className="shell-topbar">
          <button ref={menuButtonRef} className="shell-icon-button shell-mobile-menu" onClick={() => setMobileOpen(true)} aria-label="Open navigation" aria-expanded={mobileOpen}><Menu size={18} aria-hidden="true" /></button>
          <nav className="shell-breadcrumbs" aria-label="Breadcrumb">
            <span>Operations</span><span className="shell-crumb-sep" aria-hidden="true">/</span>
            {selectedHostView && node && <><button onClick={() => navigate('fleet')}>Hosts</button><span className="shell-crumb-sep" aria-hidden="true">/</span><strong>{node.hostname}</strong><span className="shell-crumb-sep" aria-hidden="true">/</span></>}
            <strong aria-current="page">{getPage(view)}</strong>
          </nav>
          <div className="shell-global-search">
            {filtersHosts && (
              <>
                <Search size={15} aria-hidden="true" />
                <input
                  className="app-search-input"
                  value={query || ''}
                  onChange={(event) => setQuery(event.target.value)}
                  placeholder="Filter hosts…"
                  aria-label="Filter hosts by name or address"
                />
              </>
            )}
            <button type="button" className={`shell-palette-button ${filtersHosts ? '' : 'is-wide'}`} onClick={onOpenCommandPalette} aria-label="Open command palette: jump to a page, host or action" title="Open command palette (Ctrl+K, / or Alt+9)">
              <Search size={17} aria-hidden="true" className="shell-palette-icon" />
              {!filtersHosts && <span className="shell-palette-text">Jump to a page, host or action…</span>}
              <kbd>Ctrl+K</kbd>
            </button>
          </div>
          <div className="shell-topbar-right">
            <span className="shell-freshness" title={summary?.latest_metric_at ? `Latest metric collected ${summary.latest_metric_at}` : 'No metric has been collected yet'}>
              <StatusDot tone="unknown" />
              <span>{summary?.latest_metric_at ? `Latest metric ${formatRelative(summary.latest_metric_at)}` : 'No metrics collected yet'}</span>
            </span>
            <span className={`shell-health-pill ${healthTone}`} title={healthDetail} role="status">
              <StatusDot tone={healthTone} /><span>{connection ? 'Offline' : healthTone === 'ok' ? 'Systems normal' : healthTone === 'warn' ? 'Check pipeline' : 'Health unknown'}</span>
            </span>
            <span className="shell-clock"><Clock3 size={14} aria-hidden="true" /><span>{formatClock(now)}</span></span>
          </div>
        </header>
        <div className="shell-toolbar">
          <div className="shell-toolbar-context">
            {node && selectedHostView ? <><Server size={14} aria-hidden="true" /><span>Host workspace</span></> : <><Gauge size={14} aria-hidden="true" /><span>Fleet operations workspace</span></>}
          </div>
          {/* Query Console has nothing live and Settings has its own refresh control (from GitHub main). */}
          {!['agent', 'settings'].includes(view) && <div className="shell-toolbar-actions">
            <label className="shell-refresh-select"><span>Refresh</span><select value={refreshMs} onChange={(event) => setRefreshMs(Number(event.target.value))} aria-label="Telemetry refresh interval">{REFRESH_OPTIONS.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}</select><ChevronDown size={13} aria-hidden="true" /></label>
            <button className="shell-refresh-button" onClick={onRefresh} disabled={refreshing} title="Refresh fleet and current host data"><RefreshCw size={14} className={refreshing ? 'is-spinning' : ''} aria-hidden="true" /><span>Refresh</span></button>
          </div>}
        </div>
        <main id="main-content" ref={mainRef} tabIndex={-1} className="term-main shell-content">
          {!OWN_HEADING.includes(view) && <h1 className="sr-only">{getPage(view)}</h1>}
          {connection === 'lost' && (
            <div role="alert" className="shell-offline">
              <span>Connection to the PALANTIR server was lost. What you see is from {fleet.updatedAt ? formatTime(fleet.updatedAt) : 'earlier'} and may be out of date.</span>
              <button type="button" className="btn sm" onClick={onRefresh} disabled={refreshing}>{refreshing ? 'Retrying…' : 'Retry now'}</button>
            </div>
          )}
          {children}
        </main>
      </div>
    </div>
  );
}
