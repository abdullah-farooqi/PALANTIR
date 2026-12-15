import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AlertTriangle } from 'lucide-react';
import { api } from './api';
import { useFleet } from './hooks/useFleet';
import { useNodeData } from './hooks/useNodeData';
import { RANGES } from './lib/metrics';
import { CAN_WRITE } from './lib/role';
import ErrorBoundary from './components/ui/ErrorBoundary';
import { REFRESH_OPTIONS, TopBar, VIEWS } from './components/layout/Layout';
import OverviewTab from './components/node/OverviewTab';
import InventoryTab, { INVENTORY_SECTIONS } from './components/node/InventoryTab';
import SystemTab from './components/node/SystemTab';
import AlertsTab from './components/node/AlertsTab';
import LogsTab from './components/node/LogsTab';
import InvestigationsTab from './components/investigations/InvestigationsTab';
import CasesTab from './components/investigations/CasesTab';
import SettingsTab from './components/settings/SettingsTab';
import AddNodeModal from './components/modals/AddNodeModal';
import { Empty, ErrorLine, Toast } from './components/ui/ui';
import ConnectionBanner from './components/ui/ConnectionBanner';
import ErrorPanel from './components/ui/ErrorPanel';
import { DOWN_MESSAGE, useConnection } from './lib/connection';
import EvidencePage from './components/evidence/EvidencePage';
import AgentChatbotTab from './components/node/AgentChatbotTab';
import FleetGridTab from './components/fleet/FleetGridTab';
import FleetOverviewTab from './components/fleet/FleetOverviewTab';
import CommandPalette from './components/layout/CommandPalette';
import PivotForensicDrawer from './components/investigations/PivotForensicDrawer';
import { shortcutFor } from './lib/a11y';
import { useDialog } from './hooks/useDialog';

const read = (k, d) => {
  try {
    const v = window.localStorage.getItem(k);
    return v === null ? d : v;
  } catch (err) {
    return d;
  }
};
const write = (k, v) => {
  try {
    window.localStorage.setItem(k, String(v));
  } catch (err) {
    // storage unavailable — ignore
  }
};

function Dashboard() {
  // A #/evidence link (shared, refreshed or from Back) always opens Network Evidence.
  const [view, setView] = useState(() => (window.location.hash.startsWith('#/evidence') ? 'pcap' : VIEWS.some((v) => v.key === read('palantir.view')) ? read('palantir.view') : 'fleet-overview'));
  const [selectedId, setSelectedId] = useState(() => Number(read('palantir.node', 0)) || null);
  const [range, setRangeState] = useState(() => RANGES.find((r) => r.key === read('palantir.range')) || RANGES[0]);
  const [refreshMs, setRefreshMsState] = useState(() => {
    const v = Number(read('palantir.refresh', 10000));
    return REFRESH_OPTIONS.some((o) => o.value === v) ? v : 10000;
  });
  const [query, setQuery] = useState('');
  const [hostFilter, setHostFilter] = useState('all');
  const [section, setSection] = useState('services');
  const [scope, setScope] = useState(() => ['overview', 'inventory', 'system'].includes(read('palantir.view')) ? 'node' : 'fleet');
  const [focusInv, setFocusInv] = useState(null);
  const [showAdd, setShowAdd] = useState(false);
  const [pendingRemoveNode, setPendingRemoveNode] = useState(null);
  const [toast, setToast] = useState(null);
  const toastTimer = useRef(null);
  const [prevView, setPrevView] = useState('fleet-overview');
  const [commandPaletteOpen, setCommandPaletteOpen] = useState(false);
  const [pivotDrawer, setPivotDrawer] = useState({ isOpen: false, query: '', type: '' });

  const setRange = useCallback((r) => { setRangeState(r); write('palantir.range', r.key); }, []);
  const setRefreshMs = useCallback((v) => { setRefreshMsState(v); write('palantir.refresh', v); }, []);
  const changeView = useCallback((v) => {
    setView((current) => {
      if (current !== 'settings' && v === 'settings') {
        setPrevView(current);
      }
      return v;
    });
    write('palantir.view', v);
    // Leaving Network Evidence drops its address, so a refresh opens the page the user is on.
    if (v !== 'pcap' && window.location.hash.startsWith('#/evidence')) window.history.replaceState(null, '', window.location.pathname + window.location.search);
  }, []);
  const goBack = useCallback(() => {
    setScope('fleet');
    changeView('fleet');
  }, [changeView]);
  const goBackFromSettings = useCallback(() => {
    changeView(prevView || 'fleet');
  }, [changeView, prevView]);
  const navigateShell = useCallback((nextView) => {
    if (['events', 'logs', 'investigations', 'cases', 'pcap'].includes(nextView)) setScope('fleet');
    if (nextView === 'fleet') setHostFilter('all');
    setFocusInv(null);
    changeView(nextView);
  }, [changeView]);
  // An evidence link opens Network Evidence; Back past its first screen returns to the page the link was on.
  const viewRef = useRef(view);
  viewRef.current = view;
  const cameFrom = useRef(null);
  useEffect(() => { if (view !== 'pcap') cameFrom.current = null; }, [view]);
  useEffect(() => {
    const follow = () => {
      const evidence = window.location.hash.startsWith('#/evidence');
      if (evidence && viewRef.current !== 'pcap') {
        cameFrom.current = viewRef.current;
        navigateShell('pcap');
      } else if (!evidence && viewRef.current === 'pcap' && cameFrom.current) {
        changeView(cameFrom.current);
        cameFrom.current = null;
      }
    };
    window.addEventListener('hashchange', follow);
    return () => window.removeEventListener('hashchange', follow);
  }, [navigateShell, changeView]);
  const showHosts = useCallback((filter = 'all') => {
    setHostFilter(filter);
    changeView('fleet');
  }, [changeView]);
  const openInvestigation = useCallback((id) => {
    setScope('fleet');
    setFocusInv(id);
    changeView('investigations');
  }, [changeView]);
  const openCase = useCallback((id) => {
    setFocusInv(id);
    changeView('cases');
  }, [changeView]);
  const notify = useCallback((text, error = false) => {
    setToast({ text, error });
    clearTimeout(toastTimer.current);
    toastTimer.current = setTimeout(() => setToast(null), 4500);
  }, []);

  const openPivot = useCallback((q, type) => {
    if (!q) return;
    setPivotDrawer({ isOpen: true, query: String(q), type: type || 'IPv4' });
  }, []);

  const closePivot = useCallback(() => {
    setPivotDrawer((prev) => ({ ...prev, isOpen: false }));
  }, []);

  const handleFilterAllViews = useCallback((qStr) => {
    setQuery(qStr);
    setHostFilter('all');
    navigateShell('fleet');
    closePivot();
  }, [navigateShell, closePivot]);

  // ---- data -----------------------------------------------------------------
  const fleet = useFleet(refreshMs);
  const nodes = useMemo(() => (fleet.data ? fleet.data.nodes : []), [fleet.data]);

  // Keep the selection valid: stored node if it still exists, otherwise the first node.
  useEffect(() => {
    if (nodes.length === 0) return;
    if (!nodes.some((n) => n.id === selectedId)) setSelectedId(nodes[0].id);
  }, [nodes, selectedId]);
  useEffect(() => { if (selectedId) write('palantir.node', selectedId); }, [selectedId]);

  const node = nodes.find((n) => n.id === selectedId) || null;
  const nodeDataEnabled = ['overview', 'inventory', 'system', 'settings'].includes(view) || (view === 'events' && scope === 'node');
  const nodeData = useNodeData(nodeDataEnabled && node ? node.id : null, range, refreshMs, view, section);

  const refreshAll = useCallback(() => {
    fleet.refresh();
    if (nodeDataEnabled && node) nodeData.refresh();
  }, [fleet, nodeData, nodeDataEnabled, node]);

  const selectNodeDetail = useCallback((nodeId) => {
    setSelectedId(nodeId);
    setScope('node');
    changeView('overview');
  }, [changeView]);

  // From Network Evidence back to one of the host's own tabs.
  const openHostView = useCallback((hostId, nextView) => {
    setSelectedId(hostId);
    setScope('node');
    changeView(nextView);
  }, [changeView]);

  // ---- actions ----------------------------------------------------------------
  const onInvestigate = useCallback(async (type, id, existing, nodeId) => {
    if (existing) {
      setFocusInv(existing);
      changeView('investigations');
      return;
    }
    const target = nodeId || (node && node.id);
    if (!target) return;
    try {
      const inv = await api.triggerInvestigation(target, type || 'manual', id || null);
      notify(`investigation #${inv.id} queued`);
      setFocusInv(inv.id);
      changeView('investigations');
    } catch (err) {
      notify(err.message, true);
    }
  }, [node, notify, changeView]);

  async function removeNode(targetNode) {
    const toRemove = targetNode || node;
    if (!toRemove) return;
    setPendingRemoveNode(toRemove);
  }

  // ---- keyboard (Forensic Instrument hotkeys) -----------------------------------
  useEffect(() => {
    function onKey(e) {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCommandPaletteOpen((prev) => !prev);
        return;
      }
      const shortcut = shortcutFor(e);
      if (shortcut && !showAdd && !pendingRemoveNode && !pivotDrawer.isOpen) {
        e.preventDefault();
        if (shortcut === 'palette') setCommandPaletteOpen(true);
        else { setCommandPaletteOpen(false); navigateShell(shortcut); }
        return;
      }
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      const tag = (e.target && e.target.tagName) || '';
      if (['INPUT', 'TEXTAREA', 'SELECT'].includes(tag)) {
        if (e.key === 'Escape') e.target.blur();
        return;
      }
      if (showAdd || pendingRemoveNode || commandPaletteOpen || pivotDrawer.isOpen) return;
      // Single-key shortcuts can be switched off in Settings (WCAG 2.1.4).
      if (e.key === '/') { e.preventDefault(); setCommandPaletteOpen(true); return; }
      if (read('palantir.singleKeys', 'on') === 'off') return;
      if (e.key === '1') navigateShell('fleet-overview');
      else if (e.key === '2') navigateShell('fleet');
      else if (e.key === '3') navigateShell('events');
      else if (e.key === '4') navigateShell('logs');
      else if (e.key === '[' && nodes.length) {
        const idx = nodes.findIndex((n) => n.id === selectedId);
        setSelectedId(nodes[(idx - 1 + nodes.length) % nodes.length].id);
      }
      else if (e.key === ']' && nodes.length) {
        const idx = nodes.findIndex((n) => n.id === selectedId);
        setSelectedId(nodes[(idx + 1) % nodes.length].id);
      }
      else if (e.key === 'r') refreshAll();
      else if (e.key === 't') setRange(RANGES[(RANGES.findIndex((r) => r.key === range.key) + 1) % RANGES.length]);
      else if (e.key === 'a' && CAN_WRITE) { e.preventDefault(); setShowAdd(true); }
      else if (view === 'inventory') {
        const s = INVENTORY_SECTIONS.find((x) => x.hotkey === e.key);
        if (s) setSection(s.value);
      }
    }
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [nodes, selectedId, range, view, showAdd, pendingRemoveNode, commandPaletteOpen, pivotDrawer.isOpen, refreshAll, navigateShell, setRange]);

  const removeRef = useDialog(Boolean(pendingRemoveNode), () => setPendingRemoveNode(null));

  // ---- render -------------------------------------------------------------------
  const connection = useConnection();
  let body;
  if (fleet.loading && !fleet.data) {
    body = <Empty><span className="spinner" /> connecting to the PALANTIR API…</Empty>;
  } else if (!fleet.data) {
    // The server not answering has its own screen with the commands to bring it back; anything else it said is shown as it is.
    body = connection.down || fleet.error === DOWN_MESSAGE ? (
      <ConnectionBanner screen />
    ) : (
      <ErrorPanel title="The server could not load the fleet" onRetry={fleet.refresh}>
        <p>{fleet.error || 'It did not say why.'}</p>
      </ErrorPanel>
    );
  } else if (view === 'settings') {
    body = (
      <SettingsTab
        node={node}
        data={nodeData.data}
        fleet={fleet}
        refreshMs={refreshMs}
        setRefreshMs={setRefreshMs}
        onRefresh={refreshAll}
        refreshing={fleet.refreshing || nodeData.refreshing}
        onBack={goBackFromSettings}
        onToast={notify}
      />
    );
  } else if (view === 'fleet-overview') {
    body = <FleetOverviewTab fleet={fleet} nodes={nodes} query={query} onSelectNode={selectNodeDetail} onChangeView={changeView} onShowHosts={showHosts} onSelectInvestigation={openInvestigation} onAddNode={() => setShowAdd(true)} canWrite={CAN_WRITE} refreshMs={refreshMs} onPivot={openPivot} />;
  } else if (view === 'pcap') {
    body = <EvidencePage nodeId={selectedId} fromHost={scope === 'node'} onOpenHost={openHostView} onBack={goBack} onOpenInvestigations={() => navigateShell('investigations')} refreshMs={refreshMs} onPivot={openPivot} />;
  } else if (view === 'agent') {
    body = <AgentChatbotTab onToast={notify} />;
  } else if (view === 'fleet') {
    body = (
      <FleetGridTab
        nodes={nodes}
        query={query}
        setQuery={setQuery}
        initialFilter={hostFilter}
        refreshMs={refreshMs}
        onSelectNode={selectNodeDetail}
        onAddNode={() => setShowAdd(true)}
        onRemoveNode={removeNode}
        CAN_WRITE={CAN_WRITE}
        onPivot={openPivot}
      />
    );
  } else if (view === 'events') {
    body = <AlertsTab node={node} state={nodeData} scope={scope} setScope={setScope} onInvestigate={onInvestigate} refreshMs={refreshMs} onBack={goBack} onChangeView={changeView} onPivot={openPivot} onToast={notify} />;
  } else if (view === 'logs') {
    body = <LogsTab node={node} scope={scope} setScope={setScope} refreshMs={refreshMs} onBack={goBack} onChangeView={changeView} onPivot={openPivot} />;
  } else if (view === 'cases') {
    body = <CasesTab refreshMs={refreshMs} focusId={focusInv} onToast={notify} onOpenInvestigation={openInvestigation} />;
  } else if (view === 'investigations') {
    body = <InvestigationsTab node={node} scope={scope} setScope={setScope} refreshMs={refreshMs} focusId={focusInv} onOpenCase={openCase} onToast={notify} onBack={goBack} onChangeView={changeView} fleet={fleet} onPivot={openPivot} />;
  } else if (!node) {
    body = (
      <div style={{ textAlign: 'center', padding: '48px 16px', background: '#212121', border: '1px dashed #3C3C3C', borderRadius: '6px', maxWidth: 640, margin: '40px auto' }}>
        <p style={{ color: '#B5B5B5', fontSize: '13px', marginBottom: '16px' }}>
          No target host node selected for deep telemetry investigation.
        </p>
        <button
          className="btn primary"
          onClick={() => navigateShell('fleet')}
          style={{ background: '#2196F3', color: '#1E1E1E', fontWeight: 600, padding: '7px 20px', borderRadius: '4px', fontSize: '12px' }}
        >
          Select from Hosts Grid
        </button>
      </div>
    );
  } else if (view === 'overview') {
    body = <OverviewTab node={node} state={nodeData} range={range} setRange={setRange} onBack={goBack} onChangeView={changeView} onToast={notify} onRefresh={nodeData.refresh} onPivot={openPivot} />;
  } else if (view === 'inventory') {
    body = <InventoryTab node={node} state={nodeData} section={section} setSection={setSection} onBack={goBack} onChangeView={changeView} onToast={notify} onRefresh={nodeData.refresh} onPivot={openPivot} />;
  } else if (view === 'system') {
    body = <SystemTab node={node} state={nodeData} onBack={goBack} onChangeView={changeView} onRefresh={nodeData.refresh} />;
  } else {
    body = <OverviewTab node={node} state={nodeData} range={range} setRange={setRange} onBack={goBack} onChangeView={changeView} onToast={notify} onRefresh={nodeData.refresh} onPivot={openPivot} />;
  }

  return (
    <>
      <TopBar
        view={view}
        setView={navigateShell}
        fleet={fleet}
        refreshMs={refreshMs}
        setRefreshMs={setRefreshMs}
        refreshing={fleet.refreshing || nodeData.refreshing}
        onRefresh={refreshAll}
        node={node}
        query={query}
        setQuery={setQuery}
        onOpenCommandPalette={() => setCommandPaletteOpen(true)}
      >
        {fleet.data && <ConnectionBanner />}
        {nodeData.error && node && nodeData.data && ['overview', 'inventory', 'system', 'events'].includes(view) && <ErrorLine warn>{nodeData.error}</ErrorLine>}
        {nodeData.error && node && !nodeData.data && ['overview', 'inventory', 'system', 'events'].includes(view) && <ErrorLine>{nodeData.error}</ErrorLine>}
        {body}
      </TopBar>
      {showAdd && <AddNodeModal onClose={() => setShowAdd(false)} onCreated={(n) => { setShowAdd(false); setSelectedId(n.id); fleet.refresh(); notify(`registered ${n.hostname}`); }} />}
      
      <CommandPalette
        isOpen={commandPaletteOpen}
        onClose={() => setCommandPaletteOpen(false)}
        nodes={nodes}
        onSelectNode={(nodeId) => selectNodeDetail(nodeId)}
        onChangeView={(v) => navigateShell(v)}
        onAddNode={() => setShowAdd(true)}
        onTriggerIngest={async () => {
          try {
            const result = await api.triggerIngest();
            notify(result.task_id ? `Telemetry ingest queued (${result.task_id})` : 'Telemetry ingest queued');
            fleet.refresh();
          } catch (err) {
            notify(err.message, true);
          }
        }}
        onExportAlerts={async () => {
          try {
            const res = await api.exportEvents('stix');
            const blob = new Blob([JSON.stringify(res, null, 2)], { type: 'application/json' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = `palantir-alerts-stix-${new Date().toISOString().slice(0, 10)}.json`;
            a.click();
            URL.revokeObjectURL(url);
            notify('STIX 2.1 alert bundle downloaded');
          } catch (err) {
            notify(err.message, true);
          }
        }}
      />

      <PivotForensicDrawer
        isOpen={pivotDrawer.isOpen}
        onClose={closePivot}
        initialQuery={pivotDrawer.query}
        initialType={pivotDrawer.type}
        onFilterAllViews={handleFilterAllViews}
        onToast={notify}
      />

      {/* Themed Safe Deactivation Confirmation Modal */}
      {pendingRemoveNode && (
        <div
          className="modal-back"
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(30, 30, 30, 0.85)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 1000,
          }}
          onMouseDown={(e) => {
            if (e.target === e.currentTarget) setPendingRemoveNode(null);
          }}
        >
          <div
            className="box modal hot"
            ref={removeRef}
            role="dialog"
            aria-modal="true"
            aria-labelledby="deactivate-dialog-title"
            style={{
              maxWidth: 440,
              width: '90%',
              padding: '22px 20px',
              background: '#212121',
              border: '1px solid #FF5252',
              borderRadius: 6,
              boxShadow: '0 10px 30px rgba(0,0,0,0.8)',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 12 }}>
              <AlertTriangle size={18} strokeWidth={1.5} color="#FF5252" aria-hidden="true" />
              <h3 id="deactivate-dialog-title" style={{ margin: 0, fontSize: 15, fontWeight: 600, color: '#FF8A80', fontFamily: 'Space Grotesk, sans-serif' }}>
                Deactivate host node
              </h3>
            </div>

            <p style={{ margin: '0 0 18px', fontSize: 13, color: '#FFFFFF', lineHeight: 1.5, fontFamily: 'Space Grotesk, sans-serif' }}>
              Deactivate host <b style={{ color: '#2196F3', fontFamily: 'JetBrains Mono, monospace' }}>{pendingRemoveNode.hostname}</b>? Historical snapshots will be retained, but active polling and alert evaluation will stop.
            </p>

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 10 }}>
              <button
                type="button"
                className="btn"
                onClick={() => setPendingRemoveNode(null)}
                style={{
                  background: 'transparent',
                  border: '1px solid #3C3C3C',
                  color: '#B5B5B5',
                  padding: '6px 14px',
                  borderRadius: 4,
                  cursor: 'pointer',
                  fontWeight: 600,
                  fontSize: 12,
                }}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn"
                onClick={async () => {
                  const toRemove = pendingRemoveNode;
                  setPendingRemoveNode(null);
                  try {
                    await api.deleteNode(toRemove.id);
                    notify(`${toRemove.hostname} deactivated`);
                    fleet.refresh();
                  } catch (err) {
                    notify(err.message, true);
                  }
                }}
                style={{
                  background: '#FF5252',
                  border: 'none',
                  color: '#1E1E1E',
                  padding: '6px 16px',
                  borderRadius: 4,
                  cursor: 'pointer',
                  fontWeight: 600,
                  fontSize: 12,
                }}
              >
                Confirm Deactivation
              </button>
            </div>
          </div>
        </div>
      )}

      <Toast toast={toast} />
    </>
  );
}

export default function App() {
  return (
    <ErrorBoundary>
      <Dashboard />
    </ErrorBoundary>
  );
}
