import { useRecentChanges } from '../../hooks/useRecentChanges';
import { useEffect, useRef, useState } from 'react';
import { Box, Chips, Empty, ErrorLine } from '../ui/ui';
import NodeHeaderNav from '../layout/NodeHeaderNav';
import { api } from '../../api';
import ContainerRestartModal from '../modals/ContainerRestartModal';
import ConfirmDialog from '../ui/ConfirmDialog';
import { containerFacts, vmFacts } from '../../lib/a11y';
import { useDialog } from '../../hooks/useDialog';
import VmStopModal from '../modals/VmStopModal';
import { Capabilities } from './inventory/Capabilities';
import { Containers } from './inventory/Containers';
import { Services } from './inventory/Services';
import { Sockets } from './inventory/Sockets';
import { Storage } from './inventory/Storage';
import { Vms } from './inventory/Vms';

const SECTIONS = [
  { value: 'services', label: 'Services', hotkey: 's' },
  { value: 'containers', label: 'Containers & pods', hotkey: 'c' },
  { value: 'vms', label: 'Virtual machines', hotkey: 'v' },
  { value: 'sockets', label: 'Network sockets', hotkey: 'k' },
  { value: 'storage', label: 'Storage & I/O', hotkey: 'd' },
  { value: 'caps', label: 'Capabilities', hotkey: 'p' },
];

export default function InventoryTab({ node, state, section, setSection, onBack, onChangeView, onToast, onRefresh, onPivot }) {
  const [filter, setFilter] = useState('');
  // A container or VM the host has just confirmed it changed shows its new state at once.
  const recent = useRecentChanges();

  // Workload Lifecycle Action Modals
  const [pendingContainerAction, setPendingContainerAction] = useState(null);
  const [executingContainerAction, setExecutingContainerAction] = useState(false);

  const [pendingVmAction, setPendingVmAction] = useState(null);
  const [executingVmAction, setExecutingVmAction] = useState(false);
  const [forceVm, setForceVm] = useState(false);

  // Instant Container Log Stream Modal
  const [logContainer, setLogContainer] = useState(null);
  const [logData, setLogData] = useState('');
  const [logLoading, setLogLoading] = useState(false);
  const [logError, setLogError] = useState(null);
  const [logTail, setLogTail] = useState(200);
  const [logWrap, setLogWrap] = useState(true);
  const [copied, setCopied] = useState(false);
  const logsContainerRef = useRef(null);

  const latest = state.data && state.data.latest;

  useEffect(() => {
    if (logsContainerRef.current) {
      logsContainerRef.current.scrollTop = logsContainerRef.current.scrollHeight;
    }
  }, [logData]);

  const logsRef = useDialog(Boolean(logContainer), () => setLogContainer(null));

  async function handleConfirmContainerAction() {
    if (!pendingContainerAction || !node) return;
    setExecutingContainerAction(true);
    const { action, container } = pendingContainerAction;
    const targetId = container.id || container.name;
    const targetName = container.name || targetId;

    try {
      if (action === 'stop') {
        await api.stopContainer(node.id, targetId, 10);
        recent.mark(targetId, 'exited');
        onToast && onToast(`${targetName} stopped.`);
      } else if (action === 'start') {
        await api.startContainer(node.id, targetId);
        recent.mark(targetId, 'running');
        onToast && onToast(`${targetName} started.`);
      } else if (action === 'restart') {
        await api.restartContainer(node.id, targetId, 10);
        recent.mark(targetId, 'running');
        onToast && onToast(`${targetName} restarted.`);
      }
      setPendingContainerAction(null);
      if (onRefresh) onRefresh();
    } catch (err) {
      onToast && onToast(`Failed to ${action} container: ${err.message}`, true);
    } finally {
      setExecutingContainerAction(false);
    }
  }

  async function handleConfirmVmAction() {
    if (!pendingVmAction || !node) return;
    setExecutingVmAction(true);
    const { action, vm } = pendingVmAction;
    // Proxmox addresses guests by numeric vmid; libvirt and VirtualBox by name.
    const targetId = String(vm.runtime?.startsWith('proxmox') && vm.vmid != null ? vm.vmid : vm.name || vm.vmid || '');
    const targetName = vm.name || targetId;

    try {
      if (action === 'stop') {
        await api.stopVm(node.id, targetId, forceVm);
        recent.mark(targetId, forceVm ? 'shut off' : 'shutting down');
        onToast && onToast(forceVm ? `${targetName} powered off.` : `Shutdown signal sent to ${targetName}. It shuts down when the guest has finished.`);
      } else if (action === 'start') {
        await api.startVm(node.id, targetId);
        recent.mark(targetId, 'running');
        onToast && onToast(`${targetName} started.`);
      } else if (action === 'restart') {
        await api.restartVm(node.id, targetId, forceVm);
        recent.mark(targetId, 'running');
        onToast && onToast(forceVm ? `${targetName} was reset.` : `Reboot signal sent to ${targetName}. The guest decides when to reboot.`);
      }
      setPendingVmAction(null);
      if (onRefresh) onRefresh();
    } catch (err) {
      onToast && onToast(`Failed to ${action} VM: ${err.message}`, true);
    } finally {
      setExecutingVmAction(false);
    }
  }

  async function fetchContainerLogs(c, tail = logTail) {
    if (!c || !node) return;
    setLogLoading(true);
    setLogError(null);
    const targetId = c.id || c.name;
    try {
      const res = await api.getContainerLogs(node.id, targetId, tail);
      setLogData(res.logs || '(no logs produced by container)');
    } catch (err) {
      setLogError(err.message || 'Failed to fetch logs');
    } finally {
      setLogLoading(false);
    }
  }

  function handleOpenLogs(c) {
    setLogContainer(c);
    setLogData('');
    setLogError(null);
    fetchContainerLogs(c, logTail);
  }

  function handleCopyLogs() {
    if (!logData) return;
    navigator.clipboard.writeText(logData).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    });
  }

  if (state.loading && !state.data) return <Empty><span className="spinner" /> loading telemetry…</Empty>;
  if (!state.data) return <ErrorLine>{state.error || 'No data'}</ErrorLine>;
  if (!latest) return <ErrorLine>{(state.data.errors && state.data.errors.latest) || 'No telemetry returned'}</ErrorLine>;
  const rawCaps = (node && node.capabilities) || {};
  const caps = (rawCaps && typeof rawCaps === 'object' && rawCaps.capabilities) ? rawCaps.capabilities : rawCaps;

  return (
    <>
      <NodeHeaderNav
        node={node}
        currentView="inventory"
        onViewChange={onChangeView}
        onBack={onBack}
      />

      {/* Main Panel Box */}
      <Box
        n={3}
        title="System inventory"
        hot
        controls={
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <Chips value={section} onChange={setSection} options={SECTIONS} />
            {section !== 'caps' && (
              <input
                className="in"
                style={{
                  width: 160,
                  background: '#0A0B0D',
                  border: '1px solid #1B1F24',
                  borderRadius: 6,
                  padding: '2px 8px',
                  fontSize: 12,
                  color: '#E8EAED',
                  outline: 'none',
                  fontFamily: 'JetBrains Mono, monospace',
                }}
                aria-label="Filter inventory records"
                placeholder="filter records..."
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
              />
            )}
          </div>
        }
      >
        <div
          className="box-scroll"
          style={{
            maxHeight: 'calc(100vh - 210px)',
            border: '1px solid #1D2126',
            borderRadius: 8,
            background: 'rgba(6, 12, 8, 0.6)',
            padding: '12px 14px',
            overflowY: 'auto',
            marginTop: 4,
          }}
        >
          {section === 'services' && <Services latest={latest} filter={filter} />}
          {section === 'containers' && (
            <Containers
              latest={latest}
              filter={filter}
              overrideOf={(id) => recent.current(id, state.updatedAt)}
              onActionContainer={(act) => setPendingContainerAction(act)}
              onViewLogs={handleOpenLogs}
            />
          )}
          {section === 'vms' && (
            <Vms
              latest={latest}
              filter={filter}
              overrideOf={(id) => recent.current(id, state.updatedAt)}
              onActionVm={(act) => {
                setPendingVmAction(act);
                setForceVm(false);
              }}
            />
          )}
          {section === 'sockets' && <Sockets latest={latest} filter={filter} onPivot={onPivot} />}
          {section === 'storage' && <Storage latest={latest} filter={filter} />}
          {section === 'caps' && <Capabilities caps={caps} />}
        </div>
      </Box>

      {/* Dedicated Container Restart Modal matching Stitch specification */}
      {pendingContainerAction && pendingContainerAction.action === 'restart' && (
        <ContainerRestartModal
          isOpen={true}
          onClose={() => setPendingContainerAction(null)}
          nodeId={node.id}
          nodeHostname={node.hostname}
          container={pendingContainerAction.container}
          onSuccess={() => {
            onRefresh && onRefresh();
          }}
          onToast={onToast}
        />
      )}

      {pendingContainerAction && pendingContainerAction.action !== 'restart' && (
        <ConfirmDialog
          title={`${pendingContainerAction.action === 'stop' ? 'Stop' : 'Start'} container ${pendingContainerAction.container.name || pendingContainerAction.container.id}?`}
          facts={containerFacts(pendingContainerAction.container, node.hostname)}
          confirmLabel={pendingContainerAction.action === 'stop' ? 'Stop container' : 'Start container'}
          busyLabel="Sending…"
          busy={executingContainerAction}
          danger={pendingContainerAction.action === 'stop'}
          onConfirm={handleConfirmContainerAction}
          onClose={() => setPendingContainerAction(null)}
        >
          <p>{pendingContainerAction.action === 'stop'
            ? 'The service stops and stays stopped. The runtime asks it to exit and forces it after 10 seconds.'
            : 'The container is started on the host.'}</p>
        </ConfirmDialog>
      )}

      {/* Dedicated VM Stop Modal matching Stitch specification */}
      {pendingVmAction && pendingVmAction.action === 'stop' && (
        <VmStopModal
          isOpen={true}
          onClose={() => setPendingVmAction(null)}
          nodeId={node.id}
          nodeHostname={node.hostname}
          vm={pendingVmAction.vm}
          onSuccess={() => {
            onRefresh && onRefresh();
          }}
          onToast={onToast}
        />
      )}

      {pendingVmAction && pendingVmAction.action !== 'stop' && (
        <ConfirmDialog
          title={`${pendingVmAction.action === 'restart' ? 'Restart' : 'Start'} virtual machine ${pendingVmAction.vm.name}?`}
          facts={vmFacts(pendingVmAction.vm, node.hostname)}
          confirmLabel={pendingVmAction.action === 'restart' ? (forceVm ? 'Hard reset' : 'Request reboot') : 'Start virtual machine'}
          busyLabel="Sending…"
          busy={executingVmAction}
          danger={pendingVmAction.action === 'restart'}
          onConfirm={handleConfirmVmAction}
          onClose={() => setPendingVmAction(null)}
        >
          {pendingVmAction.action === 'restart' ? (
            <>
              <p>{forceVm
                ? 'The VM is reset at once, like pressing a reset button. Data not yet written to disk is lost.'
                : 'The hypervisor asks the guest operating system to reboot. A guest that ignores the request keeps running.'}</p>
              <label className="confirm-check"><input type="checkbox" checked={forceVm} onChange={(e) => setForceVm(e.target.checked)} disabled={executingVmAction} />Hard reset instead</label>
            </>
          ) : <p>The virtual machine is started on the host.</p>}
        </ConfirmDialog>
      )}

      {/* Instant Container Log Stream Modal */}
      {logContainer && (
        <div
          className="modal-back"
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(0, 0, 0, 0.8)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 1000,
          }}
          onMouseDown={(e) => {
            if (e.target === e.currentTarget) setLogContainer(null);
          }}
        >
          <div
            className="box modal hot"
            ref={logsRef}
            aria-label={`Logs of container ${logContainer.name || logContainer.id}`}
            role="dialog"
            aria-modal="true"
            style={{
              maxWidth: 820,
              width: '94%',
              maxHeight: '90vh',
              display: 'flex',
              flexDirection: 'column',
              padding: '18px 20px',
              background: '#0A0B0D',
              border: '1px solid #21262D',
              borderRadius: 8,
              boxShadow: '0 12px 30px rgba(0,0,0,0.9)',
            }}
          >
            {/* Modal Header */}
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 14 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#22d3ee" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                  <polyline points="4 17 10 11 4 5" />
                  <line x1="12" y1="19" x2="20" y2="19" />
                </svg>
                <div>
                  <h3 style={{ margin: 0, fontSize: 15, fontWeight: 600, color: '#fff', fontFamily: 'JetBrains Mono, monospace' }}>
                    CONTAINER LOGS: {logContainer.name || logContainer.id}
                  </h3>
                  <div style={{ fontSize: 12, color: '#8B93A0', marginTop: 2 }}>
                    Image: <span style={{ color: '#8B93A0' }}>{logContainer.image || '—'}</span> &bull; Runtime: <span style={{ color: '#E8EAED' }}>{logContainer.runtime || 'not reported'}</span>
                  </div>
                </div>
              </div>

              {/* Close Button */}
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setLogContainer(null)}
                style={{
                  background: 'transparent',
                  border: '1px solid #30363D',
                  color: '#8B93A0',
                  padding: '4px 8px',
                  borderRadius: 4,
                  cursor: 'pointer',
                }}
                title="Close logs"
              >
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                  <line x1="18" y1="6" x2="6" y2="18" />
                  <line x1="6" y1="6" x2="18" y2="18" />
                </svg>
              </button>
            </div>

            {/* Modal Control Toolbar */}
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                flexWrap: 'wrap',
                gap: 8,
                padding: '8px 10px',
                background: '#0A0B0D',
                border: '1px solid #1D2126',
                borderRadius: 6,
                marginBottom: 10,
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <span style={{ fontSize: 12, color: '#8B93A0', fontWeight: 600 }}>TAIL:</span>
                {[50, 100, 200, 500].map((t) => (
                  <button
                    key={t}
                    type="button"
                    onClick={() => {
                      setLogTail(t);
                      fetchContainerLogs(logContainer, t);
                    }}
                    style={{
                      background: logTail === t ? 'rgba(139, 147, 160, 0.2)' : 'transparent',
                      border: `1px solid ${logTail === t ? '#E8EAED' : '#1B1F24'}`,
                      color: logTail === t ? '#E8EAED' : '#8B93A0',
                      fontSize: 12,
                      fontWeight: 600,
                      padding: '2px 7px',
                      borderRadius: 4,
                      cursor: 'pointer',
                    }}
                  >
                    {t}
                  </button>
                ))}
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <button
                  type="button"
                  onClick={() => setLogWrap(!logWrap)}
                  style={{
                    background: logWrap ? 'rgba(76, 195, 138, 0.12)' : 'transparent',
                    border: `1px solid ${logWrap ? '#3D444F' : '#1B1F24'}`,
                    color: logWrap ? '#4CC38A' : '#8B93A0',
                    fontSize: 12,
                    fontWeight: 600,
                    padding: '3px 8px',
                    borderRadius: 4,
                    cursor: 'pointer',
                  }}
                  title="Toggle text wrapping"
                >
                  {logWrap ? 'Wrap: On' : 'Wrap: Off'}
                </button>

                <button
                  type="button"
                  onClick={handleCopyLogs}
                  disabled={!logData || logLoading}
                  style={{
                    background: copied ? 'rgba(76, 195, 138, 0.15)' : 'transparent',
                    border: `1px solid ${copied ? '#4CC38A' : '#1B1F24'}`,
                    color: copied ? '#4CC38A' : '#8B93A0',
                    fontSize: 12,
                    fontWeight: 600,
                    padding: '3px 8px',
                    borderRadius: 4,
                    cursor: 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    gap: 5,
                  }}
                  title="Copy log text"
                >
                  <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                    <rect x="9" y="9" width="13" height="13" rx="2" ry="2" />
                    <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
                  </svg>
                  {copied ? 'Copied' : 'Copy'}
                </button>

                <button
                  type="button"
                  onClick={() => fetchContainerLogs(logContainer, logTail)}
                  disabled={logLoading}
                  style={{
                    background: 'rgba(139, 147, 160, 0.12)',
                    border: '1px solid #164e63',
                    color: '#E8EAED',
                    fontSize: 12,
                    fontWeight: 600,
                    padding: '3px 9px',
                    borderRadius: 4,
                    cursor: 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    gap: 5,
                  }}
                  title="Refresh logs"
                >
                  <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                    <polyline points="23 4 23 10 17 10" />
                    <path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10" />
                  </svg>
                  {logLoading ? 'Refreshing…' : 'Refresh'}
                </button>
              </div>
            </div>

            {/* Log Terminal Window */}
            <div
              ref={logsContainerRef}
              style={{
                flex: 1,
                minHeight: 280,
                maxHeight: 520,
                background: '#020503',
                border: '1px solid #1D2126',
                borderRadius: 6,
                padding: '12px 14px',
                overflowY: 'auto',
                overflowX: logWrap ? 'hidden' : 'auto',
                fontFamily: 'JetBrains Mono, monospace',
                fontSize: 12,
                lineHeight: 1.5,
                color: '#E8EAED',
              }}
            >
              {logLoading && !logData && (
                <div style={{ color: '#8B93A0', padding: '16px 0', display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span className="spinner" /> Streaming container logs…
                </div>
              )}
              {logError && (
                <div style={{ color: '#E5484D', background: 'rgba(239,68,68,0.1)', padding: '8px 12px', borderRadius: 4, border: '1px solid #3A1F21' }}>
                  Failed to fetch logs: {logError}
                </div>
              )}
              {!logLoading && !logError && !logData && (
                <div style={{ color: '#566e5d' }}>(no output produced by container)</div>
              )}
              {logData && (
                <pre
                  style={{
                    margin: 0,
                    fontFamily: 'inherit',
                    fontSize: 'inherit',
                    whiteSpace: logWrap ? 'pre-wrap' : 'pre',
                    wordBreak: logWrap ? 'break-word' : 'normal',
                    color: '#c0caf5',
                  }}
                >
                  {logData}
                </pre>
              )}
            </div>
          </div>
        </div>
      )}
    </>
  );
}

export { SECTIONS as INVENTORY_SECTIONS };
