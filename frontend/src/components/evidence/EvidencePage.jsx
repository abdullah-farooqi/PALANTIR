import { useEffect, useState } from 'react';
import { api } from '../../api';
import { usePolling } from '../../hooks/usePolling';
import { useHashRoute } from '../../hooks/useHashRoute';
import { evidenceHash, parseEvidenceRoute } from '../../lib/analysis';
import { Empty, Spinner } from '../ui/ui';
import ErrorPanel from '../ui/ErrorPanel';
import EvidenceWorkspace from './EvidenceWorkspace';
import HostPicker from './HostPicker';

// Network Evidence: one host at a time, split into tabs. Captures and their analysis describe the host,
// whoever asked for them; alerts and anomalies open investigations that point at the same evidence.
export default function EvidencePage({ nodeId, fromHost = false, onOpenHost, onBack, onOpenInvestigations, refreshMs, onPivot }) {
  const nodes = usePolling(() => api.listNodes(), [], 0, true);
  // Which hosts have anything on file, and how bad. If this fails the picker simply shows no evidence line; it never guesses.
  const summary = usePolling(() => api.getHostsEvidenceSummary(), [], 30000, !fromHost);
  const hosts = (Array.isArray(nodes.data) ? nodes.data : nodes.data?.items || []).filter((host) => host.active && host.collector_url);
  // A shared link opens that host and tab; choosing a host here updates the address, so Back and refresh work.
  const [hash, setHash] = useHashRoute();
  const route = parseEvidenceRoute(hash) || { host: null, evidence: null, stage: null };
  const [selectedId, setSelectedId] = useState(route.host ?? nodeId ?? null);
  useEffect(() => { if (route.host && route.host !== selectedId) setSelectedId(route.host); }, [route.host]); // eslint-disable-line react-hooks/exhaustive-deps
  const selected = hosts.find((host) => host.id === selectedId) || (nodes.data && selectedId == null ? hosts[0] : null) || null;
  const choose = (id) => { setSelectedId(id); setHash(evidenceHash({ host: id })); };

  if (nodes.loading && !nodes.data) return <Empty><Spinner /> loading hosts…</Empty>;
  if (nodes.error && !nodes.data) {
    return <ErrorPanel title="The list of hosts could not be loaded" onRetry={nodes.refresh}><p>{nodes.error}</p></ErrorPanel>;
  }
  if (hosts.length === 0) return <div className="ev-empty"><Empty>No host with a collector is registered yet. Add a host to see its network evidence.</Empty></div>;
  if (!selected) {
    return (
      <div className="ev-empty">
        <Empty>Host #{selectedId} is not available here. It may be deactivated or have no collector.</Empty>
        <div className="ev-actions" style={{ justifyContent: 'center', marginTop: 10 }}>
          <button type="button" className="btn sm" onClick={() => choose(hosts[0].id)}>Open {hosts[0].hostname}</button>
        </div>
      </div>
    );
  }
  return (
    <div className="ev-page">
      <EvidenceWorkspace
        key={selected.id}
        host={selected}
        route={route.host === selected.id ? route : null}
        onRoute={(next) => setHash(evidenceHash({ host: selected.id, evidence: next.evidence ?? route.evidence, stage: next.stage }))}
        refreshMs={refreshMs}
        onPivot={onPivot}
        onBack={onBack}
        onOpenHost={onOpenHost}
        onOpenInvestigations={onOpenInvestigations}
        // Opened from a host's own tab, the host is already chosen; from the sidebar the page offers every host.
        picker={fromHost ? null : <HostPicker current={selected} hosts={hosts} summary={Array.isArray(summary.data) ? summary.data : null} onSelect={choose} />}
      />
    </div>
  );
}
