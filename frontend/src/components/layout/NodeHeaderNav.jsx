import { ArrowLeft } from 'lucide-react';
import { hostAddress, hostState } from '../fleet/hostList';

const TABS = [
  { key: 'overview', label: 'Overview' },
  { key: 'inventory', label: 'Inventory' },
  { key: 'events', label: 'Alerts & events' },
  { key: 'logs', label: 'Logs' },
  { key: 'investigations', label: 'Investigations' },
  { key: 'pcap', label: 'Network evidence' },
];

// `picker` replaces the plain host name with a menu for switching host (Network Evidence).
export default function NodeHeaderNav({ node, currentView, onViewChange, onBack, picker = null }) {
  const state = hostState(node);

  return (
    <div className="node-header-nav">
      <div className="node-header-identity">
        {onBack && (
          <button type="button" className="node-header-back" onClick={onBack} aria-label="Back" title="Back">
            <ArrowLeft size={18} aria-hidden="true" />
          </button>
        )}
        {picker || <span className="node-header-hostname">{node?.hostname || 'Host details'}</span>}
        {node?.collector_url && <span className="node-header-address">{hostAddress(node.collector_url)}</span>}
        {node?.reachability && <span className={`host-status is-${state.tone}`}>{state.label}</span>}
      </div>

      {/* These switch screens, so they are navigation links, not ARIA tabs. */}
      <nav className="node-header-tabs" aria-label="Host screens">
        {TABS.map((tab) => {
          const isActive = currentView === tab.key;
          return (
            <button
              type="button"
              key={tab.key}
              onClick={() => onViewChange(tab.key)}
              className={`node-header-tab ${isActive ? 'active' : ''}`}
              aria-current={isActive ? 'page' : undefined}
            >
              {tab.label}
            </button>
          );
        })}
      </nav>
    </div>
  );
}
