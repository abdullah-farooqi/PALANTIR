import React from 'react';
import { formatAgo } from '../../lib/format';

const TABS = [
  { key: 'overview', label: 'Overview' },
  { key: 'inventory', label: 'Inventory' },
  { key: 'system', label: 'System' },
  { key: 'events', label: 'Alerts & events' },
  { key: 'logs', label: 'Logs' },
  { key: 'investigations', label: 'Investigations' },
  { key: 'pcap', label: 'Network Evidence' },
];

// `picker` replaces the plain host name with a menu for switching host (Network Evidence).
export default function NodeHeaderNav({ node, currentView, onViewChange, onBack, picker = null }) {
  const rawAddr = node?.collector_url ? node.collector_url.replace(/^https?:\/\//, '').replace(/\/.*$/, '') : '';
  const hostIp = rawAddr.endsWith(':20000') ? rawAddr.replace(':20000', '') : rawAddr;

  const offline = node?.reachability && node.reachability !== 'reachable';

  return (
    <>
    <div className="node-header-nav">
      {/* Left: Back button + Hostname + IP */}
      <div className="node-header-identity">
        {onBack && (
          <button
            className="node-header-back"
            onClick={onBack}
            title="Return to Fleet Grid"
          >
            <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
              <line x1="19" y1="12" x2="5" y2="12"></line>
              <polyline points="12 19 5 12 12 5"></polyline>
            </svg>
          </button>
        )}
        {picker || (
          <span className="node-header-hostname">
            {node?.hostname || 'Host Details'}
          </span>
        )}
        {hostIp && (
          <span className="node-header-address">
            {hostIp}
          </span>
        )}
        {node?.reachability && <span className={`node-header-reachability ${node.reachability}`}>{node.reachability}</span>}
      </div>

      {/* Right: Quick Tab Navigation Buttons */}
      <div className="node-header-tabs" role="tablist" aria-label="Host screens">
        {TABS.map((tab) => {
          const isActive = currentView === tab.key;
          return (
            <button
              key={tab.key}
              onClick={() => onViewChange(tab.key)}
              className={`node-header-tab ${isActive ? 'active' : ''}`}
              role="tab"
              aria-selected={isActive}
            >
              {tab.label}
            </button>
          );
        })}
      </div>
    </div>
    {offline && (
      <p className="node-header-offline" role="status">
        This host stopped reporting{node.last_seen_at ? ` (last contact ${formatAgo(node.last_seen_at)})` : ''}. Containers, services and metrics shown for it are its last known state, not what is running now.
      </p>
    )}
    </>
  );
}
