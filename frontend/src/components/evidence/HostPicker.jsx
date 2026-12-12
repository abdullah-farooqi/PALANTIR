import { useEffect, useRef, useState } from 'react';
import { ChevronDown, Search } from 'lucide-react';
import { hostEvidenceLabel, orderHosts } from '../../lib/snapshots';
import { Empty } from '../ui/ui';

const REACH = { reachable: 'green', stale: 'yellow', unreachable: 'red' };

// A button that shows the current host and opens a searchable list of hosts that have a collector.
export default function HostPicker({ current, hosts, summary = null, onSelect }) {
  const [open, setOpen] = useState(false);
  const [search, setSearch] = useState('');
  const root = useRef(null);
  const button = useRef(null);

  useEffect(() => {
    if (!open) return undefined;
    const outside = (event) => { if (root.current && !root.current.contains(event.target)) setOpen(false); };
    const escape = (event) => { if (event.key === 'Escape') { setOpen(false); button.current?.focus(); } };
    document.addEventListener('pointerdown', outside);
    document.addEventListener('keydown', escape);
    return () => { document.removeEventListener('pointerdown', outside); document.removeEventListener('keydown', escape); };
  }, [open]);

  const needle = search.trim().toLowerCase();
  const ordered = summary ? orderHosts(hosts, summary) : hosts;
  const byNode = new Map((summary || []).map((row) => [row.node_id, row]));
  const shown = needle ? ordered.filter((host) => host.hostname.toLowerCase().includes(needle)) : ordered;

  return (
    <div className="ev-picker" ref={root}>
      <button ref={button} type="button" className="ev-picker-button" aria-expanded={open} aria-controls="ev-picker-panel" onClick={() => setOpen((value) => !value)}>
        <i aria-hidden="true" className={`ev-dot-host ${REACH[current.reachability] || ''}`} />
        <span className="ev-picker-id">{current.hostname}</span>
        <ChevronDown size={16} aria-hidden="true" />
        <span className="sr-only">Change host</span>
      </button>
      {open && (
        <div id="ev-picker-panel" className="ev-picker-panel" role="dialog" aria-label="Choose a host">
          <label className="ev-picker-search">
            <Search size={14} aria-hidden="true" />
            <input type="search" autoFocus aria-label="Find a host" placeholder="Find a host" value={search} onChange={(event) => setSearch(event.target.value)} />
          </label>
          <div className="ev-picker-count">{shown.length} {shown.length === 1 ? 'host' : 'hosts'}</div>
          <ul className="ev-picker-list">
            {shown.length === 0 && <li><Empty>No host matches your search.</Empty></li>}
            {shown.map((host) => (
              <li key={host.id}>
                <button type="button" aria-current={host.id === current.id ? 'true' : undefined} className={`ev-picker-item ${host.id === current.id ? 'active' : ''}`} onClick={() => { onSelect(host.id); setOpen(false); setSearch(''); }}>
                  <span className="ev-picker-row">
                    <span className="ev-picker-host">{host.hostname}</span>
                    <span className={`ev-reach ${REACH[host.reachability] || ''}`}><i aria-hidden="true" className={`ev-dot-host ${REACH[host.reachability] || ''}`} />{host.reachability || 'unknown'}</span>
                  </span>
                  <span className="ev-picker-meta">{host.os_type}{summary ? ` · ${hostEvidenceLabel(byNode.get(host.id))}` : ''}</span>
                </button>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
