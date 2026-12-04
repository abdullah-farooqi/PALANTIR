import { useEffect, useRef, useState } from 'react';
import { ChevronDown, Search } from 'lucide-react';
import { describeTrigger } from '../../lib/events';
import { formatDateTime } from '../../lib/format';
import { Badge, Empty } from '../ui/ui';

const tone = (status) => (status === 'complete' ? 'green' : status === 'failed' ? 'red' : 'yellow');

// A button that shows the current investigation and opens a searchable list, so the page
// does not spend a column on a list that is only needed when changing investigation.
export default function InvestigationPicker({ current, items, shown, search, onSearch, includeEmpty, onIncludeEmpty, onSelect }) {
  const [open, setOpen] = useState(false);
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

  return (
    <div className="ev-picker" ref={root}>
      <button ref={button} type="button" className="ev-picker-button" aria-expanded={open} aria-controls="ev-picker-panel" onClick={() => setOpen((value) => !value)}>
        <span className="ev-picker-id">INV #{current.id}</span>
        <ChevronDown size={14} aria-hidden="true" />
        <span className="sr-only">Change investigation</span>
      </button>
      {open && (
        <div id="ev-picker-panel" className="ev-picker-panel" role="dialog" aria-label="Choose an investigation">
          <label className="ev-picker-search">
            <Search size={14} aria-hidden="true" />
            <input
              type="search"
              autoFocus
              aria-label="Find an investigation by number or host"
              placeholder="Find by number or host"
              value={search}
              onChange={(event) => onSearch(event.target.value)}
            />
          </label>
          <label className="ev-picker-check">
            <input type="checkbox" checked={includeEmpty} onChange={(event) => onIncludeEmpty(event.target.checked)} style={{ accentColor: '#C6FF00' }} />
            Include investigations without captures{search.trim() ? ' (search always includes them)' : ''}
          </label>
          <div className="ev-picker-count">{shown.length} {shown.length === 1 ? 'record' : 'records'}</div>
          <ul className="ev-picker-list">
            {shown.length === 0 && <li><Empty>{search.trim() || items.length ? 'No investigation matches your search.' : 'No investigation has a capture yet.'}</Empty></li>}
            {shown.map((item) => (
              <li key={item.id}>
                <button type="button" aria-current={item.id === current.id ? 'true' : undefined} className={`ev-picker-item ${item.id === current.id ? 'active' : ''}`} onClick={() => { onSelect(item.id); setOpen(false); }}>
                  <span className="ev-picker-row">
                    <span className="ev-picker-id">INV #{item.id}</span>
                    <Badge tone={tone(item.status)}>{item.status}</Badge>
                  </span>
                  <span className="ev-picker-host">{item.node_hostname || `Node #${item.node_id}`}</span>
                  <span className="ev-picker-meta">{describeTrigger(item)} · {formatDateTime(item.queued_at)}</span>
                  <span className="ev-picker-meta" style={{ color: item.evidence_count > 0 ? '#C6FF00' : '#8B93A0' }}>
                    {item.evidence_count > 0 ? `${item.evidence_count} capture file${item.evidence_count === 1 ? '' : 's'}` : 'no capture evidence'}
                  </span>
                </button>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
