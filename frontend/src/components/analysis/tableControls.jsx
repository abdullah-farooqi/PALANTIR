import { useState } from 'react';
import { Search } from 'lucide-react';

export function SearchBox({ initial, label, onSearch }) {
  const [text, setText] = useState(initial);
  return (
    <form className="analysis-search" onSubmit={(e) => { e.preventDefault(); onSearch(text.trim()); }}>
      <Search size={14} />
      <input aria-label={label} placeholder={label} value={text} onChange={(e) => setText(e.target.value)} />
      <button type="submit">Search</button>
    </form>
  );
}

export function LocalTrafficToggle({ show, hidden, noun, onChange }) {
  if (!show && !hidden) return null;
  return (
    <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12, color: '#E8EAED', cursor: 'pointer' }}>
      <input type="checkbox" checked={show} onChange={(e) => onChange(e.target.checked)} style={{ accentColor: '#C6FF00' }} />
      Show PALANTIR local traffic{!show && hidden ? ` (${hidden.toLocaleString('en-US')} ${noun} hidden)` : ''}
    </label>
  );
}

export function Pager({ offset, limit, total, onChange }) {
  if (total <= limit) return null;
  return (
    <div style={{ display: 'flex', justifyContent: 'flex-end', alignItems: 'center', gap: 10, marginTop: 10, fontSize: 12, color: '#8B93A0' }}>
      <span>{offset + 1}–{Math.min(offset + limit, total)} of {total.toLocaleString('en-US')}</span>
      <button type="button" className="btn sm" disabled={offset === 0} onClick={() => onChange(Math.max(0, offset - limit))}>Previous</button>
      <button type="button" className="btn sm" disabled={offset + limit >= total} onClick={() => onChange(offset + limit)}>Next</button>
    </div>
  );
}
