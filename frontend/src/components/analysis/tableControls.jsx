import { useEffect, useState } from 'react';
import { Search } from 'lucide-react';
import { api } from '../../api';
import { CAN_WRITE } from '../../lib/role';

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

// Saved filters of one table: pick one to apply it, or name the filters on screen to keep them.
export function ViewsMenu({ tab, filters, onApply }) {
  const [views, setViews] = useState([]);
  const [chosen, setChosen] = useState('');
  const [naming, setNaming] = useState(false);
  const [name, setName] = useState('');
  const [shared, setShared] = useState(false);
  const [problem, setProblem] = useState('');
  const load = () => api.listViews(tab).then(setViews).catch(() => setViews([]));
  useEffect(() => { load(); }, [tab]); // eslint-disable-line react-hooks/exhaustive-deps
  const current = views.find((v) => String(v.id) === chosen);

  async function save(e) {
    e.preventDefault();
    try {
      const saved = await api.saveView({ name: name.trim(), tab, filters, shared });
      setNaming(false); setName(''); setShared(false); setProblem(''); setChosen(String(saved.id)); load();
    } catch (err) { setProblem(err.message); }
  }
  async function remove() {
    try { await api.deleteView(current.id); setChosen(''); load(); } catch (err) { setProblem(err.message); }
  }

  return (
    <span className="views-menu" style={{ display: 'inline-flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
      <select className="in" aria-label="Saved views" value={chosen}
        onChange={(e) => { setChosen(e.target.value); const v = views.find((x) => String(x.id) === e.target.value); if (v) onApply(v.filters); }}>
        <option value="">Saved views{views.length ? ` (${views.length})` : ''}</option>
        {views.map((v) => <option key={v.id} value={v.id}>{v.name}{v.shared ? ' (shared)' : ''}</option>)}
      </select>
      {CAN_WRITE && !naming && <button type="button" className="btn sm" onClick={() => setNaming(true)}>Save view</button>}
      {CAN_WRITE && current && current.mine && <button type="button" className="btn sm" onClick={remove}>Delete view</button>}
      {naming && (
        <form onSubmit={save} style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
          <input className="in" aria-label="Name for this view" placeholder="Name" maxLength={64} required value={name} onChange={(e) => setName(e.target.value)} />
          <label style={{ fontSize: 12, color: '#FFFFFF' }}><input type="checkbox" checked={shared} onChange={(e) => setShared(e.target.checked)} /> share</label>
          <button type="submit" className="btn sm primary">Save</button>
          <button type="button" className="btn sm" onClick={() => { setNaming(false); setProblem(''); }}>Cancel</button>
        </form>
      )}
      {problem && <span role="alert" className="ev-note bad" style={{ margin: 0 }}>{problem}</span>}
    </span>
  );
}

export function LocalTrafficToggle({ show, hidden, noun, onChange }) {
  if (!show && !hidden) return null;
  return (
    <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12, color: '#FFFFFF', cursor: 'pointer' }}>
      <input type="checkbox" checked={show} onChange={(e) => onChange(e.target.checked)} style={{ accentColor: '#2196F3' }} />
      Show PALANTIR local traffic{!show && hidden ? ` (${hidden.toLocaleString('en-US')} ${noun} hidden)` : ''}
    </label>
  );
}

export function Pager({ offset, limit, total, onChange }) {
  if (total <= limit) return null;
  return (
    <div style={{ display: 'flex', justifyContent: 'flex-end', alignItems: 'center', gap: 10, marginTop: 10, fontSize: 12, color: '#B5B5B5' }}>
      <span>{offset + 1}–{Math.min(offset + limit, total)} of {total.toLocaleString('en-US')}</span>
      <button type="button" className="btn sm" disabled={offset === 0} onClick={() => onChange(Math.max(0, offset - limit))}>Previous</button>
      <button type="button" className="btn sm" disabled={offset + limit >= total} onClick={() => onChange(offset + limit)}>Next</button>
    </div>
  );
}
