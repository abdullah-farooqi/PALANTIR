import { useState } from 'react';
import { api } from '../../api';
import { usePolling } from '../../hooks/usePolling';
import { CAN_WRITE } from '../../lib/role';
import { CASE_STATUSES, caseLabel, caseTone, parseTags } from '../../lib/cases';
import { formatDateTime } from '../../lib/format';
import { Badge, ErrorLine } from '../ui/ui';
import PinnedList from './PinnedList';

const LABEL = { fontSize: 12, color: '#B5B5B5' };
const BOX = { background: 'rgba(6, 12, 8, 0.6)', border: '1px solid #2A2A2A', borderRadius: 8, padding: '12px 14px', marginBottom: 12 };

// Status, owner and tags of one investigation, and the notes analysts left on it. Mount with key={investigation.id}.
export default function CaseBlock({ inv, refreshMs, onChanged, onToast }) {
  const [status, setStatus] = useState(inv.case_status || 'new');
  const [assignee, setAssignee] = useState(inv.assignee || '');
  const [tags, setTags] = useState((inv.tags || []).join(', '));
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const notes = usePolling(() => api.getInvestigationNotes(inv.id), [inv.id], refreshMs, true);

  async function run(action, done) {
    setBusy(true);
    try {
      await action();
      done();
    } catch (err) {
      onToast(err.message, true);
    } finally {
      setBusy(false);
    }
  }
  const save = () => run(
    () => api.updateInvestigationCase(inv.id, { case_status: status, assignee: assignee.trim() || null, tags: parseTags(tags) }),
    () => { onToast(`Case #${inv.id} updated`); onChanged(); },
  );
  const addNote = () => run(
    () => api.addInvestigationNote(inv.id, note),
    () => { setNote(''); notes.refresh(); },
  );

  return (
    <div style={BOX}>
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))', gap: 10 }}>
        <label>
          <div style={LABEL}>Case status</div>
          {CAN_WRITE ? (
            <select className="in" value={status} onChange={(e) => setStatus(e.target.value)} style={{ marginTop: 2 }}>
              {CASE_STATUSES.map((s) => <option key={s.value} value={s.value}>{s.label}</option>)}
            </select>
          ) : <div style={{ marginTop: 2 }}><Badge tone={caseTone(status)}>{caseLabel(status)}</Badge></div>}
        </label>
        <label>
          <div style={LABEL}>Assigned to</div>
          {CAN_WRITE
            ? <input className="in" value={assignee} maxLength={64} placeholder="nobody" onChange={(e) => setAssignee(e.target.value)} style={{ marginTop: 2 }} />
            : <div style={{ color: '#FFFFFF', fontSize: 13, marginTop: 2 }}>{inv.assignee || 'nobody'}</div>}
        </label>
        <label>
          <div style={LABEL}>Tags (comma separated)</div>
          {CAN_WRITE
            ? <input className="in" value={tags} placeholder="phishing, vm-1" onChange={(e) => setTags(e.target.value)} style={{ marginTop: 2 }} />
            : <div style={{ color: '#FFFFFF', fontSize: 13, marginTop: 2 }}>{(inv.tags || []).join(', ') || 'none'}</div>}
        </label>
      </div>
      {CAN_WRITE && (
        <div style={{ marginTop: 10 }}>
          <button type="button" className="btn sm primary" onClick={save} disabled={busy}>Save case</button>
        </div>
      )}

      <div style={{ ...LABEL, marginTop: 14 }}>Analyst notes</div>
      {notes.error && <ErrorLine>{notes.error}</ErrorLine>}
      {(notes.data || []).length === 0 && !notes.error && <div style={{ color: '#B5B5B5', fontSize: 12.5, marginTop: 4 }}>No notes yet.</div>}
      {(notes.data || []).map((n) => (
        <div key={n.id} style={{ borderTop: '1px solid #2A2A2A', padding: '6px 0', fontSize: 12.5 }}>
          <span style={{ color: '#B5B5B5' }}>{n.author || 'unknown'} · {formatDateTime(n.created_at)}</span>
          <div style={{ color: '#FFFFFF', whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>{n.body}</div>
        </div>
      ))}
      {CAN_WRITE && (
        <div style={{ marginTop: 8 }}>
          <textarea className="in" rows={2} maxLength={4000} value={note} placeholder="What did you find or do?" aria-label="New note"
            onChange={(e) => setNote(e.target.value)} style={{ width: '100%', boxSizing: 'border-box' }} />
          <button type="button" className="btn sm" onClick={addNote} disabled={busy || !note.trim()}>Add note</button>
        </div>
      )}
      <PinnedList investigationId={inv.id} refreshMs={refreshMs} onToast={onToast} />
    </div>
  );
}
