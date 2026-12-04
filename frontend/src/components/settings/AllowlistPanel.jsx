import { useState } from 'react';
import { api } from '../../api';
import { usePolling } from '../../hooks/usePolling';
import { formatDateTime } from '../../lib/format';
import { CAN_WRITE } from '../../lib/role';
import ConfirmDialog from '../ui/ConfirmDialog';
import { Empty, ErrorLine, Spinner } from '../ui/ui';

const TYPES = [
  ['domain', 'Domain', 'updates.example.com'],
  ['ipv4', 'IPv4 address', '203.0.113.7'],
  ['ipv6', 'IPv6 address', '2001:db8::7'],
  ['cidr', 'Network (CIDR)', '10.20.0.0/16'],
  ['port', 'Port', '8443'],
  ['sha256', 'File SHA-256', '64 hexadecimal characters'],
];

/** Indicators analysis should treat as expected. */
export default function AllowlistPanel({ onToast }) {
  const state = usePolling(() => api.getIocAllowlist(), [], 0, true);
  const [type, setType] = useState('domain');
  const [pattern, setPattern] = useState('');
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [removing, setRemoving] = useState(null);
  const rows = state.data || [];

  async function add(event) {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      await api.addIocAllowlist(pattern.trim(), type, note.trim() || null);
      setPattern('');
      setNote('');
      onToast?.('Added to the allowlist. It applies to analyses run from now on.');
      state.refresh();
    } catch (err) {
      setError(err.message || 'Could not add the entry.');
    } finally {
      setBusy(false);
    }
  }

  async function remove() {
    setBusy(true);
    try {
      await api.deleteIocAllowlist(removing.id);
      onToast?.(`Removed ${removing.pattern} from the allowlist`);
      setRemoving(null);
      state.refresh();
    } catch (err) {
      onToast?.(err.message || 'Could not remove the entry.', true);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="ev-card" aria-labelledby="set-allowlist">
      <header className="ev-card-head">
        <h3 id="set-allowlist" className="ev-card-title">IOC allowlist {state.data && <span className="ev-count">{rows.length}</span>}</h3>
      </header>
      <div className="allowlist">
        <p>Indicators listed here are marked as expected and do not add to a capture&apos;s risk score. Changes apply to analyses run afterwards; re-run an analysis to apply them to it.</p>
        {CAN_WRITE ? (
          <form onSubmit={add} className="allowlist-form">
            <label><span>Type</span>
              <select value={type} onChange={(e) => setType(e.target.value)}>{TYPES.map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select>
            </label>
            <label className="grow"><span>Value</span>
              <input value={pattern} onChange={(e) => setPattern(e.target.value)} placeholder={TYPES.find(([value]) => value === type)[2]} required maxLength={256} />
            </label>
            <label className="grow"><span>Reason (optional)</span>
              <input value={note} onChange={(e) => setNote(e.target.value)} maxLength={256} />
            </label>
            <button type="submit" className="btn primary" disabled={busy || !pattern.trim()}>{busy ? 'Saving…' : 'Add entry'}</button>
          </form>
        ) : <p className="allowlist-note">Adding and removing entries needs the admin role.</p>}
        {error && <ErrorLine>{error}</ErrorLine>}
        {state.error && <ErrorLine>{state.error} <button type="button" className="btn sm" onClick={state.refresh}>Retry</button></ErrorLine>}
        {state.loading && !state.data ? <Empty><Spinner /> Loading the allowlist…</Empty> : null}
        {state.data && rows.length === 0 && <Empty>No entries yet. Every indicator found in a capture is assessed.</Empty>}
        {rows.length > 0 && (
          <div className="ev-table-wrap">
            <table className="ev-table">
              <thead><tr><th scope="col">Type</th><th scope="col">Value</th><th scope="col">Reason</th><th scope="col">Added</th><th scope="col">Action</th></tr></thead>
              <tbody>
                {rows.map((row) => (
                  <tr key={row.id}>
                    <td>{row.ioc_type}</td>
                    <td className="mono-cell">{row.pattern}</td>
                    <td>{row.description || '—'}</td>
                    <td>{row.created_at ? formatDateTime(row.created_at) : '—'}</td>
                    <td>{CAN_WRITE ? <button type="button" className="btn sm" onClick={() => setRemoving(row)} aria-label={`Remove ${row.pattern} from the allowlist`}>Remove</button> : '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      {removing && (
        <ConfirmDialog title="Remove from the allowlist?" facts={[['Type', removing.ioc_type], ['Value', removing.pattern]]} confirmLabel="Remove entry" busyLabel="Removing…" busy={busy} onConfirm={remove} onClose={() => setRemoving(null)}>
          <p>Analyses run from now on will assess this indicator again and may report it.</p>
        </ConfirmDialog>
      )}
    </section>
  );
}
