import { useEffect, useState } from 'react';
import { api } from '../../api';
import ConfirmDialog from '../ui/ConfirmDialog';

const EXAMPLES = ['tcp port 443', 'host 10.0.0.5', 'not port 22', 'udp port 53 or tcp port 80'];

/** Keep only the traffic that matches a BPF filter. A gap in what is recorded can never be analysed, so a non-blank filter is confirmed first. */
export default function CaptureFilterEditor({ hostId, hostname, current, onApplied }) {
  const [text, setText] = useState(current || '');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [confirming, setConfirming] = useState(false);
  useEffect(() => { setText(current || ''); }, [current]);

  const changed = text.trim().replace(/\s+/g, ' ') !== (current || '');

  async function apply() {
    setBusy(true); setError('');
    try {
      await api.setNodeCaptureFilter(hostId, text);
      setConfirming(false);
      onApplied();
    } catch (err) {
      setConfirming(false);
      setError(err.message || 'The host did not accept the filter.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="cap-filter" onSubmit={(event) => { event.preventDefault(); if (!text.trim()) apply(); else setConfirming(true); }}>
      <label htmlFor="cap-filter-input">Capture filter</label>
      <input id="cap-filter-input" className="ev-input" value={text} maxLength={512} spellCheck="false" autoComplete="off" placeholder="blank keeps all traffic, e.g. tcp port 443" onChange={(event) => setText(event.target.value)} disabled={busy} aria-describedby="cap-filter-help" />
      <button type="submit" className="btn sm" disabled={busy || !changed}>{busy ? 'Checking with the host…' : text.trim() ? 'Apply filter' : 'Clear filter'}</button>
      <p id="cap-filter-help" className="ev-dim">
        BPF syntax, checked by the host before it is accepted. Added to PALANTIR&apos;s own exclusion. Examples: {EXAMPLES.map((example, index) => <span key={example}>{index ? ', ' : ''}<code>{example}</code></span>)}.
      </p>
      {error && <p role="alert" className="ev-crit-text">{error}</p>}
      {confirming && (
        <ConfirmDialog
          title="Keep only matching traffic?" danger confirmLabel="Apply filter" busyLabel="Checking with the host…" busy={busy}
          facts={[['Host', hostname || `#${hostId}`], ['Filter', text.trim().replace(/\s+/g, ' ')]]} onConfirm={apply} onClose={() => setConfirming(false)}
        >
          <p>From the next capture segment, packets that do not match are never stored. Anything an alert or snapshot would have needed from them cannot be analysed later. The host saves the filter and keeps it after a restart.</p>
        </ConfirmDialog>
      )}
    </form>
  );
}
