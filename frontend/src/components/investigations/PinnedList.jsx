import { useState } from 'react';
import { api } from '../../api';
import { usePolling } from '../../hooks/usePolling';
import { CAN_WRITE } from '../../lib/role';
import { formatDateTime } from '../../lib/format';
import { Badge, ErrorLine } from '../ui/ui';

const LABEL = { fontSize: 12, color: '#B5B5B5' };

// The findings analysts pinned to a case. `version` changes when something was just pinned, to reload at once.
export default function PinnedList({ investigationId, refreshMs, version = 0, onToast, hideWhenEmpty = false }) {
  const [busy, setBusy] = useState(false);
  const pins = usePolling(() => api.getInvestigationPins(investigationId), [investigationId, version], refreshMs, Boolean(investigationId));
  const rows = pins.data || [];
  if (!investigationId || (hideWhenEmpty && rows.length === 0)) return null;

  async function remove(pin) {
    setBusy(true);
    try {
      await api.removeInvestigationPin(investigationId, pin.id);
      pins.refresh();
    } catch (err) {
      onToast?.(err.message, true);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div style={{ marginTop: 14 }}>
      <div style={LABEL}>Pinned evidence{rows.length ? ` (${rows.length})` : ''}</div>
      {pins.error && <ErrorLine>{pins.error}</ErrorLine>}
      {rows.length === 0 && !pins.error && <div style={{ color: '#B5B5B5', fontSize: 12.5, marginTop: 4 }}>Nothing pinned. Use "Pin to case" on a detection or file.</div>}
      {rows.map((p) => (
        <div key={p.id} style={{ borderTop: '1px solid #2A2A2A', padding: '6px 0', fontSize: 12.5, display: 'flex', gap: 8, alignItems: 'flex-start' }}>
          <Badge tone="cyan">{p.kind}</Badge>
          <div style={{ flex: 1, minWidth: 0 }}>
            <div style={{ color: '#FFFFFF', overflowWrap: 'anywhere' }}>{p.label}</div>
            <div style={{ color: '#B5B5B5' }}>{p.author || 'unknown'} · {formatDateTime(p.created_at)}</div>
          </div>
          {CAN_WRITE && <button type="button" className="btn sm" disabled={busy} onClick={() => remove(p)} aria-label={`Unpin ${p.label}`}>Unpin</button>}
        </div>
      ))}
    </div>
  );
}
