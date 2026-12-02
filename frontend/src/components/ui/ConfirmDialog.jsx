import { useId } from 'react';
import { X } from 'lucide-react';
import { useDialog } from '../../hooks/useDialog';

/** The second step of any action that changes something: it names the target and says what will happen. */
export default function ConfirmDialog({ title, facts = [], children, confirmLabel, busyLabel, busy, disabled, danger = true, onConfirm, onClose }) {
  const ref = useDialog(true, () => { if (!busy) onClose(); });
  const titleId = useId();
  return (
    <div className="confirm-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget && !busy) onClose(); }}>
      <div ref={ref} className={`confirm-dialog ${danger ? 'is-danger' : ''}`} role="alertdialog" aria-modal="true" aria-labelledby={titleId} tabIndex={-1}>
        <div className="confirm-head">
          <h2 id={titleId}>{title}</h2>
          <button type="button" className="confirm-close" onClick={onClose} disabled={busy} aria-label="Close without doing anything"><X size={16} aria-hidden="true" /></button>
        </div>
        {facts.length > 0 && (
          <dl className="confirm-facts">
            {facts.map(([label, value]) => (<div key={label}><dt>{label}</dt><dd>{value}</dd></div>))}
          </dl>
        )}
        <div className="confirm-body">{children}</div>
        <div className="confirm-actions">
          <button type="button" className="btn" onClick={onClose} disabled={busy} data-autofocus>Cancel</button>
          <button type="button" className={`btn confirm-go ${danger ? 'is-danger' : ''}`} onClick={onConfirm} disabled={busy || disabled}>{busy ? busyLabel : confirmLabel}</button>
        </div>
      </div>
    </div>
  );
}
