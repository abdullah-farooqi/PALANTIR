import { useEffect, useState } from 'react';
import { api } from '../../api';
import { deleteConfirmation } from '../../lib/a11y';
import ConfirmDialog from '../ui/ConfirmDialog';

export default function DeleteInvestigationModal({ isOpen, onClose, investigation, hostname, onSuccess, onToast }) {
  const [typed, setTyped] = useState('');
  const [deleting, setDeleting] = useState(false);
  useEffect(() => { setTyped(''); }, [investigation?.id]);
  if (!isOpen || !investigation) return null;
  const expected = deleteConfirmation(investigation, hostname);

  async function remove() {
    setDeleting(true);
    try {
      await api.deleteInvestigation(investigation.id);
      onToast?.(`Investigation #${investigation.id} deleted`);
      onSuccess?.(investigation.id);
      onClose();
    } catch (err) {
      onToast?.(err.message || 'Failed to delete investigation', true);
    } finally {
      setDeleting(false);
    }
  }

  return (
    <ConfirmDialog
      title={`Delete investigation #${investigation.id}?`}
      facts={[['Investigation', `#${investigation.id}`], ['Host', hostname || investigation.node_hostname || 'not reported']]}
      confirmLabel="Delete investigation" busyLabel="Deleting…" busy={deleting} disabled={typed.trim() !== expected} onConfirm={remove} onClose={onClose}
    >
      <p>This deletes the investigation, its capture files stored on the PALANTIR server, and their analysis results. It cannot be undone. The host itself and its collected telemetry are not changed.</p>
      <label className="confirm-type">
        <span>Type <code>{expected}</code> to confirm</span>
        <input type="text" value={typed} onChange={(event) => setTyped(event.target.value)} autoComplete="off" spellCheck={false} />
      </label>
    </ConfirmDialog>
  );
}
