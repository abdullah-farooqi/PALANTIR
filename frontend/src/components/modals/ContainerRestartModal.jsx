import { useState } from 'react';
import { api } from '../../api';
import { containerFacts } from '../../lib/a11y';
import ConfirmDialog from '../ui/ConfirmDialog';

export default function ContainerRestartModal({ isOpen, onClose, nodeId, nodeHostname, container, onSuccess, onToast }) {
  const [submitting, setSubmitting] = useState(false);
  if (!isOpen || !container) return null;
  const name = container.name || container.id;

  async function restart() {
    setSubmitting(true);
    try {
      await api.restartContainer(nodeId, container.id || container.name, 10);
      onToast?.(`Restart of ${name} accepted by the host. The list updates with the next collection.`);
      onSuccess?.();
      onClose();
    } catch (err) {
      onToast?.(err.message || 'Failed to restart container', true);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <ConfirmDialog title={`Restart container ${name}?`} facts={containerFacts(container, nodeHostname)} confirmLabel="Restart container" busyLabel="Restarting…" busy={submitting} onConfirm={restart} onClose={onClose}>
      <p>The service is unavailable while the container restarts. The runtime asks it to stop and forces it after 10 seconds, so unsaved work can be lost.</p>
    </ConfirmDialog>
  );
}
