import { useState } from 'react';
import { api } from '../../api';
import { vmFacts } from '../../lib/a11y';
import ConfirmDialog from '../ui/ConfirmDialog';

export default function VmStopModal({ isOpen, onClose, nodeId, nodeHostname, vm, onSuccess, onToast }) {
  const [submitting, setSubmitting] = useState(false);
  const [force, setForce] = useState(false);
  if (!isOpen || !vm) return null;
  const name = vm.name || String(vm.vmid);

  async function stop() {
    setSubmitting(true);
    try {
      await api.stopVm(nodeId, vm.name || String(vm.vmid), force);
      onToast?.(force ? `Forced power-off of ${name} accepted by the host.` : `Shutdown request sent to ${name}. The guest decides when, or whether, to shut down.`);
      onSuccess?.();
      onClose();
    } catch (err) {
      onToast?.(err.message || 'Failed to stop VM', true);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <ConfirmDialog title={`Stop virtual machine ${name}?`} facts={vmFacts(vm, nodeHostname)} confirmLabel={force ? 'Force power off' : 'Request shutdown'} busyLabel="Sending…" busy={submitting} onConfirm={stop} onClose={onClose}>
      <p>{force
        ? 'The VM is powered off at once, like pulling the plug. Data not yet written to disk is lost and its file systems can be damaged.'
        : 'The hypervisor asks the guest operating system to shut down. It is not forced: a guest that ignores the request keeps running.'}</p>
      <label className="confirm-check"><input type="checkbox" checked={force} onChange={(event) => setForce(event.target.checked)} disabled={submitting} />Force power off instead</label>
    </ConfirmDialog>
  );
}
