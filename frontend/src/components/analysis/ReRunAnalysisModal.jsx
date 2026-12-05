import ConfirmDialog from '../ui/ConfirmDialog';

// Re-running is safe (earlier runs are kept), so the dialog is not styled as destructive.
export default function ReRunAnalysisModal({ isOpen, onClose, onConfirm, isSubmitting, investigationId, scope, latestRunId }) {
  if (!isOpen) return null;
  const file = scope?.filename || 'the selected capture';
  return (
    <ConfirmDialog
      title="Analyse this capture again?"
      danger={false}
      facts={[
        ['Capture', `${file}${scope?.size_formatted ? ` (${scope.size_formatted})` : ''}`],
        ['Investigation', `#${investigationId}`],
        ['Current run', latestRunId ? latestRunId.slice(0, 8) : 'none yet'],
      ]}
      confirmLabel="Run analysis"
      busyLabel="Starting…"
      busy={isSubmitting}
      onConfirm={onConfirm}
      onClose={onClose}
    >
      <p>Flows, sessions, rebuilt files and threat checks are worked out again from the stored file, using the current allowlist and threat lists. The current results stay available as an earlier run.</p>
    </ConfirmDialog>
  );
}
