import { ENGINE_NAME } from '../../lib/analysis';
import { Play, RotateCcw, X, Info } from 'lucide-react';
import { useDialog } from '../../hooks/useDialog';

export default function ReRunAnalysisModal({
  isOpen,
  onClose,
  onConfirm,
  isSubmitting,
  investigationId,
  scope,
  latestRunId,
}) {
  const dialogRef = useDialog(isOpen, () => { if (!isSubmitting) onClose(); });

  if (!isOpen) return null;

  const targetFilename = scope?.filename || 'the selected capture';
  const targetSizeFormatted = scope?.size_formatted || '—';

  return (
    <div
      className="analysis-confirm-backdrop"
      role="presentation"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget && !isSubmitting) onClose();
      }}
      style={{
        position: 'fixed',
        inset: 0,
        zIndex: 1000,
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        background: 'rgba(0, 0, 0, 0.78)',
        backdropFilter: 'blur(3px)',
      }}
    >
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby="rerun-modal-title"
        style={{
          width: 'min(100%, 520px)',
          background: '#212121',
          border: '1px solid #3C3C3C',
          borderRadius: 8,
          boxShadow: '0 20px 48px rgba(0,0,0,0.65)',
          padding: 24,
          display: 'flex',
          flexDirection: 'column',
          gap: 16,
          color: '#FFFFFF',
          fontFamily: "'Space Grotesk', sans-serif",
        }}
      >
        {/* Header */}
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', borderBottom: '1px solid #3C3C3C', paddingBottom: 14 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <div style={{ width: 32, height: 32, borderRadius: 6, background: '#212121', display: 'flex', alignItems: 'center', justifyContent: 'center', border: '1px solid #3C3C3C', color: '#2196F3' }}>
              <RotateCcw size={18} />
            </div>
            <div>
              <h2 id="rerun-modal-title" style={{ margin: 0, fontSize: 16, fontWeight: 600, color: '#FFFFFF' }}>
                Re-run analysis?
              </h2>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            disabled={isSubmitting}
            style={{ background: 'transparent', border: 0, color: '#B5B5B5', cursor: 'pointer', padding: 4 }}
            aria-label="Close dialog"
          >
            <X size={18} />
          </button>
        </div>

        {/* Body */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <p style={{ margin: 0, fontSize: 13, color: '#FFFFFF', lineHeight: 1.5 }}>
            A new forensic analysis run will be triggered for{' '}
            <span style={{ fontFamily: "'JetBrains Mono', monospace", background: '#212121', border: '1px solid #3C3C3C', padding: '2px 6px', borderRadius: 4, color: '#2196F3' }}>
              {targetFilename}
            </span>. Extracted flows, sessions, reconstructed artifacts, and IOC correlations will be recomputed. Previous runs are archived.
          </p>

          {/* Target Metadata Summary Box */}
          <div style={{ background: '#12110D', border: '1px solid #3C3C3C', borderRadius: 6, padding: 12, display: 'flex', flexDirection: 'column', gap: 8, fontFamily: "'JetBrains Mono', monospace", fontSize: 12 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8, overflowWrap: 'anywhere', borderBottom: '1px solid #212121', paddingBottom: 6 }}>
              <span style={{ color: '#B5B5B5', fontSize: 12 }}>Target PCAP</span>
              <span style={{ color: '#FFFFFF' }}>{targetFilename} <span style={{ color: '#B5B5B5' }}>({targetSizeFormatted})</span></span>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8, overflowWrap: 'anywhere', borderBottom: '1px solid #212121', paddingBottom: 6 }}>
              <span style={{ color: '#B5B5B5', fontSize: 12 }}>Investigation</span>
              <span style={{ color: '#2196F3' }}>#INV-{investigationId}</span>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8, overflowWrap: 'anywhere', borderBottom: '1px solid #212121', paddingBottom: 6 }}>
              <span style={{ color: '#B5B5B5', fontSize: 12 }}>Pipeline Baseline</span>
              <span style={{ color: '#FFFFFF' }}>Supersedes {latestRunId ? latestRunId.slice(0, 12) : 'no earlier run'}</span>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12, overflowWrap: 'anywhere' }}>
              <span style={{ color: '#B5B5B5', fontSize: 12 }}>Engine</span>
              <span style={{ color: '#2196F3', textAlign: 'right' }}>{ENGINE_NAME}</span>
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12, color: '#B5B5B5', fontFamily: "'JetBrains Mono', monospace" }}>
            <Info size={14} style={{ color: '#B5B5B5' }} />
            <span>Step durations are measured while the run executes.</span>
          </div>
        </div>

        {/* Footer */}
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'flex-end', gap: 10, borderTop: '1px solid #3C3C3C', paddingTop: 16 }}>
          <button
            type="button"
            onClick={onClose}
            disabled={isSubmitting}
            style={{
              padding: '8px 16px',
              borderRadius: 4,
              border: '1px solid #3C3C3C',
              background: '#212121',
              color: '#FFFFFF',
              cursor: 'pointer',
              fontSize: 12,
              fontFamily: "'Space Grotesk', sans-serif",
              fontWeight: 500,
            }}
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={() => onConfirm()}
            disabled={isSubmitting}
            style={{
              padding: '8px 18px',
              borderRadius: 4,
              border: 'none',
              background: '#2196F3',
              color: '#12110D',
              cursor: isSubmitting ? 'wait' : 'pointer',
              fontSize: 12,
              fontFamily: "'Space Grotesk', sans-serif",
              fontWeight: 600,
              display: 'flex',
              alignItems: 'center',
              gap: 6,
            }}
          >
            <Play size={15} fill="#12110D" />
            <span>{isSubmitting ? 'Queueing…' : 'Run analysis'}</span>
          </button>
        </div>
      </div>
    </div>
  );
}
