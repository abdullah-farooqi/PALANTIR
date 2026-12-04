import { useState } from 'react';
import { Copy, Play, ShieldAlert } from 'lucide-react';
import { PIPELINE_STEPS } from '../../lib/analysis';

const PANEL = { background: '#0D0E10', border: '1px solid #262B32', borderRadius: 8, padding: 16 };
const MONO = { fontFamily: "'JetBrains Mono', monospace" };

export default function AnalysisOverviewLifecycle({
  status,
  runId,
  currentStep,
  errorStep,
  stepDurations,
  stepProgress,
  rollbackInfo,
  startedAt,
  onReRun,
  canWrite,
}) {
  const [copiedTrace, setCopiedTrace] = useState(false);
  const failedStep = rollbackInfo?.error_step || errorStep;
  const shortId = runId ? runId.slice(0, 8) : '—';

  if (status !== 'rolled_back' && status !== 'failed') return null;

  const failedLabel = PIPELINE_STEPS.find((step) => step.key === failedStep)?.label || failedStep || 'an unrecorded step';
  const message = rollbackInfo?.error_message || 'No error message was recorded.';
  const trace = [
    `Run: ${runId}`,
    `Error step: ${failedStep || 'not recorded'}`,
    `Exit code: ${rollbackInfo?.exit_code || 'not recorded'}`,
    `Error: ${message}`,
  ].join('\n');

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <div role="alert" style={{ background: 'rgba(147, 0, 10, 0.18)', border: '1px solid #E5484D', borderRadius: 6, padding: 14, display: 'flex', gap: 12 }}>
        <ShieldAlert size={22} style={{ color: '#E5484D', flexShrink: 0 }} />
        <div style={{ fontSize: 12, color: '#E8EAED', lineHeight: 1.5 }}>
          <strong style={{ color: '#FFA4A7' }}>
            {status === 'rolled_back' ? 'Analysis rolled back' : 'Analysis failed'} at: {failedLabel}
          </strong>
          <div>
            {status === 'rolled_back'
              ? `Partial results were removed (${rollbackInfo?.purged_scratch_files ?? 0} staged files). The original capture is untouched.`
              : 'The original capture is untouched.'}
          </div>
        </div>
      </div>

      <pre style={{ ...PANEL, ...MONO, margin: 0, fontSize: 12, color: '#FFA4A7', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{trace}</pre>

      <div style={{ display: 'flex', gap: 10 }}>
        {canWrite && (
          <button type="button" className="btn sm" onClick={onReRun} style={{ minHeight: 40, display: 'inline-flex', alignItems: 'center', gap: 6 }}>
            <Play size={14} /> Re-run analysis
          </button>
        )}
        <button
          type="button"
          className="btn sm"
          style={{ minHeight: 40, display: 'inline-flex', alignItems: 'center', gap: 6 }}
          onClick={() => {
            navigator.clipboard.writeText(trace);
            setCopiedTrace(true);
            setTimeout(() => setCopiedTrace(false), 2000);
          }}
        >
          <Copy size={13} /> {copiedTrace ? 'Copied' : 'Copy error details'}
        </button>
      </div>

    </div>
  );
}
