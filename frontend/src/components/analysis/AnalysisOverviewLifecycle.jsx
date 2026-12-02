import { useState } from 'react';
import { CheckCircle2, Clock, Copy, Play, ShieldAlert, XCircle } from 'lucide-react';
import { formatDateTime, formatNumber, formatRelative } from '../../lib/format';
import { formatStepSeconds, PIPELINE_STEPS, pipelineSteps } from '../../lib/analysis';

const PANEL = { background: '#0D0E10', border: '1px solid #262B32', borderRadius: 8, padding: 16 };
const MONO = { fontFamily: "'JetBrains Mono', monospace" };

function StepIcon({ state }) {
  if (state === 'done') return <CheckCircle2 size={16} style={{ color: '#C6FF00' }} />;
  if (state === 'failed') return <XCircle size={16} style={{ color: '#E5484D' }} />;
  const active = state === 'active';
  return <span style={{ width: 14, height: 14, margin: 1, borderRadius: '50%', border: `2px solid ${active ? '#C6FF00' : '#4A515B'}`, background: active ? '#C6FF00' : 'transparent' }} />;
}

function StepList({ steps }) {
  return (
    <ol style={{ ...PANEL, listStyle: 'none', margin: 0, display: 'flex', flexDirection: 'column', gap: 10 }} aria-label="Analysis pipeline steps">
      {steps.map((step, index) => (
        <li key={step.key} aria-current={step.state === 'active' ? 'step' : undefined} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: 12, opacity: step.state === 'pending' ? 0.55 : 1 }}>
          <span style={{ display: 'flex', alignItems: 'center', gap: 8, color: '#FFFFFF' }}>
            <StepIcon state={step.state} />
            {index + 1}. {step.label}
          </span>
          <span style={{ ...MONO, fontSize: 12, color: step.state === 'active' ? '#C6FF00' : '#8B93A0' }}>
            {step.state === 'done' ? formatStepSeconds(step.seconds) : step.state}
          </span>
        </li>
      ))}
    </ol>
  );
}

function progressText(progress) {
  if (!progress) return 'Waiting for the first progress report from the worker.';
  if (progress.streams_total != null) return `${formatNumber(progress.streams_processed, 0)} of ${formatNumber(progress.streams_total, 0)} TCP streams inspected`;
  if (progress.packets_processed != null) return `${formatNumber(progress.packets_processed, 0)} packets parsed`;
  if (progress.iocs_enriched != null) return `${formatNumber(progress.iocs_enriched, 0)} indicators enriched`;
  return 'Step in progress.';
}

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
  const steps = pipelineSteps({ status, currentStep, errorStep: failedStep, durations: stepDurations });
  const shortId = runId ? runId.slice(0, 8) : '—';

  if (status === 'running' || status === 'pending') {
    const running = status === 'running';
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        <div role="status" style={{ ...PANEL, display: 'flex', gap: 10, alignItems: 'flex-start' }}>
          <Clock size={18} style={{ color: '#C6FF00', flexShrink: 0 }} />
          <div style={{ fontSize: 12, color: '#E8EAED', lineHeight: 1.5 }}>
            <strong style={{ color: '#FFFFFF' }}>{running ? 'Running' : 'Queued, waiting for a worker'} · run {shortId}</strong>
            <div>{running ? progressText(stepProgress) : 'If the run stays queued, check that a Celery worker is consuming the pcap_analysis queue.'}</div>
            <div style={{ ...MONO, fontSize: 12, color: '#8B93A0' }}>
              Started {startedAt ? formatRelative(startedAt) : '—'}
              {stepProgress?.heartbeat_at ? ` · last worker heartbeat ${formatDateTime(stepProgress.heartbeat_at)}` : ''}
              {' · runs with no heartbeat for 30 minutes are rolled back automatically'}
            </div>
          </div>
        </div>
        <StepList steps={steps} />
      </div>
    );
  }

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

      <StepList steps={steps} />
    </div>
  );
}
