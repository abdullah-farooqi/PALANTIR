import { useEffect, useState } from 'react';
import { Check, ChevronDown, Play, X } from 'lucide-react';
import { formatNumber } from '../../lib/format';
import { buildStages, formatStepSeconds } from '../../lib/analysis';

function stepProgressText(progress) {
  if (!progress) return null;
  if (progress.streams_total != null) return `${formatNumber(progress.streams_processed, 0)} of ${formatNumber(progress.streams_total, 0)} TCP streams inspected`;
  if (progress.packets_processed != null) return `${formatNumber(progress.packets_processed, 0)} packets parsed`;
  if (progress.iocs_enriched != null) return `${formatNumber(progress.iocs_enriched, 0)} indicators enriched`;
  return null;
}

function elapsed(startedAt, now) {
  const seconds = Math.max(0, Math.floor((now - new Date(startedAt).getTime()) / 1000));
  return seconds >= 60 ? `${Math.floor(seconds / 60)}m ${seconds % 60}s` : `${seconds}s`;
}

function StageMark({ state, index }) {
  return (
    <span className={`pipe-mark ${state}`} aria-hidden="true">
      {state === 'done' ? <Check size={12} strokeWidth={2} /> : state === 'failed' ? <X size={12} strokeWidth={2} /> : state === 'active' ? <span className="pipe-spin" /> : index + 1}
    </span>
  );
}

export default function PipelineTracker({ evidence, run, detail, canWrite, onReRun }) {
  const running = run?.status === 'running' || run?.status === 'pending';
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!running) return undefined;
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [running]);

  const stages = buildStages({ evidence, run, detail });
  const failed = stages.find((s) => s.state === 'failed');
  const active = stages.find((s) => s.state === 'active');
  const finished = run?.status === 'complete';
  const rollback = detail?.rollback_info;
  const progress = stepProgressText(detail?.step_progress);
  const heartbeat = detail?.step_progress?.heartbeat_at;
  const total = detail?.duration_seconds;

  let headline;
  if (failed) headline = `${run?.status === 'rolled_back' ? 'Rolled back' : 'Failed'} at ${failed.label.toLowerCase()}`;
  else if (run?.status === 'pending') headline = 'Queued, waiting for a worker';
  else if (active) headline = `${active.label} in progress${running && run?.started_at ? ` · ${elapsed(run.started_at, now)}` : ''}`;
  else if (running) headline = 'Finalising results';
  else if (finished) headline = `Analysis complete${total != null ? ` in ${formatStepSeconds(Number(total))}` : ''}`;
  else headline = stages[0].state === 'done' ? 'Capture stored · analysis not started' : stages[0].state === 'failed' ? 'Capture evidence failed' : 'Waiting for capture evidence';

  return (
    <section className={`pipe ${failed ? 'is-failed' : ''}`} aria-label="Analysis pipeline" aria-live="polite">
      <header className="pipe-head">
        <strong>{headline}</strong>
        {run?.run_id && <span className="cell-sub" style={{ margin: 0 }}>run {run.run_id.slice(0, 8)}</span>}
      </header>

      <ol className="pipe-stages">
        {stages.map((stage, index) => (
          <li key={stage.key} className={`pipe-stage ${stage.state}`} aria-current={stage.state === 'active' ? 'step' : undefined}>
            <StageMark state={stage.state} index={index} />
            <span className="pipe-label">{stage.label}</span>
            <span className="pipe-time">{stage.state === 'done' ? formatStepSeconds(stage.seconds) : stage.state === 'pending' ? '' : stage.state}</span>
          </li>
        ))}
      </ol>

      {running && (progress || heartbeat) && (
        <p className="pipe-note">
          {progress || 'Waiting for the first progress report from the worker.'}
          {heartbeat ? ` · worker heartbeat ${elapsed(heartbeat, now)} ago` : ''}
        </p>
      )}

      {failed && run && (
        <div className="pipe-error" role="alert">
          <p>{rollback?.error_message || run.error_message || (failed.key === 'capture' ? evidence?.error_message : null) || 'No error message was recorded for this stage.'}</p>
          {canWrite && failed.key !== 'capture' && (
            <button type="button" className="row-action" onClick={onReRun}><Play size={14} strokeWidth={1.5} aria-hidden="true" /><span>Retry analysis</span></button>
          )}
        </div>
      )}

      {stages.some((s) => s.substeps.length > 0) && (
        <details className="pipe-detail">
          <summary><ChevronDown size={14} strokeWidth={1.5} aria-hidden="true" />Step timings</summary>
          <ul>
            {stages.flatMap((s) => s.substeps).map((step) => (
              <li key={step.key} className={step.state}><span>{step.label}</span><span>{step.state === 'done' ? formatStepSeconds(step.seconds) : step.state === 'pending' ? '—' : step.state}</span></li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}
