import { useEffect, useState } from 'react';
import { Check, ChevronDown, Play, X } from 'lucide-react';
import { formatNumber } from '../../lib/format';
import { buildStages, formatStepSeconds, pipelineHeadline } from '../../lib/analysis';

const STATE_TEXT = { done: 'done', active: 'in progress', failed: 'failed', pending: 'not started' };

function stepProgressText(progress) {
  if (!progress) return null;
  if (progress.streams_total != null) return `${formatNumber(progress.streams_processed, 0)} of ${formatNumber(progress.streams_total, 0)} TCP streams inspected`;
  if (progress.packets_processed != null) return `${formatNumber(progress.packets_processed, 0)} packets parsed`;
  if (progress.iocs_enriched != null) return `${formatNumber(progress.iocs_enriched, 0)} indicators enriched`;
  return null;
}

function elapsed(from, now) {
  const seconds = Math.max(0, Math.floor((now - new Date(from).getTime()) / 1000));
  return seconds >= 60 ? `${Math.floor(seconds / 60)}m ${seconds % 60}s` : `${seconds}s`;
}

function Mark({ state, lost, index }) {
  return (
    <span className={`pstrip-mark ${state}${lost ? ' lost' : ''}`} aria-hidden="true">
      {state === 'done' ? <Check size={12} strokeWidth={2} /> : state === 'failed' ? <X size={12} strokeWidth={2} /> : state === 'active' ? <span className="pstrip-spin" /> : index + 1}
    </span>
  );
}

function stageTime(stage) {
  if (stage.fileLost) return 'file gone';
  if (stage.state === 'done') return stage.seconds != null ? formatStepSeconds(stage.seconds) : 'done';
  return stage.state === 'pending' ? '' : STATE_TEXT[stage.state];
}

/**
 * The pipeline from trigger to verdict, pinned above every tab of the evidence page. Each stage is a button
 * that opens the tab showing its output; the stage that owns the current tab is marked. Worker steps are the
 * backend's own, so nothing here is guessed.
 */
export default function PipelineStrip({ evidence, run, detail, currentStage, onSelectStage, canWrite, onReRun }) {
  const running = run?.status === 'running' || run?.status === 'pending';
  const [now, setNow] = useState(() => Date.now());
  const [open, setOpen] = useState(false);
  useEffect(() => {
    if (!running) return undefined;
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [running]);

  const stages = buildStages({ evidence, run, detail });
  const headline = pipelineHeadline({ stages, run, evidence, detail });
  const failed = stages.find((stage) => stage.state === 'failed');
  // A healthy finished run stays one quiet row so the verdict below stays near the top; the stage explainer opens with Show steps.
  const focus = failed || stages.find((stage) => stage.state === 'active') || (open ? stages.find((stage) => stage.key === currentStage) : null);
  const progress = stepProgressText(detail?.step_progress);
  const heartbeat = detail?.step_progress?.heartbeat_at;
  const rollback = detail?.rollback_info;
  const failure = failed && (rollback?.error_message || run?.error_message || (failed.key === 'capture' ? evidence?.error_message : null) || 'No error message was recorded for this stage.');
  const detailsId = 'pstrip-steps';

  return (
    <section className={`pstrip ${headline.tone}`} aria-labelledby="pstrip-title">
      <header className="pstrip-head">
        <h2 id="pstrip-title" className="pstrip-title">Analysis pipeline</h2>
        <p className="pstrip-headline">
          {/* Only the sentence is announced; the running clock beside it changes every second and is not. */}
          <span role="status">{headline.text}</span>{running && run?.started_at ? ` · ${elapsed(run.started_at, now)}` : ''}
        </p>
        {run?.run_id && <span className="pstrip-meta">run {run.run_id.slice(0, 8)}</span>}
        <button type="button" className="btn sm" aria-expanded={open} aria-controls={detailsId} onClick={() => setOpen((value) => !value)}>
          <ChevronDown size={13} aria-hidden="true" className={open ? 'pstrip-open' : ''} /> {open ? 'Hide steps' : 'Show steps'}
        </button>
      </header>

      <nav aria-label="Pipeline stages">
        <ol className="pstrip-stages">
          {stages.map((stage, index) => {
            const here = stage.key === currentStage;
            const showSteps = stage.substeps.length > 0 && (open || stage.state === 'active' || stage.state === 'failed');
            return (
              <li key={stage.key} className={`pstrip-stage ${stage.state}${stage.fileLost ? ' lost' : ''}${here ? ' here' : ''}`}>
                <button type="button" className="pstrip-btn" aria-current={here ? 'step' : undefined} onClick={() => onSelectStage(stage.key)}>
                  <Mark state={stage.state} lost={stage.fileLost} index={index} />
                  <span className="pstrip-label">{stage.label}</span>
                  <span className="pstrip-time">{stageTime(stage)}</span>
                  <span className="sr-only">, {stage.fileLost ? 'done, but the stored file is gone' : STATE_TEXT[stage.state]}{here ? ', current tab' : ''}</span>
                </button>
                {showSteps && (
                  <ul className="pstrip-steps" id={open ? detailsId : undefined}>
                    {stage.substeps.map((step) => (
                      <li key={step.key} className={step.state}>
                        <span>{step.label}</span>
                        <span>{step.state === 'done' ? formatStepSeconds(step.seconds) : step.state === 'pending' ? '—' : STATE_TEXT[step.state]}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </li>
            );
          })}
        </ol>
      </nav>

      {focus && <p className="pstrip-explain"><strong>{focus.label}.</strong> {focus.explainer}</p>}
      {running && (progress || heartbeat) && (
        <p className="pstrip-note">
          {progress || 'Waiting for the first progress report from the worker.'}
          {heartbeat ? ` · worker heartbeat ${elapsed(heartbeat, now)} ago` : ''}
        </p>
      )}
      {stages.some((stage) => stage.fileLost) && (
        <p className="pstrip-note warn">The results below were analysed from the capture, but its stored file is no longer on the master. Download and re-run are not possible; take a new snapshot to analyse again.</p>
      )}
      {failed && (
        <div className="pstrip-error" role="alert">
          <p>{failure}</p>
          <p className="pstrip-note">A failed analysis is rolled back and its partial results are deleted, so a retry starts again from the first step of the same capture.</p>
          {canWrite && run && failed.key !== 'capture' && failed.key !== 'transfer' && (
            <button type="button" className="btn sm" onClick={onReRun}><Play size={13} aria-hidden="true" /> Retry whole analysis</button>
          )}
        </div>
      )}
    </section>
  );
}
