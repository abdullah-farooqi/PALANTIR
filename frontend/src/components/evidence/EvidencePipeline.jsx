import { useEffect, useRef, useState } from 'react';
import { ChevronLeft, ChevronRight, FileDown, Play, RotateCcw } from 'lucide-react';
import { api } from '../../api';
import { usePipeline } from '../../hooks/usePipeline';
import { formatNumber, formatRelative, formatTime } from '../../lib/format';
import { defaultStage, formatStepSeconds, stageForTab } from '../../lib/analysis';
import { CAN_WRITE } from '../../lib/role';
import { Empty, ErrorLine, Spinner } from '../ui/ui';
import { SELECT_STYLE } from '../analysis/analysisShared';
import ReRunAnalysisModal from '../analysis/ReRunAnalysisModal';
import ArtifactQuarantineModal from '../analysis/ArtifactQuarantineModal';
import AnalysisToast from '../analysis/AnalysisToast';
import StageStepper from './StageStepper';
import TriggerStage from './TriggerStage';
import CaptureStage from './CaptureStage';
import TransferStage from './TransferStage';
import ResultStage from './ResultStage';
import { Note } from './Facts';

const STATE_TEXT = { done: 'Done', active: 'In progress', failed: 'Failed', pending: 'Not started' };
const STATE_COLOR = { done: '#4CC38A', active: '#C6FF00', failed: '#FFA4A7', pending: '#8B93A0' };

function progressText(progress) {
  if (!progress) return null;
  if (progress.streams_total != null) return `${formatNumber(progress.streams_processed, 0)} of ${formatNumber(progress.streams_total, 0)} TCP streams inspected`;
  if (progress.packets_processed != null) return `${formatNumber(progress.packets_processed, 0)} packets parsed`;
  if (progress.iocs_enriched != null) return `${formatNumber(progress.iocs_enriched, 0)} indicators enriched`;
  return null;
}

const captureLabel = (item) => {
  const when = item.capture_started_at || item.snapshot_created_at || item.captured_at;
  return `${when ? `Capture ${formatTime(when)}` : `Evidence #${item.file_id}`} · ${(item.transfer_status || item.status || 'unknown').replaceAll('_', ' ')}`;
};

function download(url, name) {
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

// One investigation, one capture file, seven stages: a stepper on top, the chosen stage's screen below.
export default function EvidencePipeline({ investigation, route, navigate, refreshMs, onPivot }) {
  const [runId, setRunId] = useState(null);
  const [sub, setSub] = useState({ tab: null, view: null });
  const [triggering, setTriggering] = useState(false);
  const [reRunOpen, setReRunOpen] = useState(false);
  const [quarantine, setQuarantine] = useState(null);
  const [toasts, setToasts] = useState([]);
  const p = usePipeline({ investigationId: investigation.id, evidenceId: route.evidence, runId, refreshMs });
  const { selected, run, detail, stages } = p;
  useEffect(() => setRunId(null), [selected?.file_id]);

  const stageKey = route.stage || (p.ready ? defaultStage(stages) : null);
  const index = stages.findIndex((s) => s.key === stageKey);
  const stage = stages[index];
  // Moving between screens puts focus on the new heading, so keyboard and screen-reader users land on it.
  const heading = useRef(null);
  const shown = useRef(null);
  useEffect(() => {
    if (shown.current && stageKey && shown.current !== stageKey) heading.current?.focus();
    if (stageKey) shown.current = stageKey;
  }, [stageKey]);

  const toast = (title, message, type = 'success') => {
    const id = Date.now() + Math.random();
    setToasts((prev) => [...prev, { id, title, message, type }]);
    setTimeout(() => setToasts((prev) => prev.filter((t) => t.id !== id)), 6000);
  };
  const go = (key, evidence = selected?.file_id ?? null) => {
    setSub({ tab: null, view: null });
    navigate({ inv: investigation.id, evidence, stage: key });
  };
  const openTab = (tab, view = null) => {
    navigate({ inv: investigation.id, evidence: selected?.file_id ?? null, stage: stageForTab(tab) });
    setSub({ tab, view });
  };
  const refreshEvidence = () => { p.evidenceState.refresh(); p.runsState.refresh(); };

  async function analyse(force) {
    if (!selected) return;
    setTriggering(true);
    try {
      const result = await api.triggerInvestigationAnalysis(investigation.id, selected.file_id, force);
      toast(result.reused ? 'Analysis already exists' : 'Analysis queued', `Run ${result.run_id.slice(0, 10)} is ${result.reused ? result.status : 'queued'}`);
      setReRunOpen(false);
      setRunId(result.run_id);
      refreshEvidence();
    } catch (err) {
      toast('Analysis could not start', err.message, 'error');
    } finally {
      setTriggering(false);
    }
  }

  async function exportAs(format) {
    try {
      if (format === 'pdf') download(URL.createObjectURL(await api.exportInvestigationPdf(investigation.id)), `palantir-inv-${investigation.id}.pdf`);
      else download(URL.createObjectURL(new Blob([JSON.stringify(await api.exportInvestigation(investigation.id, 'json'), null, 2)], { type: 'application/json' })), `palantir-inv-${investigation.id}.json`);
      toast(`${format.toUpperCase()} exported`, `Investigation #${investigation.id} downloaded`);
    } catch (err) {
      toast(`${format.toUpperCase()} export failed`, err.message, 'error');
    }
  }

  const analysable = selected?.status === 'complete' && selected.download_available;
  const failedStage = stages.find((s) => s.state === 'failed');
  const errorText = stage?.steps.length
    ? detail?.rollback_info?.error_message || run?.error_message || 'No error message was recorded for this stage.'
    : selected?.error_message || 'No error message was recorded for this stage.';
  const progress = p.active && stage?.state === 'active' && progressText(detail?.step_progress);

  let body;
  if (!stage) body = <Empty><Spinner /> Loading the pipeline…</Empty>;
  else if (stage.key === 'trigger') body = <TriggerStage investigation={investigation} />;
  else if (stage.key === 'capture') body = <CaptureStage investigation={investigation} evidence={p.evidence} selectedId={selected?.file_id} onSelectCapture={(id) => go('transfer', id)} onEvidenceChanged={refreshEvidence} />;
  else if (stage.key === 'transfer') body = <TransferStage investigation={investigation} item={selected} onEvidenceChanged={refreshEvidence} />;
  else if (!selected) body = <Note>There is no capture file to analyse yet. Take a snapshot on the Capture stage.</Note>;
  else if (!analysable) body = <Note>{['failed', 'unavailable'].includes(selected.status) ? 'The capture never reached the master, so there is nothing to analyse. See the Transfer stage.' : 'Analysis starts from the stored file. Wait for the Transfer stage to finish.'}</Note>;
  else if (!run) {
    body = (
      <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
        <Note>This capture has not been analysed yet.</Note>
        {CAN_WRITE && <button type="button" className="btn sm" onClick={() => analyse(false)} disabled={triggering}><Play size={12} style={{ display: 'inline', marginRight: 4 }} />{triggering ? 'Queueing…' : 'Run analysis'}</button>}
      </div>
    );
  } else if (stage.state === 'pending' && failedStage) body = <Note>This step did not run: the analysis stopped at “{failedStage.label}”.</Note>;
  else if (stage.state === 'pending') body = <Note><Spinner /> Waiting for the earlier steps of run {run.run_id.slice(0, 8)} to finish.</Note>;
  else body = <ResultStage key={run.run_id} stage={stage} investigationId={investigation.id} run={run} detail={detail} active={p.active} tab={sub.tab} tabView={sub.view} onOpenTab={openTab} onPivot={onPivot} onDownloadArtifact={setQuarantine} refreshMs={refreshMs} />;

  const prev = stages[index - 1];
  const next = stages[index + 1];
  const loadError = p.evidenceState.error || p.runsState.error || p.detailState.error;

  return (
    <section aria-label={`Investigation ${investigation.id} evidence pipeline`} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
      <header style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap' }}>
        <nav aria-label="Breadcrumb" style={{ font: "12px 'JetBrains Mono', monospace", color: '#8B93A0' }}>
          <a href="#/evidence" style={{ color: '#8B93A0' }}>Network Evidence</a>
          {' › '}
          <span style={{ color: '#C6FF00' }}>INV #{investigation.id}</span>
          {' · '}{investigation.node_hostname || `Node #${investigation.node_id}`}
        </nav>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
          {p.evidence.length > 0 && (
            <select aria-label="Capture file" style={SELECT_STYLE} value={selected?.file_id ?? ''} onChange={(e) => go(route.stage, Number(e.target.value))}>
              {!selected && <option value="">Choose a capture</option>}
              {p.evidence.map((item) => <option key={item.file_id} value={item.file_id}>{captureLabel(item)}</option>)}
            </select>
          )}
          {p.runs.length > 1 && (
            <select aria-label="Analysis run of this capture" style={SELECT_STYLE} value={run?.run_id || ''} onChange={(e) => setRunId(e.target.value)}>
              {p.runs.map((r) => <option key={r.run_id} value={r.run_id}>Run {r.run_id.slice(0, 8)} · {r.status} · {formatRelative(r.started_at)}</option>)}
            </select>
          )}
          {CAN_WRITE && analysable && run && (
            <button type="button" className="btn sm" onClick={() => setReRunOpen(true)} disabled={triggering}><RotateCcw size={12} style={{ display: 'inline', marginRight: 4 }} />{['failed', 'rolled_back'].includes(run.status) ? 'Retry analysis' : 'Re-run analysis'}</button>
          )}
          <button type="button" className="btn sm" onClick={() => exportAs('pdf')}><FileDown size={12} style={{ display: 'inline', marginRight: 4 }} />PDF</button>
          <button type="button" className="btn sm" onClick={() => exportAs('json')}><FileDown size={12} style={{ display: 'inline', marginRight: 4 }} />JSON</button>
        </div>
      </header>

      {loadError && <ErrorLine>{loadError}</ErrorLine>}
      {route.evidence != null && p.evidenceState.data && !selected && (
        <ErrorLine>Capture #{route.evidence} is not part of investigation #{investigation.id}. Pick one from the capture list.</ErrorLine>
      )}

      <StageStepper stages={stages} current={stageKey} onSelect={(key) => go(key)} />

      {stage && (
        <article className={`stage-screen ${stage.state === 'failed' ? 'is-failed' : ''}`} aria-labelledby="stage-title">
          <div className="stage-head">
            <h2 id="stage-title" ref={heading} tabIndex={-1} style={{ outline: 'none' }}>{index + 1}. {stage.label}</h2>
            <span style={{ font: "12px 'JetBrains Mono', monospace", color: STATE_COLOR[stage.state] }}>
              {STATE_TEXT[stage.state]}{stage.state === 'done' && stage.seconds != null ? ` · ${formatStepSeconds(stage.seconds)}` : ''}
            </span>
          </div>
          <p className="stage-explainer">{stage.explainer}</p>
          {stage.substeps.length > 0 && run && (
            <ul style={{ listStyle: 'none', margin: '10px 0 0', padding: 0, display: 'flex', gap: '4px 20px', flexWrap: 'wrap', font: "12px 'JetBrains Mono', monospace" }} aria-label="Worker steps">
              {stage.substeps.map((step) => (
                <li key={step.key} style={{ color: STATE_COLOR[step.state] }}>
                  {step.label}: {step.state !== 'done' ? STATE_TEXT[step.state].toLowerCase() : step.seconds != null ? formatStepSeconds(step.seconds) : 'done'}
                </li>
              ))}
            </ul>
          )}
          {progress && <p className="pipe-note">{progress}</p>}
          {stage.state === 'failed' && stage.key !== 'transfer' && (
            <div className="pipe-error" role="alert">
              <p>{errorText}</p>
              {CAN_WRITE && stage.steps.length > 0 && analysable && <button type="button" className="row-action" onClick={() => setReRunOpen(true)}><Play size={14} aria-hidden="true" /><span>Retry analysis</span></button>}
            </div>
          )}
          <div className="stage-body">{body}</div>
          <nav className="stage-nav" aria-label="Stage navigation">
            {prev ? <button type="button" className="btn sm" onClick={() => go(prev.key)}><ChevronLeft size={13} style={{ display: 'inline' }} aria-hidden="true" /> Previous: {prev.label}</button> : <span />}
            {next && <button type="button" className="btn sm" onClick={() => go(next.key)}>Next: {next.label} <ChevronRight size={13} style={{ display: 'inline' }} aria-hidden="true" /></button>}
          </nav>
        </article>
      )}

      <ReRunAnalysisModal isOpen={reRunOpen} onClose={() => setReRunOpen(false)} onConfirm={() => analyse(true)} isSubmitting={triggering} investigationId={investigation.id} scope={detail?.scope} latestRunId={run?.run_id} />
      <ArtifactQuarantineModal
        key={quarantine?.id || 'closed'}
        isOpen={Boolean(quarantine)}
        onClose={() => setQuarantine(null)}
        artifact={quarantine}
        downloadUrl={quarantine && run ? api.investigationAnalysisArtifactDownloadUrl(investigation.id, run.run_id, quarantine.id) : ''}
        onDownloadStarted={({ fileName, sizeFormatted }) => toast('Download started', `${fileName} (${sizeFormatted}) saved to downloads`)}
        onDownloadError={(message) => toast('Artifact no longer available', message, 'error')}
      />
      <AnalysisToast toasts={toasts} onDismiss={(id) => setToasts((prev) => prev.filter((t) => t.id !== id))} />
    </section>
  );
}
