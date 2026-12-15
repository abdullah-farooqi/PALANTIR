import { useState } from 'react';
import { api } from '../../api';
import { usePolling } from '../../hooks/usePolling';
import { AlertTriangle, CircleHelp } from 'lucide-react';
import { formatAgo, formatBytes, formatDateTime, formatDuration, formatNumber, formatRelative } from '../../lib/format';
import { bufferInstruments } from '../../lib/captureBuffer';
import { CAN_WRITE } from '../../lib/role';
import { historySummary, trimNote } from '../../lib/analysis';
import { statusTone } from '../../lib/events';
import { SNAPSHOT_COMBINE, originLabel, runChoice, snapshotRows, snapshotStatus, snapshotTitle } from '../../lib/snapshots';
import SnapshotList from './SnapshotList';
import CaptureFilterEditor from './CaptureFilterEditor';
import UploadCard from './UploadCard';
import { Badge, Empty, ErrorLine, Spinner } from '../ui/ui';

const DASH = '—';

function Status({ value }) {
  const tone = value === 'complete' ? 'green' : ['failed', 'unavailable', 'rolled_back'].includes(value) ? 'red' : value === 'not_started' ? 'dim' : 'yellow';
  return <Badge tone={tone}>{value?.replaceAll('_', ' ') || 'unknown'}</Badge>;
}

const TONE_WORD = { ok: 'OK', warn: 'Needs attention', bad: 'Problem', unknown: 'Unknown' };

// One labelled reading of the recorder. Colour never carries the meaning alone: a warning or unknown reading also gets an icon and a word for screen readers.
function Instrument({ cell }) {
  return (
    <div className={`ibar-cell ${cell.tone}`}>
      <dt>{cell.label}</dt>
      <dd>
        {(cell.tone === 'warn' || cell.tone === 'bad') && <AlertTriangle size={12} aria-hidden="true" />}
        {cell.tone === 'unknown' && <CircleHelp size={12} aria-hidden="true" />}
        <span className="ibar-value" title={cell.value}>{cell.value}</span>
        {TONE_WORD[cell.tone] && cell.tone !== 'ok' && <span className="sr-only"> ({TONE_WORD[cell.tone]})</span>}
      </dd>
      {cell.sub && <dd className="ibar-sub">{cell.sub}</dd>}
    </div>
  );
}

// What the collector on the host is doing right now, and the buttons that change it.
function CollectorCard({ host, onChanged, onMessage, onError, onOpenSettings }) {
  const [busy, setBusy] = useState('');
  const [historyMinutes, setHistoryMinutes] = useState('');
  const captureState = usePolling(() => api.getNodeCaptureStatus(host.id), [host.id], 10000, Boolean(host.id));
  const capture = captureState.data;
  const history = historySummary(capture?.history);
  const view = bufferInstruments(capture, { error: captureState.error, reachability: host.reachability, lastSeen: host.last_seen_at ? formatAgo(host.last_seen_at) : '' });
  const state = { unreachable: 'host unreachable, state unknown', error: 'state unknown', checking: 'checking' }[view.state]
    || (capture.running ? 'running' : capture.configured_enabled ? 'stopped' : 'stopped (manual start)');
  const dot = view.state === 'running' ? '#2196F3' : ['unreachable', 'error'].includes(view.state) ? '#FF5252' : view.state === 'checking' ? '#B5B5B5' : '#FB8C00';

  async function act(action) {
    setBusy(action);
    onError('');
    try {
      if (action === 'start') {
        await api.startNodeCapture(host.id);
        onMessage('Packet capture started.');
        captureState.refresh();
      } else if (action === 'stop') {
        await api.stopNodeCapture(host.id);
        onMessage('Packet capture stopped.');
        captureState.refresh();
      } else {
        const result = await api.captureHostEvidence(host.id, historyMinutes);
        onMessage(result.queued_files ? `Snapshot queued for ${result.queued_files} file${result.queued_files === 1 ? '' : 's'}.` : 'No capture files were available. Check the capture status or try again later.');
        onChanged();
      }
    } catch (error) {
      onError(error.message || 'Capture action failed.');
    } finally {
      setBusy('');
    }
  }

  return (
    <section className="ev-card" aria-labelledby="ev-collector-title">
      <header className="ev-card-head">
        <h3 id="ev-collector-title" className="ev-card-title">
          <span aria-hidden="true" className="ev-dot" style={{ background: dot }} />
          Rolling packet buffer: {state}
        </h3>
        {CAN_WRITE && (
          <div className="ev-actions">
            {capture?.running ? (
              <>
                {history && (
                  <select aria-label="How much history to capture" className="ev-select" value={historyMinutes} onChange={(event) => setHistoryMinutes(event.target.value)} disabled={Boolean(busy)}>
                    <option value="">All kept history</option>
                    <option value="15">Last 15 minutes</option>
                    <option value="30">Last 30 minutes</option>
                  </select>
                )}
                <button type="button" className="btn sm" onClick={() => act('snapshot')} disabled={Boolean(busy)}>{busy === 'snapshot' ? 'Queuing snapshot…' : 'Capture snapshot'}</button>
                <button type="button" className="btn sm" onClick={() => act('stop')} disabled={Boolean(busy)}>{busy === 'stop' ? 'Stopping…' : 'Stop capture'}</button>
              </>
            ) : (
              <button type="button" className="btn sm" onClick={() => act('start')} disabled={!capture || Boolean(captureState.error) || Boolean(busy)} title={!capture ? 'The host has to answer before capture can be started' : undefined}>{busy === 'start' ? 'Starting…' : 'Start capture'}</button>
            )}
          </div>
        )}
      </header>
      {captureState.loading && !capture && <p className="ev-note"><Spinner /> Asking the collector…</p>}
      {view.message && <p role="status" className={`ev-note ${view.state === 'unreachable' || view.state === 'error' ? 'bad' : ''}`}>{view.message}</p>}
      {view.cells.length > 0 && <dl className="ibar" aria-label="Rolling buffer readings">{view.cells.map((cell) => <Instrument key={cell.key} cell={cell} />)}</dl>}
      {view.cells.length > 0 && onOpenSettings && (
        <p className="ev-note"><button type="button" className="link-btn" onClick={onOpenSettings}>Change the window and size limit in this host&apos;s settings</button></p>
      )}
      {CAN_WRITE && capture && view.state !== 'unreachable' && <CaptureFilterEditor hostId={host.id} hostname={host.hostname} current={capture.user_filter || ''} onApplied={() => { onMessage('Capture filter saved on the host.'); captureState.refresh(); }} />}
      {history?.warning && <p role="status" className="ev-note warn">{history.warning}</p>}
      {capture?.last_error && <p role="status" className="ev-note warn">Last collector error: {capture.last_error}</p>}
      {!capture?.last_error && capture?.last_exit && <p role="status" className="ev-note warn">The recorder stopped and was restarted at {formatDateTime(capture.last_exit.at)}: {capture.last_exit.detail}. Packets in the gap are missing.</p>}
    </section>
  );
}

function FileRow({ item, runs, busy, combinedId, onAnalyse, onRetry, onViewResults }) {
  const name = item.filename || (item.status === 'unavailable' ? 'Capture unavailable' : item.status === 'failed' ? 'Capture transfer failed' : `Evidence #${item.file_id}`);
  const hash = item.sha256 || item.collector_sha256 || (item.hash_status === 'pending' ? 'Pending' : 'Unavailable');
  const hasRun = Boolean(item.analysis_run_id) || runs.some((run) => run.evidence_id === item.file_id);
  return (
    <tr>
      <td className="ev-file">
        <div className="ev-mono ev-wrap">{name}</div>
        {item.combined && <div className="ev-dim">Combined capture: all {item.snapshot_files} files of the snapshot in time order, analysed once.</div>}
        {item.part_of_combined && <div className="ev-dim">One file of the snapshot. It is part of the combined capture.</div>}
        {item.trim && <div className="ev-trim" title={trimNote(item.trim)}>{item.trim.connections_cut ? `Trimmed history · ${formatNumber(item.trim.connections_cut, 0)} connection${item.trim.connections_cut === 1 ? '' : 's'} cut` : 'Older history · nothing cut'}</div>}
        {item.dropped_packets > 0 && <div className="ev-note warn" style={{ margin: 0 }}>The host dropped {formatNumber(item.dropped_packets, 0)} packets while recording this file, so some traffic is missing from it.</div>}
        {item.error_message && <div className="ev-dim ev-wrap">{item.error_message}</div>}
        {item.collector_file_id && (
          <details className="ev-details">
            <summary>Capture metadata</summary>
            <dl className="ev-meta">
              <dt>Trigger</dt><dd>{item.capture_trigger_type || DASH}</dd>
              <dt>Interface</dt><dd>{item.capture_interface || DASH}</dd>
              <dt>Snap length</dt><dd>{item.snaplen == null ? DASH : `${formatNumber(item.snaplen, 0)} bytes`}</dd>
              <dt>Packets</dt><dd>{item.packet_count == null ? DASH : formatNumber(item.packet_count, 0)}</dd>
              <dt>Original size</dt><dd>{item.original_size_bytes == null ? DASH : formatBytes(item.original_size_bytes)}</dd>
              <dt>Compression</dt><dd>{item.compression || DASH}</dd>
              <dt>SHA-256</dt><dd>{hash}</dd>
            </dl>
          </details>
        )}
      </td>
      <td>{item.size_bytes == null ? DASH : formatBytes(item.size_bytes)}</td>
      <td>{item.duration_seconds == null ? DASH : formatDuration(item.duration_seconds * 1000)}</td>
      <td>{formatDateTime(item.capture_started_at || item.snapshot_created_at || item.captured_at)}</td>
      <td><Status value={item.transfer_status || item.status} /></td>
      <td>
        {item.part_of_combined ? <span className="ev-dim">In the combined result</span> : <Status value={item.analysis_status || 'not_started'} />}
        {['pending', 'running'].includes(item.analysis_status) && item.analysis_current_step && <div className="ev-dim">{item.analysis_current_step.replaceAll('_', ' ')}</div>}
      </td>
      <td>
        <div className="ev-actions">
          {hasRun && !item.part_of_combined && <button type="button" className="btn sm" aria-label={`View analysis results for ${name}`} onClick={() => onViewResults(item.file_id)}>View results</button>}
          {item.part_of_combined && combinedId && <button type="button" className="btn sm" onClick={() => onViewResults(combinedId)}>View combined result</button>}
          {CAN_WRITE && !hasRun && !item.part_of_combined && item.status === 'complete' && item.download_available && (
            <button type="button" className="btn sm" disabled={busy === `analyse-${item.file_id}`} onClick={() => onAnalyse(item.file_id)}>{busy === `analyse-${item.file_id}` ? 'Queuing…' : 'Analyse'}</button>
          )}
          {item.download_available ? (
            <a className="btn sm ev-link" href={api.investigationEvidenceDownloadUrl(item.investigation_id, item.file_id)} aria-label={`Download ${name}`}>Download</a>
          ) : item.status === 'failed' && item.retry_available && CAN_WRITE ? (
            <button type="button" className="btn sm" onClick={() => onRetry(item.file_id)} disabled={busy === `retry-${item.file_id}`}>{busy === `retry-${item.file_id}` ? 'Retrying…' : 'Retry transfer'}</button>
          ) : <span className={item.status === 'unavailable' ? 'ev-crit-text' : 'ev-dim'}>{item.status === 'unavailable' ? 'Unavailable' : item.status === 'complete' ? 'Stored file missing' : 'Not ready'}</span>}
        </div>
      </td>
    </tr>
  );
}

export default function CapturesPanel({ host, data, onOpenSettings, onViewResults, onSelectRun, onReRun, onToast }) {
  const [busy, setBusy] = useState('');
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  const { evidence, evidenceState, runs, groups, selectedRun, selectedEvidence, detail, runsState } = data;

  // Only the snapshot chosen in the menu above. Before anything is analysed, the newest one.
  const holds = (group, fileId) => group.combined?.file_id === fileId || group.parts.some((part) => part.file_id === fileId);
  const chosen = (selectedRun && groups.find((group) => holds(group, selectedRun.evidence_id))) || groups[0] || null;
  const shown = chosen ? [chosen] : [];
  const analyses = runs.filter((item) => chosen && holds(chosen, item.evidence_id));

  async function run(kind, fileId, work, done) {
    setBusy(`${kind}-${fileId}`);
    setMessage('');
    setError('');
    try {
      await work();
      setMessage(done);
      evidenceState.refresh();
      runsState.refresh();
    } catch (failure) {
      setError(failure.message || 'The action failed.');
    } finally {
      setBusy('');
    }
  }
  const combine = (group) => run('combine', group.key, () => api.combineSnapshot(group.investigationId, group.snapshotId), 'Combining the files of this snapshot. The result replaces the per-file results.');
  const analyse = (fileId) => run('analyse', fileId, () => api.triggerInvestigationAnalysis(evidence.find((item) => item.file_id === fileId).investigation_id, fileId, false), `Analysis of evidence #${fileId} queued.`);
  const retry = (fileId) => run('retry', fileId, () => api.retryInvestigationEvidenceTransfer(evidence.find((item) => item.file_id === fileId).investigation_id, fileId), `Transfer for evidence #${fileId} queued again.`);

  return (
    <div className="ev-stack">
      <CollectorCard host={host} onOpenSettings={onOpenSettings} onChanged={() => { evidenceState.refresh(); }} onMessage={(text) => { setMessage(text); onToast?.(text); }} onError={setError} />
      {message && <p role="status" className="ev-note">{message}</p>}
      {error && <p role="alert" className="ev-note bad">{error}</p>}

      {CAN_WRITE && <UploadCard host={host} limitMb={evidenceState.data?.upload_limit_mb} onUploaded={() => { evidenceState.refresh(); runsState.refresh(); }} />}

      <SnapshotList rows={snapshotRows(groups, runs)} selectedRunId={selectedRun?.run_id} onSelect={onSelectRun} />

      <section className="ev-card" aria-labelledby="ev-files-title">
        <header className="ev-card-head">
          <h3 id="ev-files-title" className="ev-card-title">Snapshot</h3>
          {evidenceState.refreshing && <span className="ev-dim">Updating…</span>}
        </header>
        {evidenceState.error && <ErrorLine>{evidenceState.error}</ErrorLine>}
        {evidenceState.loading && !evidenceState.data ? (
          <p className="ev-note"><Spinner /> Loading capture evidence…</p>
        ) : evidence.length === 0 ? (
          <Empty>No capture evidence for this host yet. Start capture on the collector, then take a snapshot.</Empty>
        ) : shown.map((group) => (
          <div className="ev-snapshot" key={group.key}>
            <div className="ev-snapshot-head">
              <strong>{snapshotTitle(group)}</strong>
              <span className="ev-origin">{originLabel(group)}</span>
              <span className="ev-dim" role="status">{!SNAPSHOT_COMBINE && group.state === 'combining' ? `${group.files} files, waiting for analysis` : snapshotStatus(group)}</span>
              {group.failedFiles > 0 && <span className="ev-note warn" style={{ margin: 0 }}>{group.failedFiles} {group.failedFiles === 1 ? 'file' : 'files'} could not be fetched</span>}
              {SNAPSHOT_COMBINE && CAN_WRITE && group.snapshotId && ['legacy', 'combining'].includes(group.state) && (
                <button type="button" className="btn sm" disabled={busy === `combine-${group.key}`} onClick={() => combine(group)}>
                  {busy === `combine-${group.key}` ? 'Queuing…' : 'Combine into one result'}
                </button>
              )}
            </div>
            {[group.combined, group.parts].map((rows, index) => {
              const items = index === 0 ? (rows ? [rows] : []) : rows;
              if (!items.length) return null;
              const table = (
                <div className="ev-table-wrap">
                  <table className="ev-table">
                    <caption className="sr-only">Packet capture files of {snapshotTitle(group)} on {host.hostname}</caption>
                    <thead>
                      <tr>{['Capture', 'Stored size', 'Duration', 'Captured', 'Transfer', 'Analysis', 'Actions'].map((label) => <th key={label} scope="col">{label}</th>)}</tr>
                    </thead>
                    <tbody>
                      {items.map((item) => (
                        <FileRow key={item.file_id} item={item} runs={runs} busy={busy} combinedId={group.combined?.file_id} onAnalyse={analyse} onRetry={retry} onViewResults={onViewResults} />
                      ))}
                    </tbody>
                  </table>
                </div>
              );
              // The combined capture is the result. Its source files are kept for download but are not separate results.
              return index === 1 && group.combined ? (
                <details className="ev-parts" key="parts">
                  <summary>{items.length} source {items.length === 1 ? 'file' : 'files'} <span className="ev-dim">kept for download, analysed inside the combined capture</span></summary>
                  {table}
                </details>
              ) : <div key={index}>{table}</div>;
            })}
          </div>
        ))}
      </section>

      {analyses.length > 1 && (
        <section className="ev-card" aria-labelledby="ev-runs-title">
          <header className="ev-card-head">
            <h3 id="ev-runs-title" className="ev-card-title">Analyses of this snapshot <span className="ev-count">{analyses.length}</span></h3>
            <span className="ev-dim">Pick one to use it on every tab</span>
          </header>
          <div className="ev-table-wrap">
            <table className="ev-table">
              <caption className="sr-only">Analysis runs on {host.hostname}</caption>
              <thead>
                <tr>{['Run', 'Capture', 'Status', 'Started', 'Flows', 'Sessions', 'Artifacts', 'Indicators', 'CVE', 'Risk'].map((label) => <th key={label} scope="col">{label}</th>)}</tr>
              </thead>
              <tbody>
                {analyses.map((item) => {
                  const active = item.run_id === selectedRun?.run_id;
                  return (
                    <tr key={item.run_id} className={active ? 'ev-row-active' : ''}>
                      <td>
                        <button type="button" className="ev-run-button" aria-pressed={active} aria-label={`Use run ${item.run_id.slice(0, 8)}`} onClick={() => onSelectRun(item.run_id)}>
                          <span className="ev-mono">{item.run_id.slice(0, 8)}</span>
                        </button>
                      </td>
                      <td>{runChoice(item, evidence, runs)}</td>
                      <td><Badge tone={statusTone(item.status)}>{item.status}</Badge></td>
                      <td title={formatDateTime(item.started_at)}>{formatRelative(item.started_at)}</td>
                      <td>{formatNumber(item.flow_count ?? 0, 0)}</td>
                      <td>{formatNumber(item.session_count ?? 0, 0)}</td>
                      <td>{formatNumber(item.artifact_count ?? 0, 0)}</td>
                      <td>{formatNumber(item.ioc_count ?? 0, 0)}</td>
                      <td>{formatNumber(item.cve_match_count ?? 0, 0)}</td>
                      <td>{item.severity_score?.overall_score == null ? DASH : <>{item.severity_score.overall_score}<span className="ev-dim"> · {item.severity_score.overall_severity}</span></>}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
