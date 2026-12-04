import { useState } from 'react';
import { api } from '../../api';
import { usePolling } from '../../hooks/usePolling';
import { formatBytes, formatDateTime, formatDuration, formatNumber } from '../../lib/format';
import { historySummary } from '../../lib/analysis';
import { CAN_WRITE } from '../../lib/role';
import { Spinner } from '../ui/ui';
import { Facts, Note } from './Facts';

const SELECT = { minHeight: 36, padding: '0 8px', border: '1px solid #30363d', borderRadius: 4, background: '#101215', color: '#E8EAED', fontSize: 12 };

// Stage 2: the collector's rolling tcpdump capture, and the snapshots cut from it for this investigation.
export default function CaptureStage({ investigation, evidence, selectedId, onSelectCapture, onEvidenceChanged }) {
  const [busy, setBusy] = useState('');
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  const [historyMinutes, setHistoryMinutes] = useState('');
  const captureState = usePolling(() => api.getNodeCaptureStatus(investigation.node_id), [investigation.node_id], 10000, Boolean(investigation.node_id));
  const capture = captureState.data;
  const history = historySummary(capture?.history);

  async function run(action) {
    setBusy(action);
    setMessage('');
    setError('');
    try {
      if (action === 'start') {
        await api.startNodeCapture(investigation.node_id);
        setMessage('Packet capture started.');
        captureState.refresh();
      } else if (action === 'stop') {
        await api.stopNodeCapture(investigation.node_id);
        setMessage('Packet capture stopped.');
        captureState.refresh();
      } else {
        const result = await api.captureInvestigationEvidence(investigation.id, historyMinutes);
        setMessage(result.queued_files ? `Snapshot queued for ${result.queued_files} file${result.queued_files === 1 ? '' : 's'}. It appears below once the transfer starts.` : 'No capture files were available. Check the capture status or try again later.');
        onEvidenceChanged();
      }
    } catch (err) {
      setError(err.message || 'Capture action failed.');
    } finally {
      setBusy('');
    }
  }

  const state = captureState.error ? 'unavailable' : !capture ? 'checking' : capture.running ? 'running' : capture.configured_enabled ? 'stopped' : 'stopped (manual start)';

  return (
    <>
      <section aria-label="Collector capture" style={{ border: '1px solid #262B32', borderRadius: 8, padding: '12px 14px', display: 'flex', flexDirection: 'column', gap: 10 }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <span aria-hidden="true" style={{ width: 8, height: 8, borderRadius: '50%', background: capture?.running ? '#4CC38A' : captureState.error ? '#E5484D' : '#F5A524' }} />
            <strong style={{ color: '#e5e9e6', fontSize: 13 }}>Collector capture: {state}</strong>
            {capture?.interface && <span style={{ color: '#8B93A0', font: '11px JetBrains Mono, monospace' }}>on {capture.interface}</span>}
          </div>
          {CAN_WRITE && (
            <div style={{ display: 'flex', gap: 7, flexWrap: 'wrap' }}>
              {capture?.running ? (
                <>
                  {history && (
                    <select aria-label="How much history to capture" value={historyMinutes} onChange={(e) => setHistoryMinutes(e.target.value)} disabled={Boolean(busy)} style={SELECT}>
                      <option value="">All kept history</option>
                      <option value="15">Last 15 minutes</option>
                      <option value="30">Last 30 minutes</option>
                    </select>
                  )}
                  <button type="button" className="btn sm" onClick={() => run('snapshot')} disabled={Boolean(busy)} style={{ minHeight: 36 }}>{busy === 'snapshot' ? 'Queuing snapshot…' : 'Capture snapshot'}</button>
                  <button type="button" className="btn sm" onClick={() => run('stop')} disabled={Boolean(busy)} style={{ minHeight: 36 }}>{busy === 'stop' ? 'Stopping…' : 'Stop capture'}</button>
                </>
              ) : (
                <button type="button" className="btn sm" onClick={() => run('start')} disabled={!capture || Boolean(captureState.error) || Boolean(busy)} style={{ minHeight: 36 }}>{busy === 'start' ? 'Starting…' : 'Start capture'}</button>
              )}
            </div>
          )}
        </div>
        {captureState.loading && !capture && <Note><Spinner /> Checking collector availability…</Note>}
        {capture && !captureState.error && (
          <Facts items={history ? [
            ['Snap length', capture.snaplen == null ? null : `${formatNumber(capture.snaplen, 0)} bytes`],
            ['History kept', history.kept],
            ['Detail', history.full],
            ['Space used', history.space],
          ] : [
            ['Snap length', capture.snaplen == null ? null : `${formatNumber(capture.snaplen, 0)} bytes`],
            ['Retained', capture.retained_bytes == null ? null : formatBytes(capture.retained_bytes)],
            ['Files', capture.file_count == null ? null : formatNumber(capture.file_count, 0)],
            ['Coverage', capture.coverage_seconds == null ? null : formatDuration(capture.coverage_seconds * 1000)],
          ]} />
        )}
        {history?.warning && <Note tone="warn">{history.warning}</Note>}
        {history?.dropped && <Note tone="warn">{history.dropped}</Note>}
        {Math.abs(capture?.clock_offset_seconds || 0) > 120 && (
          <Note tone="warn">This host&apos;s clock is {formatDuration(Math.abs(capture.clock_offset_seconds) * 1000)} {capture.clock_offset_seconds > 0 ? 'ahead of' : 'behind'} the master. Capture times are the host&apos;s own, so they will not line up with alert times until its clock is corrected.</Note>
        )}
        {capture && !captureState.error && !history && <Note tone="warn">This host runs an older collector, which keeps only its last few capture files. Update it to keep an hour of history.</Note>}
        {captureState.error && <Note tone="danger">Collector status is unavailable: {captureState.error}</Note>}
        {capture?.last_error && <Note tone="warn">Last collector error: {capture.last_error}</Note>}
        {!capture?.last_error && capture?.last_exit && <Note tone="warn">The recorder stopped and was restarted at {formatDateTime(capture.last_exit.at)}: {capture.last_exit.detail}. Packets in the gap are missing.</Note>}
        {message && <Note>{message}</Note>}
        {error && <Note tone="danger">{error}</Note>}
      </section>

      <section aria-label="Snapshots for this investigation">
        <h3 style={{ margin: '0 0 8px', color: '#FFFFFF', fontSize: 13, fontWeight: 600 }}>Snapshots taken for this investigation</h3>
        {evidence.length === 0 ? (
          <Note>No snapshot yet. Start capture on the collector, then capture a snapshot.</Note>
        ) : (
          <ul style={{ listStyle: 'none', margin: 0, padding: 0, display: 'flex', flexDirection: 'column', gap: 6 }}>
            {evidence.map((item) => {
              const current = item.file_id === selectedId;
              return (
                <li key={item.file_id}>
                  <button type="button" aria-pressed={current} onClick={() => onSelectCapture(item.file_id)} style={{ width: '100%', display: 'flex', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap', padding: '8px 10px', borderRadius: 6, border: `1px solid ${current ? '#4c6b20' : '#262B32'}`, background: current ? '#1B1F24' : '#0A0B0D', color: '#E8EAED', textAlign: 'left', cursor: 'pointer', fontSize: 12 }}>
                    <span style={{ fontFamily: 'JetBrains Mono, monospace', overflowWrap: 'anywhere' }}>{item.filename || `Evidence #${item.file_id}`}</span>
                    <span style={{ color: '#8B93A0' }}>
                      {formatDateTime(item.capture_started_at || item.snapshot_created_at || item.captured_at)}
                      {item.duration_seconds != null && ` · ${formatDuration(item.duration_seconds * 1000)}`}
                      {` · transfer ${(item.transfer_status || item.status || 'unknown').replaceAll('_', ' ')}`}
                      {` · analysis ${(item.analysis_status || 'not started').replaceAll('_', ' ')}`}
                    </span>
                    {item.error_message && (item.status === 'failed' || item.status === 'unavailable') && (
                      <span style={{ flexBasis: '100%', color: item.status === 'failed' ? '#E5484D' : '#8B93A0' }}>{item.error_message}</span>
                    )}
                  </button>
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </>
  );
}
