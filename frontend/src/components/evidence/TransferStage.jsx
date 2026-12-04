import { useState } from 'react';
import { api } from '../../api';
import { formatBytes, formatDateTime, formatDuration, formatNumber } from '../../lib/format';
import { trimNote } from '../../lib/analysis';
import { CAN_WRITE } from '../../lib/role';
import { Facts, Note } from './Facts';

// Stage 3: one capture file on its way from the collector to the master evidence store.
export default function TransferStage({ investigation, item, onEvidenceChanged }) {
  const [retrying, setRetrying] = useState(false);
  const [error, setError] = useState('');
  if (!item) return <Note>No capture file is selected. Take a snapshot on the Capture stage first.</Note>;

  async function retry() {
    setRetrying(true);
    setError('');
    try {
      await api.retryInvestigationEvidenceTransfer(investigation.id, item.file_id);
      onEvidenceChanged();
    } catch (err) {
      setError(err.message || 'Transfer retry failed.');
    } finally {
      setRetrying(false);
    }
  }

  const sha = item.sha256 || item.collector_sha256 || (item.hash_status === 'pending' ? 'Pending' : 'Unavailable');
  return (
    <>
      <Facts items={[
        ['File', item.filename || `Evidence #${item.file_id}`],
        ['Transfer', (item.transfer_status || item.status || 'unknown').replaceAll('_', ' ')],
        ['Captured', formatDateTime(item.capture_started_at || item.snapshot_created_at || item.captured_at)],
        ['Time covered', item.duration_seconds == null ? null : formatDuration(item.duration_seconds * 1000)],
        ['Packets', item.packet_count == null ? null : formatNumber(item.packet_count, 0)],
        ['Original size', item.original_size_bytes == null ? null : formatBytes(item.original_size_bytes)],
        ['Stored size', item.size_bytes == null ? null : formatBytes(item.size_bytes)],
        ['Compression', item.compression],
        ['Interface', item.capture_interface],
        ['Snap length', item.snaplen == null ? null : `${formatNumber(item.snaplen, 0)} bytes`],
        ['Snapshot reason', item.capture_trigger_type],
      ]} />
      <Facts items={[['SHA-256', sha]]} />
      {trimNote(item.trim) && <Note tone="warn">{trimNote(item.trim)}</Note>}
      {item.dropped_packets > 0 && <Note tone="warn">The host dropped {formatNumber(item.dropped_packets, 0)} packets while recording this file, so some traffic is missing from it.</Note>}
      {item.error_message && <Note tone="danger">{item.error_message}</Note>}
      {error && <Note tone="danger">{error}</Note>}
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
        {item.download_available ? (
          <a className="btn sm" href={api.investigationEvidenceDownloadUrl(investigation.id, item.file_id)} style={{ minHeight: 36, display: 'inline-flex', alignItems: 'center', textDecoration: 'none' }}>Download PCAP</a>
        ) : item.status === 'failed' && item.retry_available && CAN_WRITE ? (
          <button type="button" className="btn sm" onClick={retry} disabled={retrying} style={{ minHeight: 36 }}>{retrying ? 'Retrying…' : 'Retry transfer'}</button>
        ) : (
          <Note>{item.status === 'unavailable' ? 'The collector no longer has this capture.' : item.status === 'complete' ? 'The stored file is missing on the master.' : 'The file is not on the master yet.'}</Note>
        )}
      </div>
    </>
  );
}
