// What a host's rolling packet buffer is doing, as labelled instrument cells. Every fact is stated, including the ones that
// are fine ("0 packets dropped", "Aligned"), and a host that cannot be asked is "unknown", never zero.
import { formatBytes, formatNumber } from './format.js';

const NEAR_LIMIT = 0.9;
const SKEW_ALIGNED_SECONDS = 2;
const SKEW_WARN_SECONDS = 120;

function span(seconds) {
  return seconds < 60 ? `${Math.round(seconds)} s` : `${Math.floor(seconds / 60)} min`;
}

function clockCell(offset) {
  const seconds = Number(offset) || 0;
  if (Math.abs(seconds) <= SKEW_ALIGNED_SECONDS) return { key: 'clock', label: 'Clock', value: 'Aligned', sub: 'within 2 s of the master', tone: 'ok' };
  const text = `${seconds > 0 ? 'Ahead' : 'Behind'} by ${span(Math.abs(seconds))}`;
  return {
    key: 'clock', label: 'Clock', value: text, tone: Math.abs(seconds) > SKEW_WARN_SECONDS ? 'warn' : 'info',
    sub: Math.abs(seconds) > SKEW_WARN_SECONDS ? 'capture times will not line up with alert times' : 'host clock differs slightly from the master',
  };
}

function diskCell(capture, history) {
  if (!history) {
    return { key: 'disk', label: 'Disk', value: capture.retained_bytes == null ? 'Not reported' : `${formatBytes(capture.retained_bytes)} kept`, sub: null, tone: capture.retained_bytes == null ? 'unknown' : 'ok' };
  }
  const used = history.limit_bytes ? history.stored_bytes / history.limit_bytes : 0;
  const notes = [];
  if (capture.disk?.free_bytes != null) notes.push(`${formatBytes(capture.disk.free_bytes)} free on the host disk`);
  if (history.removed_for_space > 0) notes.push(`${formatNumber(history.removed_for_space, 0)} older file${history.removed_for_space === 1 ? '' : 's'} removed for space since the collector started`);
  return {
    key: 'disk', label: 'Disk', value: `${formatBytes(history.stored_bytes)} of ${formatBytes(history.limit_bytes)}`,
    sub: notes.join(' · ') || null, tone: used >= NEAR_LIMIT ? 'warn' : 'ok',
  };
}

function windowCell(capture, history) {
  if (!history) {
    return { key: 'window', label: 'Window', value: capture.coverage_seconds == null ? 'Not reported' : `${span(capture.coverage_seconds)} kept`, sub: 'older collector: no target reported', tone: capture.coverage_seconds == null ? 'unknown' : 'info' };
  }
  const short = history.covered_seconds < history.target_seconds * 0.9;
  return {
    key: 'window', label: 'Window', value: `${span(history.covered_seconds)} of ${span(history.target_seconds)}`,
    sub: history.trim_enabled ? `${span(history.full_covered_seconds)} in full detail` : 'all in full detail', tone: short ? 'warn' : 'ok',
  };
}

function droppedCell(history) {
  if (!history || history.dropped_packets == null) return { key: 'dropped', label: 'Dropped', value: 'Not reported', sub: 'this collector does not count drops', tone: 'unknown' };
  const n = history.dropped_packets;
  return n > 0
    ? { key: 'dropped', label: 'Dropped', value: `${formatNumber(n, 0)} packets dropped`, sub: 'the recorder could not keep up; captures are incomplete', tone: 'bad' }
    : { key: 'dropped', label: 'Dropped', value: '0 packets dropped', sub: 'the recorder kept up', tone: 'ok' };
}

/**
 * @param {object|null} capture  GET /nodes/{id}/capture/status
 * @param {{error?: string, reachability?: string, lastSeen?: string}} context
 * @returns {{state: string, message?: string, cells: object[]}}
 */
// What is kept. A filter the person set is a deliberate gap in the evidence, so it reads as a caution, and says when the recorder will start using it.
function filterCell(capture) {
  if (capture.user_filter) {
    const waiting = capture.running && capture.running_filter != null && capture.running_filter !== capture.filter;
    return {
      key: 'filter', label: 'Filter', value: `Only: ${capture.user_filter}`, tone: 'warn',
      sub: `everything else is never stored and cannot be analysed${waiting ? '; starts with the next segment' : ''}`,
    };
  }
  return { key: 'filter', label: 'Filter', value: capture.filter || 'None (all traffic)', sub: capture.filter ? 'BPF applied before packets are stored' : 'nothing is excluded', tone: 'info' };
}

export function bufferInstruments(capture, { error, reachability, lastSeen } = {}) {
  if (!capture) {
    if (reachability && reachability !== 'reachable') {
      return { state: 'unreachable', cells: [], message: `Host unreachable${lastSeen ? ` since ${lastSeen}` : ''}. What its recorder is doing now is unknown; the last results below are from before it stopped answering.` };
    }
    if (error) return { state: 'error', cells: [], message: `The collector did not answer: ${error}. Its capture state is unknown.` };
    return { state: 'checking', cells: [] };
  }
  const history = capture.history || null;
  const cells = [
    { key: 'interface', label: 'Interface', value: capture.interface === 'any' ? 'All interfaces (any)' : capture.interface || 'Not reported', sub: [capture.snaplen != null ? `snaplen ${formatNumber(capture.snaplen, 0)} B` : null, capture.compression].filter(Boolean).join(' · ') || null, tone: 'info' },
    filterCell(capture),
    windowCell(capture, history),
    diskCell(capture, history),
    { key: 'files', label: 'Buffered files', value: capture.file_count == null ? 'Not reported' : `${formatNumber(capture.file_count, 0)} file${capture.file_count === 1 ? '' : 's'}`, sub: capture.rotation_seconds ? `${capture.rotation_seconds} s per file` : null, tone: capture.file_count == null ? 'unknown' : 'info' },
    droppedCell(history),
    clockCell(capture.clock_offset_seconds),
    { key: 'snapshots', label: 'Snapshots', value: `${capture.active_snapshots ?? 0} of ${capture.max_active_snapshots ?? '?'} held`, sub: capture.pinned_bytes ? `${formatBytes(capture.pinned_bytes)} pinned` : 'nothing pinned', tone: 'info' },
  ];
  return { state: capture.running ? 'running' : 'stopped', cells };
}
