// Turns the stream endpoint's base64 segments into text for reading. Output is plain text, only ever rendered as text.
import { formatBytes } from './format.js';

const bytesOf = (b64) => Uint8Array.from(atob(b64), (char) => char.charCodeAt(0));
const printable = (byte) => byte >= 0x20 && byte < 0x7f;

/** Text of one segment: line breaks and tabs kept, every other non-printable byte shown as a dot. */
export function asciiText(b64) {
  return Array.from(bytesOf(b64), (byte) => (printable(byte) || byte === 0x0a || byte === 0x0d || byte === 0x09 ? String.fromCharCode(byte) : '.')).join('');
}

/** Offset, sixteen hex bytes and the printable text, one row per sixteen bytes. */
export function hexDump(b64) {
  const bytes = bytesOf(b64);
  const rows = [];
  for (let at = 0; at < bytes.length; at += 16) {
    const chunk = Array.from(bytes.slice(at, at + 16));
    const hex = chunk.map((byte) => byte.toString(16).padStart(2, '0'));
    const left = hex.slice(0, 8).join(' ');
    const right = hex.slice(8).join(' ');
    rows.push(`${at.toString(16).padStart(8, '0')}  ${left.padEnd(23)}  ${right.padEnd(23)}  |${chunk.map((byte) => (printable(byte) ? String.fromCharCode(byte) : '.')).join('')}|`);
  }
  return rows.join('\n');
}

/** One honest line: what is shown, what was cut, what was left out. */
export function streamSummary(view) {
  if (!view.total_bytes) return 'No payload bytes in this connection (handshake or reset only)';
  const turns = `${view.segments.length} turn${view.segments.length === 1 ? '' : 's'}`;
  const left = view.retransmissions_skipped ? `; ${view.retransmissions_skipped} retransmitted ${view.retransmissions_skipped === 1 ? 'copy' : 'copies'} left out` : '';
  if (view.truncated) return `${turns}: first ${formatBytes(view.shown_bytes)} of ${formatBytes(view.total_bytes)}${left}`;
  return `${turns}, ${formatBytes(view.total_bytes)}${left}`;
}
