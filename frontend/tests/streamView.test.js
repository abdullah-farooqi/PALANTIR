import test from 'node:test';
import assert from 'node:assert/strict';
import { asciiText, hexDump, streamSummary } from '../src/lib/streamView.js';

const b64 = (text) => Buffer.from(text, 'latin1').toString('base64');

test('ascii view keeps line breaks and tabs and shows every other control byte as a dot', () => {
  assert.equal(asciiText(b64('GET /\r\nHost:\tx\x00\x07\xff')), 'GET /\r\nHost:\tx...');
});

test('hex dump has an offset, sixteen bytes a row, and the printable text beside them', () => {
  const lines = hexDump(b64('GET /index.html HTTP/1.1')).split('\n');
  assert.equal(lines.length, 2);
  assert.equal(lines[0], '00000000  47 45 54 20 2f 69 6e 64  65 78 2e 68 74 6d 6c 20  |GET /index.html |');
  assert.equal(lines[1], '00000010  48 54 54 50 2f 31 2e 31                           |HTTP/1.1|');
});

test('the summary says what was cut instead of hiding it', () => {
  assert.equal(streamSummary({ total_bytes: 42, shown_bytes: 42, truncated: false, retransmissions_skipped: 0, segments: [{}, {}] }), '2 turns, 42 B');
  assert.match(streamSummary({ total_bytes: 200000, shown_bytes: 65536, truncated: true, retransmissions_skipped: 3, segments: [{}] }), /first 65\.5 KB of 200 KB.*3 retransmitted copies left out/);
  assert.equal(streamSummary({ total_bytes: 0, shown_bytes: 0, truncated: false, retransmissions_skipped: 0, segments: [] }), 'No payload bytes in this connection (handshake or reset only)');
});
