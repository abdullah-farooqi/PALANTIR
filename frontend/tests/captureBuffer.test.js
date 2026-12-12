import test from 'node:test';
import assert from 'node:assert/strict';
import { bufferInstruments } from '../src/lib/captureBuffer.js';

const status = {
  running: true, interface: 'any', snaplen: 262144, compression: 'zstd', filter: 'not port 20000', file_count: 15, rotation_seconds: 60,
  active_snapshots: 0, max_active_snapshots: 6, pinned_bytes: 0, clock_offset_seconds: 0,
  disk: { total_bytes: 19_817_906_176, used_bytes: 9_046_122_496, free_bytes: 9_739_149_312 },
  history: { covered_seconds: 928, target_seconds: 900, stored_bytes: 10501, limit_bytes: 1_048_576_000, dropped_packets: 0, removed_for_space: 8 },
};
const cell = (view, key) => view.cells.find((item) => item.key === key);

test('a healthy buffer states every fact, including the ones that are fine', () => {
  const view = bufferInstruments(status);
  assert.equal(view.state, 'running');
  assert.deepEqual(view.cells.map((item) => item.key), ['interface', 'filter', 'window', 'disk', 'files', 'dropped', 'clock', 'snapshots']);
  assert.equal(cell(view, 'interface').value, 'All interfaces (any)');
  assert.equal(cell(view, 'filter').value, 'not port 20000');
  assert.equal(cell(view, 'window').value, '15 min of 15 min');
  assert.equal(cell(view, 'disk').value, '10.5 KB of 1.05 GB');
  assert.equal(cell(view, 'dropped').value, '0 packets dropped');
  assert.equal(cell(view, 'dropped').tone, 'ok');
  assert.equal(cell(view, 'clock').value, 'Aligned');
  assert.equal(cell(view, 'snapshots').value, '0 of 6 held');
});

test('removed-for-space is history, not an alarm, until the buffer is actually near its limit', () => {
  assert.equal(cell(bufferInstruments(status), 'disk').tone, 'ok');
  assert.match(cell(bufferInstruments(status), 'disk').sub, /8 older files removed for space since the collector started/);
  const full = { ...status, history: { ...status.history, stored_bytes: 990_000_000 } };
  assert.equal(cell(bufferInstruments(full), 'disk').tone, 'warn');
});

test('dropped packets and a skewed clock are called out', () => {
  const bad = bufferInstruments({ ...status, clock_offset_seconds: 300, history: { ...status.history, dropped_packets: 1200 } });
  assert.equal(cell(bad, 'dropped').value, '1,200 packets dropped');
  assert.equal(cell(bad, 'dropped').tone, 'bad');
  assert.equal(cell(bad, 'clock').value, 'Ahead by 5 min');
  assert.equal(cell(bad, 'clock').tone, 'warn');
  assert.equal(cell(bufferInstruments({ ...status, clock_offset_seconds: -45 }), 'clock').value, 'Behind by 45 s');
});

test('an old collector that sends no history says so instead of inventing numbers', () => {
  const { history, ...old } = status;
  const view = bufferInstruments({ ...old, retained_bytes: 5000, coverage_seconds: 600 });
  assert.equal(cell(view, 'window').value, '10 min kept');
  assert.equal(cell(view, 'dropped').value, 'Not reported');
  assert.equal(cell(view, 'dropped').tone, 'unknown');
});

test('an unreachable host is unknown, never zero and never fine', () => {
  const view = bufferInstruments(null, { error: 'Bad gateway', reachability: 'unreachable', lastSeen: '2 days ago' });
  assert.equal(view.state, 'unreachable');
  assert.deepEqual(view.cells, []);
  assert.match(view.message, /unreachable/i);
  assert.match(view.message, /2 days ago/);
  assert.match(view.message, /unknown/i);
  // The dashboard already knows the host is unreachable; the card must not say "checking" while the slow probe times out.
  assert.equal(bufferInstruments(null, { reachability: 'unreachable' }).state, 'unreachable');
  assert.equal(bufferInstruments(null, { reachability: 'reachable' }).state, 'checking');
  assert.equal(bufferInstruments(null, {}).state, 'checking');
  assert.equal(bufferInstruments(null, { error: 'boom', reachability: 'reachable' }).state, 'error');
});

test('a filter the person set is named as theirs, with what it does and whether the recorder is using it yet', () => {
  const set = { ...status, user_filter: 'tcp port 443', filter: '(tcp port 443) and not (port 20000)', running_filter: '(tcp port 443) and not (port 20000)' };
  const live = bufferInstruments(set, {}).cells.find((item) => item.key === 'filter');
  assert.equal(live.value, 'Only: tcp port 443');
  assert.match(live.sub, /everything else is never stored/i);
  assert.equal(live.tone, 'warn'); // a filter is a deliberate gap in the evidence

  const waiting = bufferInstruments({ ...set, running_filter: 'not (port 20000)' }, {}).cells.find((item) => item.key === 'filter');
  assert.match(waiting.sub, /starts with the next segment/i);

  const none = bufferInstruments({ ...status, user_filter: '' }, {}).cells.find((item) => item.key === 'filter');
  assert.equal(none.value, 'not port 20000');
});
