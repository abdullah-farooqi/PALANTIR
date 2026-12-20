import assert from 'node:assert/strict';
import test from 'node:test';
import { api } from '../src/api.js';
import { skipWhileBusy } from '../src/hooks/usePolling.js';
import { failedParts, fetchCpuHistory } from '../src/hooks/useNodeData.js';

function mockFetch(t, respond) {
  const previousFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (input, options = {}) => {
    calls.push({ url: String(input), options });
    const [status, body] = respond(String(input));
    return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
  };
  t.after(() => { globalThis.fetch = previousFetch; });
  return calls;
}

test('a refresh asked for while the last one is still waiting sends nothing new', async () => {
  let release;
  let started = 0;
  const tick = skipWhileBusy(() => { started += 1; return new Promise((resolve) => { release = resolve; }); });
  const first = tick();
  const second = tick();
  await Promise.resolve();
  assert.equal(started, 1);
  release('done');
  assert.equal(await first, 'done');
  assert.equal(await second, 'done');
  const third = tick();
  await Promise.resolve();
  assert.equal(started, 2);
  release('again');
  assert.equal(await third, 'again');
});

test('a refresh that failed does not block the next one', async () => {
  let calls = 0;
  const tick = skipWhileBusy(async () => { calls += 1; throw new Error('down'); });
  await assert.rejects(tick(), /down/);
  await assert.rejects(tick(), /down/);
  assert.equal(calls, 2);
});

test('the host grid reads every card from one request', async (t) => {
  const calls = mockFetch(t, () => [200, { items: [], pending: [] }]);
  await api.getFleetHosts();
  assert.equal(calls.length, 1);
  assert.match(calls[0].url, /\/api\/v1\/fleet\/hosts$/);
});

test('approving a waiting host is one admin request', async (t) => {
  const calls = mockFetch(t, () => [200, { id: 3, active: true, pending_approval: false }]);
  await api.approveNode(3);
  assert.match(calls[0].url, /\/api\/v1\/nodes\/3\/approve$/);
  assert.equal(calls[0].options.method, 'POST');
});

test('a card asks only for its CPU history, and a failed request is an error, not an empty chart', async (t) => {
  const calls = mockFetch(t, () => [503, { detail: 'database unavailable' }]);
  await assert.rejects(fetchCpuHistory(7), /database unavailable/);
  assert.equal(calls.length, 1);
  assert.match(calls[0].url, /\/nodes\/7\/metrics\/system\/series\?.*kind=samples/);
});

test('kill sends the start time and name of the process row the operator clicked', async (t) => {
  const { processSummary, AGENT } = await import('../src/lib/metrics.js');
  const latest = { processes: { sources: { [AGENT]: [{ status: 'available', data: { top_by_rss: [{ pid: 4242, name: 'nginx', started_at: 1700000000.25 }] } }] } } };
  const [row] = processSummary(latest).host;
  const calls = mockFetch(t, () => [200, { success: true }]);
  await api.killProcess(9, row, 'SIGTERM', true);
  const url = new URL(calls[0].url, 'http://ui');
  assert.equal(url.pathname, '/api/v1/nodes/9/processes/4242/kill');
  assert.equal(url.searchParams.get('expected_start_time'), '1700000000.25');
  assert.equal(url.searchParams.get('expected_process_name'), 'nginx');
  assert.equal(url.searchParams.get('tree'), 'true');
});

test('a part of a host page that failed to load is named, so an empty chart is not taken for a quiet host', () => {
  assert.deepEqual(failedParts({ cpu: 'Server error (503)', 'agent:storage': 'timed out' }), [
    'Could not load CPU history: Server error (503)',
    'Could not load storage readings: timed out',
  ]);
  assert.deepEqual(failedParts(undefined), []);
});

test('the events export keeps the host the operator is looking at', async (t) => {
  const calls = mockFetch(t, () => [200, { items: [], truncated: false }]);
  await api.exportEvents('stix', { node_id: 4 });
  const url = new URL(calls[0].url, 'http://ui');
  assert.equal(url.searchParams.get('format'), 'stix');
  assert.equal(url.searchParams.get('node_id'), '4');
});
