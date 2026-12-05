import test from 'node:test';
import assert from 'node:assert/strict';
import { hostAddress, hostCounts, hostState, visibleHosts } from '../src/components/fleet/hostList.js';

const nodes = [
  { hostname: 'web', collector_url: 'http://10.0.0.1:20000', reachability: 'reachable', active_alerts_count: 0 },
  { hostname: 'db', collector_url: 'http://10.0.0.2:20000', reachability: 'reachable', active_alerts_count: 3 },
  { hostname: 'build', collector_url: 'http://10.0.0.3:20000', reachability: 'stale', active_alerts_count: 0 },
  { hostname: 'nas', collector_url: 'http://10.0.0.4:9000', reachability: 'unreachable', active_alerts_count: 1 },
];
const names = (rows) => rows.map((n) => n.hostname);

test('counts: attention is offline or alerting', () => {
  assert.deepEqual(hostCounts(nodes), { all: 4, attention: 3, online: 2, offline: 2 });
});

test('filters and query combine; unknown filter shows all', () => {
  assert.deepEqual(names(visibleHosts(nodes, { filter: 'online' })), ['db', 'web']);
  assert.deepEqual(names(visibleHosts(nodes, { filter: 'attention', query: '10.0.0.4' })), ['nas']);
  assert.deepEqual(names(visibleHosts(nodes, { filter: 'alerts' })).length, 4);
});

test('attention sort: offline, stale, then most alerts', () => {
  assert.deepEqual(names(visibleHosts(nodes, { sort: 'attention' })), ['nas', 'build', 'db', 'web']);
});

test('one status vocabulary, address hides default port only', () => {
  assert.equal(hostState(nodes[3]).label, 'Offline');
  assert.equal(hostState({}).label, 'Unknown');
  assert.equal(hostAddress(nodes[0].collector_url), '10.0.0.1');
  assert.equal(hostAddress(nodes[3].collector_url), '10.0.0.4:9000');
  assert.equal(hostAddress(null), '—');
});
