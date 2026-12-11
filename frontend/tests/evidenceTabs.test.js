import test from 'node:test';
import assert from 'node:assert/strict';
import { COLLECTION_SUBS, NEEDS_RUN, TABS, defaultSubs, locate, threatCount } from '../src/lib/evidenceTabs.js';

test('every analysis list is reachable from exactly one tab', () => {
  const subs = TABS.flatMap((tab) => (tab.subs || []).map((sub) => sub.key));
  assert.equal(new Set(subs).size, subs.length);
  // The eight lists of the old analysis workspace, all still present.
  assert.deepEqual([...subs].sort(), ['artifacts', 'connections', 'cve_matches', 'detections', 'flows', 'http', 'iocs', 'sessions'].sort());
  for (const key of COLLECTION_SUBS) assert.ok(subs.includes(key), key);
});

test('links written for the old tab names land on the right tab and view', () => {
  assert.deepEqual(locate('artifacts'), { tab: 'web', sub: 'artifacts' });
  assert.deepEqual(locate('http'), { tab: 'web', sub: 'http' });
  assert.deepEqual(locate('cve_matches'), { tab: 'threats', sub: 'cve_matches' });
  assert.deepEqual(locate('iocs'), { tab: 'threats', sub: 'iocs' });
  assert.deepEqual(locate('detections'), { tab: 'threats', sub: 'detections' });
  assert.deepEqual(locate('sessions'), { tab: 'traffic', sub: 'sessions' });
  assert.deepEqual(locate('flows'), { tab: 'traffic', sub: 'flows' });
  assert.deepEqual(locate('connections'), { tab: 'traffic', sub: 'connections' });
  assert.deepEqual(locate('overview'), { tab: 'overview', sub: null });
  assert.deepEqual(locate('nonsense'), { tab: 'overview', sub: null });
});

test('each tab opens on its first view, and the tabs that read a run need one', () => {
  assert.deepEqual(defaultSubs(), { traffic: 'connections', web: 'http', threats: 'detections' });
  assert.ok(NEEDS_RUN.includes('overview') && !NEEDS_RUN.includes('captures') && !NEEDS_RUN.includes('timeline'));
});

test('the Threats badge counts signature matches and flagged indicators, never an unchecked run', () => {
  assert.equal(threatCount(null), 0);
  assert.equal(threatCount({ metrics_summary: {} }), 0);
  assert.equal(threatCount({ metrics_summary: { cve_matches: { total: 2 }, iocs: { threats: 3 } } }), 5);
  assert.equal(threatCount({ metrics_summary: { cve_matches: { total: 0 }, iocs: { threats: 0, total: 400 } } }), 0);
});
