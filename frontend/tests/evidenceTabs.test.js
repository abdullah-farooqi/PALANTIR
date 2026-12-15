import test from 'node:test';
import assert from 'node:assert/strict';
import { ARTIFACT_GROUPS, COLLECTION_SUBS, NEEDS_RUN, TABS, collectionFor, defaultSubs, locate, subCount, threatCount } from '../src/lib/evidenceTabs.js';

test('every analysis list is reachable from exactly one tab', () => {
  const subs = TABS.flatMap((tab) => (tab.subs || []).map((sub) => sub.key));
  assert.equal(new Set(subs).size, subs.length);
  // The eight lists of the old analysis workspace, all still present.
  assert.deepEqual([...subs].sort(), ['artifacts', 'connections', 'cve_matches', 'detections', 'flows', 'http', 'identity', 'iocs', 'network', 'protocols', 'sessions'].sort());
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

test('Web & files has at most five views, each a small group instead of one 15-chip wall', () => {
  const web = TABS.find((tab) => tab.key === 'web');
  assert.deepEqual(web.subs.map((sub) => sub.key), ['http', 'artifacts', 'protocols', 'identity', 'network']);
  for (const [key, group] of Object.entries(ARTIFACT_GROUPS)) {
    assert.ok(group.chips.length <= 5, `${key} has ${group.chips.length} chips`);
    assert.equal(group.chips[0].key, '', 'first chip is the whole group');
    const listed = new Set(group.types);
    for (const chip of group.chips.slice(1)) for (const type of chip.key.split(',')) assert.ok(listed.has(type), `${type} in ${key}`);
  }
  const all = Object.values(ARTIFACT_GROUPS).flatMap((group) => group.types);
  assert.equal(new Set(all).size, all.length, 'a type belongs to one group only');
});

test('grouped views read the artifacts list; HTTP and connections load their own', () => {
  assert.equal(collectionFor('protocols'), 'artifacts');
  assert.equal(collectionFor('identity'), 'artifacts');
  assert.equal(collectionFor('flows'), 'flows');
  assert.equal(collectionFor('http'), null);
  assert.equal(collectionFor('connections'), null);
});

test('view counts come from the run summary and say nothing when the summary is missing', () => {
  const detail = {
    metrics_summary: { artifacts: { http: 10, dns: 239, tls_records: 4, ssh_handshakes: 2, cleartext_logins: 1, windows_auth_records: 3, local_network_records: 3 } },
    severity: { factors: { detection_count: 11 } },
  };
  assert.equal(subCount(detail, null, 'protocols'), 245);
  assert.equal(subCount(detail, null, 'identity'), 4);
  assert.equal(subCount(detail, null, 'network'), 3);
  assert.equal(subCount(detail, null, 'artifacts'), 10);
  assert.equal(subCount(detail, null, 'detections'), 11);
  assert.equal(subCount(detail, { ioc_count: 57 }, 'iocs'), 57);
  assert.equal(subCount(null, null, 'protocols'), null);
  assert.equal(subCount({ metrics_summary: {} }, null, 'identity'), null);
});

test('the TLS fingerprint chip lists JA3, JA3S and JA4, so none of the stored fingerprints is hidden', () => {
  const chip = ARTIFACT_GROUPS.protocols.chips.find((c) => c.label === 'TLS fingerprints');
  for (const type of ['tls_ja3', 'tls_ja3s', 'tls_ja4']) assert.ok(chip.key.split(',').includes(type), type);
});
