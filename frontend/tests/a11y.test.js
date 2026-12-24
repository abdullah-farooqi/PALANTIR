import test from 'node:test';
import assert from 'node:assert/strict';
import {
  acknowledgeable, clickable, distroFor, connectionState, consoleBadge, containerFacts, deleteConfirmation, nextFocusIndex,
  rowKeys, shortcutFor, thresholdLock, vmFacts,
} from '../src/lib/a11y.js';

test('Tab wraps inside a dialog and otherwise moves normally', () => {
  assert.equal(nextFocusIndex(2, 3, false), 0);
  assert.equal(nextFocusIndex(0, 3, true), 2);
  assert.equal(nextFocusIndex(1, 3, false), null);
  assert.equal(nextFocusIndex(-1, 3, false), 0); // focus escaped: bring it back
  assert.equal(nextFocusIndex(-1, 3, true), 2);
  assert.equal(nextFocusIndex(0, 0, false), -1);
});

test('Alt plus a number opens a screen, and nothing else does', () => {
  assert.equal(shortcutFor({ altKey: true, code: 'Digit1' }), 'fleet-overview');
  assert.equal(shortcutFor({ altKey: true, code: 'Numpad6' }), 'pcap');
  assert.equal(shortcutFor({ altKey: true, code: 'Digit9' }), 'palette');
  assert.equal(shortcutFor({ altKey: false, code: 'Digit1' }), null);
  assert.equal(shortcutFor({ altKey: true, ctrlKey: true, code: 'Digit1' }), null); // AltGr on many layouts
  assert.equal(shortcutFor({ altKey: true, code: 'KeyA' }), null);
});

test('old data after a failed refresh is reported as a lost connection', () => {
  assert.equal(connectionState({ data: {}, error: '' }), null);
  assert.equal(connectionState({ data: {}, error: 'Cannot reach' }), 'lost');
  assert.equal(connectionState({ data: null, error: 'Cannot reach' }), 'down');
});

test('confirmation dialogs never fill in values the host did not report', () => {
  const container = Object.fromEntries(containerFacts({ id: 'abc', name: 'web' }, 'host-1'));
  assert.deepEqual([container.Image, container.Runtime, container['Memory in use']], ['not reported', 'not reported', 'not reported']);
  assert.equal(Object.fromEntries(containerFacts({ name: 'w', metrics: { memory_usage_bytes: 0 } }, 'h'))['Memory in use'], '0 MB');
  const vm = Object.fromEntries(vmFacts({ name: 'db' }, 'host-1'));
  assert.deepEqual([vm.Hypervisor, vm.State, vm['Memory in use']], ['not reported', 'not reported', 'not reported']);
});

test('deleting asks for the real host name, or the investigation number', () => {
  assert.equal(deleteConfirmation({ id: 7, node_hostname: 'db-01' }), 'db-01');
  assert.equal(deleteConfirmation({ id: 7, node_hostname: 'db-01' }, 'web-02'), 'web-02');
  assert.equal(deleteConfirmation({ id: 7 }), 'delete 7');
});

test('only unacknowledged alerts can be selected, never anomalies with the same id', () => {
  const events = [{ event_type: 'alert', id: 5 }, { event_type: 'anomaly', id: 5 }, { event_type: 'alert', id: 6, acknowledged_at: 'x' }];
  assert.deepEqual(acknowledgeable(events), [events[0]]);
});

test('thresholds are locked when unused or when the role cannot change them', () => {
  assert.match(thresholdLock({ evaluated: false }, true), /no effect/);
  assert.match(thresholdLock({ evaluated: true }, false), /admin role/);
  assert.equal(thresholdLock({ evaluated: true }, true), null);
});

test('missing or unknown console results are never shown as healthy', () => {
  assert.equal(consoleBadge('NO_DATA').tone, 'dim');
  assert.equal(consoleBadge(undefined).tone, 'yellow');
  assert.notEqual(consoleBadge('SOMETHING_NEW').tone, 'green');
});

test('keyboard activation ignores keys pressed on controls inside the element', () => {
  const calls = [];
  const props = clickable(() => calls.push('x'));
  const self = {};
  const press = (key, target = self) => props.onKeyDown({ key, target, currentTarget: self, preventDefault() {} });
  press('Enter'); press(' '); press('a'); press('Enter', {});
  assert.equal(calls.length, 2);
  assert.equal(props.role, 'button');
  assert.equal(rowKeys(() => {}).role, undefined); // a row stays a row
});

test('the operating system comes only from what the host reported', () => {
  assert.equal(distroFor(undefined).label, 'Linux OS');
  assert.equal(distroFor({ ID: 'arch', NAME: 'Arch Linux' }).label, 'Arch Linux');
  assert.equal(distroFor({ ID: 'linuxmint', ID_LIKE: 'ubuntu debian' }).label, 'Linux Mint');
  assert.equal(distroFor({ ID: 'ubuntu', ID_LIKE: 'debian' }).label, 'Ubuntu');
  // Amazon Linux says it is "like" Fedora, but its own name wins; it shows the generic icon until it has its own.
  assert.equal(distroFor({ ID: 'amzn', NAME: 'Amazon Linux', ID_LIKE: 'fedora' }).label, 'Amazon Linux');
  assert.equal(distroFor({ ID: 'amzn', NAME: 'Amazon Linux' }).img, '/img/linux.png');
  assert.equal(distroFor({ ID: 'opensuse-leap', ID_LIKE: 'suse opensuse' }).label, 'SUSE');
  assert.equal(distroFor({ ID: 'alpine' }).label, 'Alpine');
  assert.equal(distroFor({ ID: 'rocky', ID_LIKE: 'rhel centos fedora' }).badgeClass, 'redhat');
  assert.equal(distroFor({ NAME: 'Search Appliance OS', PRETTY_NAME: 'Popular Linux' }).label, 'Linux OS');
  // A host that has sent nothing shows its saved type; what it reports wins over that.
  assert.equal(distroFor(null, 'kali').label, 'Kali Linux');
  assert.equal(distroFor({ ID: 'arch' }, 'ubuntu').label, 'Arch Linux');
  assert.equal(distroFor(null, 'linux').label, 'Linux OS');
});

test('the card summary keeps the reported os-release', async () => {
  const { systemSummary, AGENT } = await import('../src/lib/metrics.js');
  const latest = { system: { sources: { [AGENT]: [{ data: { os_release: { ID: 'arch', NAME: 'Arch Linux' } } }] } } };

  assert.equal(distroFor(systemSummary(latest).osRelease, 'linux').label, 'Arch Linux');
  assert.equal(systemSummary({}).osRelease, null);
});

test('network speed survives a reading that was stored twice', async () => {
  const { networkFromSeries } = await import('../src/lib/metrics.js');
  const sample = (observed, saved, received) => ({ collected_at: saved, data: { observed_at: observed, data: { interfaces: { wlo1: { bytes_recv: received, bytes_sent: received / 2 } } } } });
  // newest first, as the server returns them; the two newest are one cached reading
  const items = [
    sample('2026-01-01T10:02:00Z', '2026-01-01T10:03:00Z', 7000),
    sample('2026-01-01T10:02:00Z', '2026-01-01T10:02:00Z', 7000),
    sample('2026-01-01T10:00:00Z', '2026-01-01T10:00:00Z', 1000),
  ];

  const result = networkFromSeries(items);

  assert.deepEqual(result.points.map((p) => [p.rx, p.tx]), [[50, 25]]); // 6000 bytes over 120 s
  assert.equal(result.ifaces.wlo1.rx, 50);
  assert.deepEqual(networkFromSeries(items.slice(0, 2)).points, []); // one reading is not a speed
});
