import test from 'node:test';
import assert from 'node:assert/strict';
import { cloudLabel, hostNotices } from '../src/lib/hostFacts.js';

test('a cloud host reads provider, instance type and region', () => {
  const cloud = { provider: 'aws', instance_type: 't3.micro', region: 'ap-southeast-2', zone: 'ap-southeast-2b', source: 'metadata_service' };
  assert.equal(cloudLabel(cloud), 'AWS · t3.micro · ap-southeast-2');
});

test('providers get their proper names', () => {
  assert.equal(cloudLabel({ provider: 'gcp' }), 'Google Cloud');
  assert.equal(cloudLabel({ provider: 'azure' }), 'Azure');
  assert.equal(cloudLabel({ provider: 'digitalocean' }), 'DigitalOcean');
  assert.equal(cloudLabel({ provider: 'oracle' }), 'Oracle Cloud');
});

test('missing parts are left out, not shown as blanks', () => {
  assert.equal(cloudLabel({ provider: 'aws', instance_type: 't3.micro', region: null }), 'AWS · t3.micro');
  assert.equal(cloudLabel({ provider: 'oracle', instance_type: null, region: null }), 'Oracle Cloud');
});

test('a host outside a cloud, or with an odd value, shows nothing', () => {
  assert.equal(cloudLabel(null), null);
  assert.equal(cloudLabel(undefined), null);
  assert.equal(cloudLabel({}), null);
  assert.equal(cloudLabel({ provider: 42 }), null);
  assert.equal(cloudLabel('aws'), null);
});

test('an unknown provider is shown as the collector named it', () => {
  assert.equal(cloudLabel({ provider: 'newcloud', instance_type: 'x1' }), 'newcloud · x1');
});

test('a pending reboot and an unsynchronised clock are the only notices', () => {
  assert.deepEqual(hostNotices({ reboot_required: true, time_synchronized: false }).map((n) => n.key), ['reboot', 'clock']);
  assert.deepEqual(hostNotices({ reboot_required: false, time_synchronized: true }), []);
});

test('an unknown answer is not a warning', () => {
  // null means the host could not tell (RHEL has no reboot marker, a clock check can be unsupported): say nothing.
  assert.deepEqual(hostNotices({ reboot_required: null, time_synchronized: null }), []);
  assert.deepEqual(hostNotices({}), []);
  assert.deepEqual(hostNotices(null), []);
});

test('notices say what is wrong in plain words', () => {
  const [reboot, clock] = hostNotices({ reboot_required: true, time_synchronized: false });
  assert.match(reboot.text, /reboot/i);
  assert.match(clock.text, /clock/i);
  assert.ok(reboot.title.length > 20 && clock.title.length > 20);
});
