import test from 'node:test';
import assert from 'node:assert/strict';
import { eventHeadline, eventReading, eventStatus, hostStatus, humanizeName, investigationStatus, triggerPhrase } from '../src/lib/events.js';
import { formatAgo } from '../src/lib/format.js';

const NOW = Date.parse('2026-12-04T12:00:00Z');
const ago = (seconds) => new Date(NOW - seconds * 1000).toISOString();

test('times are spelled out with the right plural', () => {
  assert.equal(formatAgo(ago(3), NOW), 'just now');
  assert.equal(formatAgo(ago(40), NOW), 'less than a minute ago');
  assert.equal(formatAgo(ago(60), NOW), '1 minute ago');
  assert.equal(formatAgo(ago(11 * 60), NOW), '11 minutes ago');
  assert.equal(formatAgo(ago(3600), NOW), '1 hour ago');
  assert.equal(formatAgo(ago(86400), NOW), '1 day ago');
  assert.equal(formatAgo(ago(43 * 86400), NOW), '43 days ago');
  assert.equal(formatAgo(ago(75 * 86400), NOW), '2 months ago');
  assert.equal(formatAgo(null, NOW), '—');
});

test('rule names read as words, with acronyms kept in capitals', () => {
  assert.equal(humanizeName('high_cpu_utilization'), 'High CPU utilization');
  assert.equal(humanizeName('ram_in_use'), 'RAM in use');
  assert.equal(humanizeName(''), '');
});

test('an anomaly says what looked unusual', () => {
  assert.equal(eventHeadline({ event_type: 'anomaly', contexts: ['system.cpu', 'system.load'] }), 'Unusual CPU and system load');
  assert.equal(eventHeadline({ event_type: 'anomaly', contexts: [] }), 'Unusual activity');
  assert.equal(eventHeadline({ event_type: 'alert', alert_name: 'ram_in_use' }), 'RAM in use');
});

test('a cleared alert is shown as recovered, not as a warning', () => {
  assert.equal(eventStatus({ event_type: 'alert', severity: 'CLEAR' }).tone, 'good');
  assert.equal(eventStatus({ event_type: 'alert', severity: 'WARNING' }).tone, 'warning');
  assert.equal(eventStatus({ event_type: 'alert', severity: 'CRITICAL' }).label, 'Critical');
  assert.equal(eventStatus({ event_type: 'anomaly' }).label, 'Anomaly');
});

test('the reading is shown only when the alert carried one', () => {
  assert.equal(eventReading({ value: 93.24, units: '%' }), '93.2%');
  assert.equal(eventReading({ value: 7, units: 'MiB' }), '7 MiB');
  assert.equal(eventReading({ value: null }), '');
});

test('host and investigation wording', () => {
  assert.equal(hostStatus('unreachable').label, 'Unreachable');
  assert.equal(hostStatus('what').label, 'Unknown');
  assert.equal(triggerPhrase({ trigger_type: 'manual' }), 'Started manually');
  assert.equal(triggerPhrase({ trigger_type: 'alert', trigger_id: 12 }), 'Triggered by alert #12');
  const done = investigationStatus({ status: 'complete', completed_at: 'C', started_at: 'S', queued_at: 'Q' });
  assert.deepEqual([done.label, done.verb, done.when], ['Complete', 'Finished', 'C']);
  assert.equal(investigationStatus({ status: 'running', started_at: 'S', queued_at: 'Q' }).when, 'S');
});
