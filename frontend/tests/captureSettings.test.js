import test from 'node:test';
import assert from 'node:assert/strict';
import { bytesPerMinute, historyOptions, isShrinking, planHistory } from '../src/lib/captureSettings.js';

const MB = 1048576;
const status = (extra = {}) => ({
  history: { covered_seconds: 600, stored_bytes: 100 * MB, target_seconds: 900, limit_bytes: 300 * MB, ...extra.history },
  disk: { free_bytes: 10_000 * MB }, ...extra,
});

test('no estimate until the host has recorded long enough', () => {
  assert.equal(bytesPerMinute({ history: { covered_seconds: 60, stored_bytes: 5 * MB } }), null);
  assert.equal(bytesPerMinute(null), null);
  assert.equal(bytesPerMinute(status()), 10 * MB);
});

test('the plan says what a longer history costs and whether it fits', () => {
  const plan = planHistory(status(), 60, 300);
  assert.equal(plan.projected, 600 * MB);
  assert.equal(plan.overLimit, true);
  assert.equal(plan.holdsMinutes, 30);
  assert.equal(plan.overDisk, false);
  assert.equal(planHistory(status(), 15, 300).overLimit, false);
});

test('a size limit above 80% of the free disk is flagged, and no data means no claims', () => {
  assert.equal(planHistory(status({ disk: { free_bytes: 200 * MB } }), 15, 300).overDisk, true);
  const unknown = planHistory({ history: { covered_seconds: 10, stored_bytes: 0 } }, 60, 300);
  assert.equal(unknown.projected, null);
  assert.equal(unknown.overLimit, false);
});

test('only a smaller window or limit counts as shrinking', () => {
  assert.equal(isShrinking(status(), 30, 300), false);
  assert.equal(isShrinking(status(), 15, 300), false);
  assert.equal(isShrinking(status(), 5, 300), true);
  assert.equal(isShrinking(status(), 30, 200), true);
});

test('the menu always offers the value the host runs now', () => {
  assert.deepEqual(historyOptions(15), [15, 30, 60, 120, 240, 720, 1440]);
  assert.ok(historyOptions(45).includes(45));
});
