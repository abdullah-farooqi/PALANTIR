import test from 'node:test';
import assert from 'node:assert/strict';
import { levelProblem, newThresholdProblem } from '../src/components/settings/thresholdRules.js';

const ok = { name: 'high_load', metric_key: 'system.load', warn: '2', crit: '4' };

test('a complete, valid threshold has no problem', () => {
  assert.equal(newThresholdProblem(ok), '');
  assert.equal(newThresholdProblem({ ...ok, warn: '0', crit: '0' }), '', 'zero is allowed, equal levels are allowed');
});

test('missing fields are named together in one sentence', () => {
  assert.equal(newThresholdProblem({}), 'To add a threshold, give it a name, a metric, a warning level and a critical level.');
  assert.equal(newThresholdProblem({ ...ok, name: '  ', metric_key: '' }), 'To add a threshold, give it a name and a metric.');
  assert.equal(newThresholdProblem({ ...ok, crit: '' }), 'To add a threshold, give it a critical level.');
});

test('names follow the server rule', () => {
  assert.match(newThresholdProblem({ ...ok, name: 'ab' }), /at least 3/);
  assert.match(newThresholdProblem({ ...ok, name: 'x'.repeat(65) }), /at most 64/);
  assert.match(newThresholdProblem({ ...ok, name: '_load' }), /Start the name/);
  assert.match(newThresholdProblem({ ...ok, name: 'load!' }), /Start the name/);
  assert.equal(newThresholdProblem({ ...ok, name: 'Disk 2.free-space' }), '');
});

test('levels must be numbers, non-negative, within range and ordered', () => {
  assert.equal(levelProblem('80', '95'), '');
  assert.match(levelProblem('', '95'), /numbers/);
  assert.match(levelProblem('-1', '5'), /negative/);
  assert.match(levelProblem('1', '20000000'), /10,000,000/);
  assert.match(levelProblem('96', '95'), /at or below/);
});
