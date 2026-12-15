import test from 'node:test';
import assert from 'node:assert/strict';
import { caseTone, filterByCase, parseTags } from '../src/lib/cases.js';

test('tags are split on commas, trimmed, de-duplicated and capped at ten', () => {
  assert.deepEqual(parseTags(' phishing, vm-1 ,,phishing '), ['phishing', 'vm-1']);
  assert.deepEqual(parseTags(''), []);
  assert.equal(parseTags('a,b,c,d,e,f,g,h,i,j,k,l').length, 10);
});

test('the case filter shows open work by default and closed work on request', () => {
  const rows = [{ id: 1, case_status: 'new' }, { id: 2, case_status: 'in_progress' }, { id: 3, case_status: 'closed' }, { id: 4 }];
  assert.deepEqual(filterByCase(rows, 'open').map((r) => r.id), [1, 2, 4]); // a row from an older server counts as new
  assert.deepEqual(filterByCase(rows, 'closed').map((r) => r.id), [3]);
  assert.equal(filterByCase(rows, 'all').length, 4);
});

test('each case state has its own colour', () => {
  assert.deepEqual(['new', 'in_progress', 'closed'].map(caseTone), ['yellow', 'cyan', 'dim']);
  assert.equal(caseTone(undefined), 'yellow');
});
