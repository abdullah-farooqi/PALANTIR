import test from 'node:test';
import assert from 'node:assert/strict';
import { caseTone, filterByCase, parseTags, pinOf } from '../src/lib/cases.js';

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

test('a pinned detection keeps what an analyst needs to recognise it later, and stays small', () => {
  const pin = pinOf('detection', { id: 7, category: 'disguised_executable', severity: 'high', confidence: 'high', mitre_technique: 'T1036',
    description: 'A program named to look like a .pdf file', src_ip: '10.0.0.5', dst_ip: '10.0.0.9', dst_port: 8090, details: { huge: 'x'.repeat(10000) } });
  assert.equal(pin.kind, 'detection');
  assert.equal(pin.label, 'disguised executable: A program named to look like a .pdf file');
  assert.deepEqual(pin.snapshot, { severity: 'high', confidence: 'high', mitre_technique: 'T1036', src_ip: '10.0.0.5', dst_ip: '10.0.0.9', dst_port: 8090 });
});

test('a pinned artifact is named by its file or address, with its hash', () => {
  const pin = pinOf('artifact', { id: 3, artifact_type: 'http_file', filename: 'invoice.pdf.exe', sha256: 'ab'.repeat(32), size_bytes: 46, metadata: { big: 1 } });
  assert.equal(pin.label, 'invoice.pdf.exe');
  assert.deepEqual(pin.snapshot, { artifact_type: 'http_file', sha256: 'ab'.repeat(32), size_bytes: 46 });
});

test('a pin label never goes over what the server accepts', () => {
  assert.equal(pinOf('detection', { category: 'x', description: 'y'.repeat(500) }).label.length, 200);
  assert.equal(pinOf('artifact', {}).label, 'artifact');
});
