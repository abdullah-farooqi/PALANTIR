import test from 'node:test';
import assert from 'node:assert/strict';
import { uploadProblem } from '../src/lib/uploads.js';

const MB = 1024 * 1024;

test('a plain capture within the limit is accepted', () => {
  assert.equal(uploadProblem({ name: 'incident.pcap', size: 5 * MB }, 200), '');
  assert.equal(uploadProblem({ name: 'INCIDENT.PCAPNG', size: 1 }, 200), '');
});

test('each reason a file is turned away is said in plain words', () => {
  assert.match(uploadProblem({ name: 'a.pcap.gz', size: 10 }, 200), /compressed/i);
  assert.match(uploadProblem({ name: 'a.zip', size: 10 }, 200), /compressed/i);
  assert.match(uploadProblem({ name: 'notes.txt', size: 10 }, 200), /\.pcap or \.pcapng/);
  assert.match(uploadProblem({ name: 'a.pcap', size: 0 }, 200), /empty/i);
  assert.match(uploadProblem({ name: 'big.pcap', size: 201 * MB }, 200), /200 MB/);
});

test('with no limit known the server decides the size', () => {
  assert.equal(uploadProblem({ name: 'big.pcap', size: 900 * MB }, undefined), '');
});
