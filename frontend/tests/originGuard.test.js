import test from 'node:test';
import assert from 'node:assert/strict';
import { fromAnotherSite } from '../originGuard.js';

const host = 'localhost:3000';

test('the dashboard itself may use the proxy', () => {
  assert.equal(fromAnotherSite({ host }), false);  // same-origin GET, curl
  assert.equal(fromAnotherSite({ host, origin: 'http://localhost:3000', 'sec-fetch-site': 'same-origin' }), false);
  assert.equal(fromAnotherSite({ host: '127.0.0.1:3000', origin: 'http://127.0.0.1:3000' }), false);
});

test('other websites and other local apps may not', () => {
  assert.equal(fromAnotherSite({ host, origin: 'http://evil.example' }), true);
  assert.equal(fromAnotherSite({ host, origin: 'http://localhost:4280', 'sec-fetch-site': 'same-site' }), true);
  assert.equal(fromAnotherSite({ host, origin: 'null' }), true);  // sandboxed frames and files
  assert.equal(fromAnotherSite({ host, 'sec-fetch-site': 'cross-site' }), true);  // an image or link, no Origin
});
