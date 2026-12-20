import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import viteConfig from '../vite.config.js';

// Both UI proxies add an API token, so the backend believes the audit name they pass on. A browser must not choose it.

test('the dev proxy drops a browser-sent actor name', () => {
  process.env.PALANTIR_API_READ_TOKEN = 'r'.repeat(40);
  const { proxy } = viteConfig({ mode: 'test' }).server;
  const handlers = {};
  proxy['/api'].configure({ on: (event, fn) => { handlers[event] = fn; } });
  const headers = { 'x-palantir-actor': 'the-ceo' };
  const proxyReq = { setHeader: (k, v) => { headers[k.toLowerCase()] = v; }, removeHeader: (k) => { delete headers[k.toLowerCase()]; } };
  handlers.proxyReq(proxyReq);
  assert.equal(headers['x-palantir-actor'], undefined);
  assert.match(headers.authorization, /^Bearer /);
});

test('the packaged UI proxy drops a browser-sent actor name', () => {
  const caddy = readFileSync(new URL('../../deploy/Caddyfile.ui', import.meta.url), 'utf8');
  const [, block] = caddy.match(/reverse_proxy backend:8000 \{([\s\S]*?)\n\t*\}/);
  assert.match(block, /header_up -X-Palantir-Actor/);
});
