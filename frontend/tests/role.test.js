// Behind the login front door one build serves every person, so the role comes from the server, not the build.
import { test } from 'node:test';
import assert from 'node:assert/strict';

const role = await import('../src/lib/role.js');
const answers = (body, ok = true) => async () => ({ ok, json: async () => body });

test('the role the server reports wins over the built one', async () => {
  await role.loadRole(answers({ role: 'admin' }));
  assert.equal(role.UI_ROLE, 'admin');
  assert.equal(role.CAN_WRITE, true);

  await role.loadRole(answers({ role: 'read' }));
  assert.equal(role.CAN_WRITE, false);

  await role.loadRole(answers({ role: 'operator' }));
  assert.equal(role.CAN_WRITE, true);
});

test('a server that cannot say keeps what was there', async () => {
  await role.loadRole(answers({ role: 'read' }));
  await role.loadRole(answers({}, false));
  await role.loadRole(async () => { throw new TypeError('down'); });
  assert.equal(role.UI_ROLE, 'read');
  assert.equal(role.CAN_WRITE, false);
});
