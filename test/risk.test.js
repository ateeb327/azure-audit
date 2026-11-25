// Tests for risk acceptance rules (risk.js), on fake data. Run: node --test

const test = require('node:test');
const assert = require('node:assert/strict');
const Risk = require('../risk');

const VM = '/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-test/providers/Microsoft.Compute/virtualMachines/jump1';
const NSG = '/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-test/providers/Microsoft.Network/networkSecurityGroups/nsg1';
const item = (id, name = 'jump1') => ({ id, name, bad: true, detail: 'x' });
const fail = (...items) => ({ status: 'fail', answer: 'Something is open.', items });
const accept = (it, at, checkId = 'vm-ports') => ({ [Risk.key(checkId, it)]: { reason: 'Vendor needs it', at } });
const times = (t) => ({ times: { [VM.toLowerCase()]: t, [NSG.toLowerCase()]: t } });

test('accepted after the resource was created: cell turns accepted, keeps the original answer', () => {
  const vm = item(VM);
  const r = Risk.apply('vm-ports', fail(vm), accept(vm, '2026-06-01T00:00:00Z'), times('2025-01-01T00:00:00Z'));
  assert.equal(r.status, 'accepted');
  assert.match(r.answer, /Something is open\./);
  assert.equal(r.items[0].risk.state, 'accepted');
});

test('resource created again after the acceptance: stays fail', () => {
  const vm = item(VM);
  const r = Risk.apply('vm-ports', fail(vm), accept(vm, '2026-06-01T00:00:00Z'), times('2026-07-01T00:00:00Z'));
  assert.equal(r.status, 'fail');
  assert.equal(r.items[0].risk.state, 'recreated');
  assert.match(r.answer, /created again/);
});

test('creation times unreadable: acceptances paused, stays fail', () => {
  const vm = item(VM);
  const r = Risk.apply('vm-ports', fail(vm), accept(vm, '2026-06-01T00:00:00Z'), { error: '403' });
  assert.equal(r.status, 'fail');
  assert.match(r.answer, /paused/);
});

test('creation time missing for the resource: accepted, marked unknown', () => {
  const vm = item(VM);
  const r = Risk.apply('vm-ports', fail(vm), accept(vm, '2026-06-01T00:00:00Z'), { times: {} });
  assert.equal(r.status, 'accepted');
  assert.equal(r.items[0].risk.unknown, true);
});

test('only some flagged resources accepted: stays fail, says how many', () => {
  const a = item(VM), b = item(NSG, 'nsg1 / ssh');
  const r = Risk.apply('vm-ports', fail(a, b), accept(a, '2026-06-01T00:00:00Z'), times('2025-01-01T00:00:00Z'));
  assert.equal(r.status, 'fail');
  assert.match(r.answer, /1 of 2 risk accepted/);
});

test('acceptance is per check: the same resource failing another check is not accepted', () => {
  const vm = item(VM);
  const r = Risk.apply('vm-access', fail(vm), accept(vm, '2026-06-01T00:00:00Z', 'vm-ports'), times('2025-01-01T00:00:00Z'));
  assert.equal(r.status, 'fail');
});

test('two findings on one resource id are told apart by name', () => {
  const ssh = item(NSG, 'nsg1 / ssh'), rdp = item(NSG, 'nsg1 / rdp');
  const r = Risk.apply('nsg-rules', fail(ssh, rdp), accept(ssh, '2026-06-01T00:00:00Z', 'nsg-rules'), times('2025-01-01T00:00:00Z'));
  assert.equal(r.status, 'fail');
});

test('child resource uses its own time, else its top-level parent', () => {
  const db = item(VM.replace('Compute/virtualMachines/jump1', 'Sql/servers/srv1') + '/databases/db1', 'srv1/db1');
  assert.equal(Risk.topLevel(db.id), VM.replace('Compute/virtualMachines/jump1', 'Sql/servers/srv1').toLowerCase());
  const parentOnly = { times: { [Risk.topLevel(db.id)]: '2026-07-01T00:00:00Z' } };
  assert.equal(Risk.judge({ reason: 'r', at: '2026-06-01T00:00:00Z' }, db, parentOnly).state, 'recreated');
});

test('cells that are not fail are never changed', () => {
  const vm = item(VM);
  for (const status of ['pass', 'review', 'info', 'na', 'error']) {
    const r = { status, answer: 'a', items: [vm] };
    assert.equal(Risk.apply('vm-ports', r, accept(vm, '2026-06-01T00:00:00Z'), times('2025-01-01T00:00:00Z')), r);
  }
});
