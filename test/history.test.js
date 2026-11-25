// Tests for "since last audit" (history.js), on fake data. Run: node --test

const test = require('node:test');
const assert = require('node:assert/strict');
const H = require('../history');

const RG = 'rg-test';
const envs = [{ key: 'dev', rg: RG }];
const id = (name) => `/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/${RG}/providers/Microsoft.Network/networkSecurityGroups/${name}`;
const bad = (name) => ({ id: id(name), name, bad: true, detail: '' });
const check = (cid, status, items = [], raw) => ({ id: cid, results: { dev: { status, answer: '', items } }, ...(raw ? { raw: { dev: raw } } : {}) });
const snap = (at, ...checks) => H.snapshot(checks, envs, at);
const changesOf = (before, after) => H.changes([before], after)[RG].list;

test('fail -> pass is fixed, pass -> fail is new', () => {
  const kinds = changesOf(snap('t1', check('a', 'fail', [bad('n1')]), check('b', 'pass')),
    snap('t2', check('a', 'pass'), check('b', 'fail', [bad('n2')]))).map((c) => c.id + ':' + c.kind).sort();
  assert.deepEqual(kinds, ['a:fixed', 'b:new']);
});

test('still failing: a newly flagged resource is worse, one fewer is better, same set is no change', () => {
  const before = snap('t1', check('a', 'fail', [bad('n1')]), check('b', 'fail', [bad('n1'), bad('n2')]), check('c', 'fail', [bad('n1')]));
  const after = snap('t2', check('a', 'fail', [bad('n1'), bad('n3')]), check('b', 'fail', [bad('n1')]), check('c', 'fail', [bad('n1')]));
  const list = changesOf(before, after);
  assert.deepEqual(list.map((c) => c.id + ':' + c.kind).sort(), ['a:worse', 'b:better']);
  assert.equal(list.find((c) => c.id === 'a').added.length, 1);
});

test('a risk acceptance is not a fix: the snapshot keeps Azure\'s own status', () => {
  const failing = { status: 'fail', answer: '', items: [bad('n1')] };
  const s = snap('t2', check('a', 'accepted', [bad('n1')], failing));
  assert.equal(s.rgs[RG].a.s, 'fail');
  assert.deepEqual(changesOf(snap('t1', check('a', 'fail', [bad('n1')])), s), []);
});

test('errors and loading cells never count as a change', () => {
  const before = snap('t1', check('a', 'fail', [bad('n1')]));
  assert.deepEqual(changesOf(before, snap('t2', check('a', 'error'))), []);
  assert.deepEqual(changesOf(before, snap('t2', check('a', 'loading'))), []);
});

test('a check added since the last run is not a new finding', () => {
  assert.deepEqual(changesOf(snap('t1', check('a', 'pass')), snap('t2', check('a', 'pass'), check('new-check', 'fail', [bad('n1')]))), []);
});

test('first run of a resource group has nothing to compare with', () => {
  const r = H.changes([], snap('t1', check('a', 'fail', [bad('n1')])))[RG];
  assert.equal(r.since, null);
  assert.equal(r.list, null);
});

test('compares with the latest earlier snapshot, not a later one or itself', () => {
  const h = [snap('t1', check('a', 'fail', [bad('n1')])), snap('t2', check('a', 'pass')), snap('t3', check('a', 'fail', [bad('n1')]))];
  const r = H.changes(h, h[1])[RG];
  assert.equal(r.since, 't1');
  assert.deepEqual(r.list.map((c) => c.kind), ['fixed']);
});

test('same fetch time merges groups instead of adding a duplicate; history is capped', () => {
  const a = { at: 't1', rgs: { x: {} } }, b = { at: 't1', rgs: { y: {} } };
  const h = H.add(H.add([], a), b);
  assert.equal(h.length, 1);
  assert.deepEqual(Object.keys(h[0].rgs).sort(), ['x', 'y']);
  let many = [];
  for (let i = 0; i < H.MAX + 5; i++) many = H.add(many, { at: 't' + String(i).padStart(3, '0'), rgs: {} });
  assert.equal(many.length, H.MAX);
  assert.equal(many[0].at, 't005');
});

test('trend counts fails per snapshot that has the group', () => {
  const h = [snap('t1', check('a', 'fail', [bad('n1')]), check('b', 'fail', [bad('n2')])), { at: 't2', rgs: { other: {} } }, snap('t3', check('a', 'pass'), check('b', 'fail', [bad('n2')]))];
  assert.deepEqual(H.trend(h, RG).map((p) => p.fails), [2, 1]);
});
