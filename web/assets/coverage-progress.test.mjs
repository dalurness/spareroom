import {test} from 'node:test';
import assert from 'node:assert/strict';
import {addPage} from './coverage-progress.mjs';

const page = (n, lost, view = 'signed-view') => ({
  view, total: 18, objects: Array(n).fill({}),
  zone_loss: [{members: ['bob','carol'],
    counts: {none: lost, one: n - lost, two_or_more: 0, newly_unverified: lost}}],
});

test('combines sequential counts for the same zone membership only', () => {
  const first = addPage(null, 0, page(16, 1));
  const final = addPage(first, 16, page(2, 2));
  assert.equal(final.checked, 18);
  assert.deepEqual(final.rows[0].counts, {none: 3, one: 15, two_or_more: 0, newly_unverified: 3});
  assert.equal(first.rows[0].counts.none, 1);
});

test('resumes after a shortened page without counting the interrupted object', () => {
  const shorter = addPage(null, 0, page(4, 0));
  const complete = addPage(shorter, 4, page(14, 2));
  assert.equal(complete.checked, 18);
  assert.equal(complete.rows[0].counts.newly_unverified, 2);
});

test('rejects duplicates, jumps, changed views, changed totals and inconsistent counts', () => {
  const first = addPage(null, 0, page(16, 0));
  assert.throws(() => addPage(null, 16, page(2, 0)));
  assert.throws(() => addPage(first, 0, page(16, 0)));
  assert.throws(() => addPage(first, 17, page(1, 0)));
  assert.throws(() => addPage(first, 16, page(2, 0, 'other-view')));
  assert.throws(() => addPage(first, 16, {...page(2, 0), total: 19}));
  const changed = page(2, 0);
  changed.zone_loss[0].members = ['carol'];
  assert.throws(() => addPage(first, 16, changed));
  assert.throws(() => addPage(first, 16, page(2, 3)));
});
