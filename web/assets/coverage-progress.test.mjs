import {test} from 'node:test';
import assert from 'node:assert/strict';
import {addPage, baselineText, replicaFloor} from './coverage-progress.mjs';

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

const digest = i => i.toString(16).padStart(64, '0');
function protectedPage(offset, size) {
  return {...page(size, 0), objects: Array.from({length: size}, (_, i) => ({id:digest(i+offset), zones:2}))};
}

test('formats a complete verified baseline as plain lowercase IDs', () => {
  const first = addPage(null, 0, protectedPage(0,16));
  assert.equal(baselineText(first), null);
  const last = addPage(first, 16, protectedPage(16,2));
  assert.equal(baselineText(last), Array.from({length:18}, (_, i) => digest(i)).join('\n') + '\n');
  assert.equal(baselineText(first), null);
});

test('blocks baseline export for weak, duplicate, invalid or oversized observations', () => {
  for (const update of [{zones:1}, {id:digest(4)}, {id:'malformed'}, {id:digest(8)+'\n'}]) {
    const first = protectedPage(0,16);
    Object.assign(first.objects[8], update);
    const last = addPage(addPage(null, 0, first), 16, protectedPage(16,2));
    assert.equal(baselineText(last), null);
  }
  const across = addPage(addPage(null, 0, protectedPage(0,16)), 16, protectedPage(15,2));
  assert.equal(baselineText(across), null);
  const oversized = addPage(null, 0, {...protectedPage(0,16), total:4097});
  assert.equal(oversized.baseline, null);
});

test('the least replicated signed dependency decides the protection sample', () => {
  const object = (...zoneIds) => ({zones:zoneIds.length, zoneIds});
  const inventory = new Map([['chunk',object('A','B','C')], ['metadata',object('B','C')]]);
  assert.equal(replicaFloor(inventory, 0), 2);
  inventory.set('metadata',object('B'));
  assert.equal(replicaFloor(inventory, 0), 1);
  inventory.set('metadata',object());
  assert.equal(replicaFloor(inventory, 0), 0);
  inventory.set('metadata',object('A','A'));
  assert.equal(replicaFloor(inventory, 0), null);
  inventory.set('metadata',object('A','B'));
  assert.equal(replicaFloor(inventory, 1), null);
  assert.equal(replicaFloor(new Map(), 0), null);
});
