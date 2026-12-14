import assert from 'node:assert/strict';
import test from 'node:test';
import {verifyHead} from './head.mjs';

const scope = {cluster: '01'.repeat(16), owner: '02'.repeat(16), source: '03'.repeat(16)};
const root = {id: '04'.repeat(32), kind: 2, bytes: 256};
const chunk = {id: '05'.repeat(32), kind: 1, bytes: 1000};
const deps = [chunk, root, root];
// Shared with protocol/src/head.rs (public test vector only).
const key = 'dde0885a7a5cb42a8c74451cc94b57cd53e24c2ae59919e36a4a496769dadc16';
const fixture = Buffer.from('5370617265526f6f6d536e704865616401010101010101010101010101010101010202020202020202020202020202020203030303030303030303030303030303000000000000000100000000000000000000000000000000000000000000000000000000000000000404040404040404040404040404040404040404040404040404040404040404b6d19f7c26110d338e802c2302b7c51ec34555fad6d280c2f67ffe7df1535cf23d1b12bb48249725d89b52b2bbc9651d3361958a4d4d2cd2ac66eb802bfb29a2c96f4c1399e58ca42e3e4d786247f1940184bdf14ce7976845b90d7c5b417f04', 'hex');

test('shared Rust fixture authenticates a sorted and deduplicated inventory', async () => {
  const tip = await verifyHead(scope, key, fixture, deps);
  assert.equal(tip.sequence, 1n);
  assert.equal(tip.id, '96fd5ced9a16c0cd427ad48f3e714a0eedc7b01eeb433c01e16b81ed79d8e1e9');
  assert.equal(tip.root, root.id);
  assert.deepEqual(await verifyHead(scope, key, fixture, [root, chunk], tip), tip);
});

test('reject tampering, alternate contexts, missing inventory and ambiguity', async () => {
  for (const field of ['cluster', 'owner', 'source']) {
    await assert.rejects(verifyHead({...scope, [field]: '09'.repeat(16)}, key, fixture, deps), /scope/);
  }
  for (const offset of [0, 16, 65, 73, 105, 137, 169, 232]) {
    const changed = Buffer.from(fixture);
    changed[offset] ^= 1;
    await assert.rejects(verifyHead(scope, key, changed, deps));
  }
  await assert.rejects(verifyHead(scope, key, fixture.subarray(1), deps));
  for (const modified of [[root], [chunk], [...deps, {...chunk, bytes: 1}], [{...root, kind: 1}, chunk],
    [root, {...chunk, bytes: -1}], [root, {...chunk, bytes: 2n ** 64n}], [root, {...chunk, kind: 99}]]) {
    await assert.rejects(verifyHead(scope, key, fixture, modified));
  }
});

test('verify a contiguous chain and reject rollback, fork, wrong predecessor and gaps', async () => {
  const pair = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify']);
  const device = Buffer.from(await crypto.subtle.exportKey('raw', pair.publicKey)).toString('hex');
  async function sign(sequence, parent = '00'.repeat(32)) {
    const body = Buffer.from(fixture.subarray(0, 169));
    body.writeBigUInt64BE(sequence, 65);
    body.write(parent, 73, 'hex');
    const signature = await crypto.subtle.sign('Ed25519', pair.privateKey, body);
    return Buffer.concat([body, new Uint8Array(signature)]);
  }
  const verify = (data, tip) => verifyHead(scope, device, data, deps, tip);
  const first = await sign(1n);
  const initial = await verify(first);
  const second = await sign(2n, initial.id);
  const latest = await verify(second, initial);
  assert.deepEqual(await verify(second, latest), latest);
  await assert.rejects(verify(first, latest));
  await assert.rejects(verify(second));
  await assert.rejects(verify(await sign(2n, '77'.repeat(32)), latest));
  await assert.rejects(verify(await sign(2n, '77'.repeat(32)), initial));
  await assert.rejects(verify(await sign(3n, initial.id), initial));
  await assert.rejects(verify(second, {...initial, owner: '77'.repeat(16)}));
  await assert.rejects(verify(await sign(1n, initial.id)));
  await assert.rejects(verify(await sign(0n)));
  await assert.rejects(verify(fixture));
});
