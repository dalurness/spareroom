import assert from 'node:assert/strict';
import {test} from 'node:test';
import {signRecoveryProof} from './recovery-proof.mjs';

const expected = {
  cluster: '03'.repeat(16),
  account: '04'.repeat(16),
  gatewayOwner: '01'.repeat(16),
  gatewayDevice: '02'.repeat(16),
  flow: '05'.repeat(32),
  revision: 7n,
};

function fixture(expiry = 100n) {
  const out = new Uint8Array(162);
  out.set(new TextEncoder().encode('SpareRoomReadAuth\x01'));
  for (const [from, to, byte] of [
    [18, 34, 3], [34, 50, 4], [50, 66, 1], [66, 82, 2], [82, 114, 5], [114, 146, 6],
  ]) out.fill(byte, from, to);
  const view = new DataView(out.buffer);
  view.setBigUint64(146, 7n);
  view.setBigUint64(154, expiry);
  return out;
}

const pair = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify']);

test('signs only the validated challenge bytes and returns no private material', async () => {
  const bytes = fixture();
  const proof = await signRecoveryProof(bytes, expected, pair.privateKey, 41n);
  assert.deepEqual(Object.keys(proof).sort(), ['nonce', 'signature']);
  assert.deepEqual(proof.nonce, new Uint8Array(32).fill(6));
  assert.ok(await crypto.subtle.verify('Ed25519', pair.publicKey, proof.signature, bytes));
  bytes[115] ^= 1;
  assert.equal(await crypto.subtle.verify('Ed25519', pair.publicKey, proof.signature, bytes), false);
});

test('rejects cross-account, cross-gateway, wrong flow and other protocol versions', async () => {
  for (const offset of [0, 17, 18, 34, 50, 66, 82, 146]) {
    const bytes = fixture();
    bytes[offset] ^= 1;
    await assert.rejects(signRecoveryProof(bytes, expected, pair.privateKey, 41n), /Invalid recovery challenge/);
  }
});

test('rejects wrong lengths, expired or far-future challenges, or a public key', async () => {
  for (const bytes of [fixture().slice(1), fixture(40n), fixture(101n)]) {
    await assert.rejects(signRecoveryProof(bytes, expected, pair.privateKey, 40n), /Invalid recovery challenge/);
  }
  await assert.rejects(signRecoveryProof(fixture(), expected, pair.publicKey, 40n), /Invalid recovery challenge/);
  assert.equal((await signRecoveryProof(fixture(), expected, pair.privateKey, 40n)).signature.length, 64);
});
