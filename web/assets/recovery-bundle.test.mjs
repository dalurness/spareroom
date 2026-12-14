import assert from 'node:assert/strict';
import { test } from 'node:test';
import { argon2Sync, createDecipheriv, createPrivateKey, createPublicKey } from 'node:crypto';
import { provisionBundle, unlockBundle } from './recovery-bundle.mjs';

const scope = {cluster: '01'.repeat(16), account: '02'.repeat(16), revision: 19n};
const passphrase = 'synthetic fixture passphrase — local only';

test('independent Argon2id and AEAD verify the browser frame and private key encodings', async () => {
  const result = await provisionBundle(scope, passphrase);
  const frame = Buffer.from(result.sealedBundle);
  assert.deepEqual(frame.subarray(0, 5), Buffer.from([0x53, 0x52, 0x42, 0x4b, 1]));
  assert.equal(frame.subarray(5, 37).toString('hex'), scope.cluster + scope.account);
  assert.equal(frame.readBigUInt64BE(37), scope.revision);
  const key = argon2Sync('argon2id', {
    message: Buffer.from(passphrase, 'utf8'), nonce: frame.subarray(45, 61),
    parallelism: 4, tagLength: 32, memory: 65_536, passes: 3,
  });
  const decipher = createDecipheriv('aes-256-gcm', key, frame.subarray(61, 73));
  decipher.setAAD(frame.subarray(0, 73));
  decipher.setAuthTag(frame.subarray(-16));
  const plaintext = Buffer.concat([decipher.update(frame.subarray(73, -16)), decipher.final()]);
  const signingLength = plaintext.readUInt16BE(0);
  const wrappingLength = plaintext.readUInt16BE(2);
  assert.equal(plaintext.length, 4 + signingLength + wrappingLength);
  const asPublic = der => createPublicKey(createPrivateKey({key: der, format: 'der', type: 'pkcs8'}))
    .export({format: 'der', type: 'spki'}).subarray(-32);
  assert.deepEqual(asPublic(plaintext.subarray(4, 4 + signingLength)), Buffer.from(result.signingPublic));
  assert.deepEqual(asPublic(plaintext.subarray(4 + signingLength)), Buffer.from(result.wrappingPublic));
});

test('unlocks non-extractable signing and wrapping identities only for the original scope', async () => {
  const {sealedBundle, signingPublic, wrappingPublic} = await provisionBundle(scope, passphrase);
  const result = await unlockBundle(sealedBundle, scope, passphrase);
  assert.equal(result.account, scope.account);
  assert.equal(result.signingKey.extractable, false);
  assert.equal(result.wrappingKey.extractable, false);
  const verifier = await crypto.subtle.importKey('raw', signingPublic, 'Ed25519', false, ['verify']);
  const message = new Uint8Array([1, 2, 3]);
  const proof = await crypto.subtle.sign('Ed25519', result.signingKey, message);
  assert(await crypto.subtle.verify('Ed25519', verifier, proof, message));
  const peer = await crypto.subtle.generateKey('X25519', true, ['deriveBits']);
  const publicKey = await crypto.subtle.importKey('raw', wrappingPublic, 'X25519', false, []);
  assert.deepEqual(
    await crypto.subtle.deriveBits({name: 'X25519', public: peer.publicKey}, result.wrappingKey, 256),
    await crypto.subtle.deriveBits({name: 'X25519', public: publicKey}, peer.privateKey, 256),
  );
  await assert.rejects(unlockBundle(sealedBundle, {...scope, revision: 20n}, passphrase));
  await assert.rejects(unlockBundle(sealedBundle, {...scope, account: '03'.repeat(16)}, passphrase));
  await assert.rejects(unlockBundle(sealedBundle, scope, 'wrong'));
  const tampered = new Uint8Array(sealedBundle);
  tampered[tampered.length - 1] ^= 1;
  await assert.rejects(unlockBundle(tampered, scope, passphrase));
  const badVersion = new Uint8Array(sealedBundle);
  badVersion[4] = 2;
  await assert.rejects(unlockBundle(badVersion, scope, passphrase));
  await assert.rejects(unlockBundle(new Uint8Array(20_000), scope, passphrase));
});

test('fresh provisioning never reuses a salt or nonce', async () => {
  const a = await provisionBundle(scope, passphrase);
  const b = await provisionBundle(scope, passphrase);
  assert.notDeepEqual(a.sealedBundle.subarray(45, 61), b.sealedBundle.subarray(45, 61));
  assert.notDeepEqual(a.sealedBundle.subarray(61, 73), b.sealedBundle.subarray(61, 73));
  assert.notDeepEqual(a.signingPublic, b.signingPublic);
  assert.notDeepEqual(a.wrappingPublic, b.wrappingPublic);
});
