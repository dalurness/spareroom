import test from 'node:test';
import assert from 'node:assert/strict';
import {createAccount, unlock, rotateAccount} from './account.mjs';

test('the account bundle unlocks only in the intended scope with the correct passphrase', async () => {
  const scope = 'a'.repeat(64);
  const record = await createAccount(scope, 'disposable test phrase');
  assert.deepEqual(Object.keys(record).sort(), ['bundle', 'publicKey', 'wrappingKey']);
  const keys = await unlock(scope, 'disposable test phrase', record.bundle);
  assert.equal(keys.signing.extractable, false);
  assert.equal(keys.wrapping.extractable, false);
  await assert.rejects(unlock(scope, 'wrong', record.bundle));
  await assert.rejects(unlock('b'.repeat(64), 'disposable test phrase', record.bundle));
});

test('rotation replaces the login key and preserves the file decryption key',async()=>{
  const scope='b'.repeat(64);
  const record=await createAccount(scope,'original test passphrase');
  const change=await rotateAccount(scope,'original test passphrase','new disposable test passphrase',record.bundle,2);
  assert.notEqual(change.publicKey,record.publicKey);
  await assert.rejects(unlock(scope,'original test passphrase',change.bundle));
  const next=await unlock(scope,'new disposable test passphrase',change.bundle);
  const probe=await crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-256'},false,['deriveBits']);
  const original=await unlock(scope,'original test passphrase',record.bundle);
  const derive=key=>crypto.subtle.deriveBits({name:'ECDH',public:probe.publicKey},key,256);
  assert.deepEqual(await derive(original.wrapping),await derive(next.wrapping));
});

test('compromise rotation replaces the wrapping key and keeps old snapshots readable across later password changes', async () => {
  const scope = 'c'.repeat(64);
  const record = await createAccount(scope, 'first disposable password');
  const prior = await unlock(scope, 'first disposable password', record.bundle);
  const migrated = await rotateAccount(scope, 'first disposable password', 'second disposable password', record.bundle, 2, true);
  assert.notEqual(migrated.wrappingKey, record.wrappingKey);
  const renewed = await rotateAccount(scope, 'second disposable password', 'third disposable password', migrated.bundle, 3);
  const current = await unlock(scope, 'third disposable password', renewed.bundle);
  const probe = await crypto.subtle.generateKey({name:'ECDH', namedCurve:'P-256'}, false, ['deriveBits']);
  const derive = key => crypto.subtle.deriveBits({name:'ECDH', public:probe.publicKey}, key, 256);
  assert.notDeepEqual(await derive(current.wrapping), await derive(prior.wrapping));
  assert.deepEqual(await derive(current.previousWrapping[0]), await derive(prior.wrapping));
  await assert.rejects(unlock(scope, 'first disposable password', migrated.bundle));
});
