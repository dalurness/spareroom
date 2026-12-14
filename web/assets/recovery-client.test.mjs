import { test } from 'node:test';
import assert from 'node:assert/strict';
import { recoveryClient } from './recovery-client.mjs';

const origin = 'https://recover.test';
const pin = {cluster: '01'.repeat(16), gatewayOwner: '02'.repeat(16), gatewayDevice: '03'.repeat(16)};
const scope = { ...pin, account: '04'.repeat(16), flow: '05'.repeat(32), revision: '1' };
const nonce = '06'.repeat(32);
const message = Buffer.concat([
  Buffer.from('SpareRoomReadAuth\x01'),
  Buffer.from(pin.cluster + scope.account + pin.gatewayOwner + pin.gatewayDevice + scope.flow + nonce, 'hex'),
  Buffer.from('00000000000000010000000000000028', 'hex'),
]);
const payload = {scope, message: message.toString('hex'), sealed_bundle: '112233', freshness_verified: false};
const json = value => new Response(JSON.stringify(value), { headers: {'content-type': 'application/json'} });
const client = fetcher => recoveryClient(origin, pin, { pageOrigin: origin, fetcher, now: () => 20n });

test('posts only lookup and local proof to the recovery origin, then logs out', async () => {
  const key = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify']);
  const calls = [];
  const api = client(async (url, options) => {
    assert.equal(url.origin, origin);
    assert.equal(options.credentials, 'same-origin');
    assert.equal(options.redirect, 'error');
    assert.equal(options.method, 'POST');
    calls.push(url.pathname);
    if (url.pathname === '/recover/challenge') {
      assert.deepEqual(JSON.parse(options.body), {login: 'demo'});
      return json(payload);
    }
    if (url.pathname === '/recover/proof') {
      const data = JSON.parse(options.body);
      assert.deepEqual(Object.keys(data).sort(), ['nonce', 'signature']);
      assert.equal(data.nonce, nonce);
      assert(await crypto.subtle.verify('Ed25519', key.publicKey, Buffer.from(data.signature, 'hex'), message));
      return new Response(null, {status: 204});
    }
    assert.equal(options.body, undefined);
    return new Response(null, {status: 204});
  });
  const challenge = await api.begin('demo');
  assert.deepEqual([...challenge.sealedBundle], [0x11, 0x22, 0x33]);
  assert.deepEqual(challenge.bundleScope, {cluster: pin.cluster, account: scope.account, revision: 1n});
  assert.equal(challenge.freshnessVerified, false);
  await assert.rejects(challenge.finish('09'.repeat(16), key.privateKey));
  const extractable = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  await assert.rejects(challenge.finish(scope.account, extractable.privateKey));
  await challenge.finish(scope.account, key.privateKey);
  await assert.rejects(challenge.finish(scope.account, key.privateKey));
  await api.logout();
  assert.deepEqual(calls, ['/recover/challenge', '/recover/proof', '/recover/logout']);
});

test('rejects untrusted origins, scope substitution and oversized replies', async () => {
  assert.throws(() => recoveryClient(origin, pin, {pageOrigin: 'https://other.test'}));
  assert.throws(() => recoveryClient('http://recover.test', pin, {pageOrigin: 'http://recover.test'}));
  await assert.rejects(client(async () => json({...payload, scope: {...scope, cluster: '09'.repeat(16)}})).begin('demo'));
  await assert.rejects(client(async () => json({...payload, pad: 'x'.repeat(40_000)})).begin('demo'));
  await assert.rejects(client(async () => Response.redirect(origin, 307)).begin('demo'));
});

test('never submits a proof for a substituted signed message', async () => {
  const key = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify']);
  const other = Buffer.from(message);
  other[34] ^= 1;
  let calls = 0;
  const api = client(async () => {
    calls++;
    return json({...payload, message: other.toString('hex')});
  });
  const challenge = await api.begin('demo');
  await assert.rejects(challenge.finish(scope.account, key.privateKey));
  assert.equal(calls, 1);
});
