import test from 'node:test';
import assert from 'node:assert/strict';
import { createInvite, readInvite } from './invite.mjs';

const origin = 'https://cluster.example';
const cluster = 'cd'.repeat(16);
const pin = 'ab'.repeat(32);

test('a preview only clears the fragment and no secret goes into request paths', async () => {
  const {link, digest} = await createInvite(origin, pin, cluster);
  assert.equal(link.split('#')[0], origin + '/join');
  const changes = [];
  const invite = readInvite(new URL(link), (...args) => changes.push(args));
  assert.deepEqual(changes, [[null, '', '/join']]);
  assert.equal(invite.digest, undefined);
  assert.equal(invite.pin, pin);
  assert.equal(digest.length, 64);
  assert.notEqual((await createInvite(origin, pin, cluster)).digest, digest);
});


test('malformed links and HTTP are refused', async () => {
  await assert.rejects(createInvite('http://example.org', pin, cluster));
  const {link} = await createInvite(origin, pin, cluster);
  for (const bad of [link + '.extra', link.slice(0, -1), link.replace('v1.', 'v2.'), link.replace('https:', 'http:')]) {
    let cleared = false;
    assert.throws(() => readInvite(new URL(bad), () => {cleared = true;}));
    assert.ok(cleared);
  }
});

test('only explicit confirmation with a valid gateway proof submits a signed claim', async () => {
  const pair = () => crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify']);
  const gateway = await pair();
  const account = await pair();
  const gatewayPin = Buffer.from(await crypto.subtle.exportKey('raw', gateway.publicKey)).toString('hex');
  const {link, digest} = await createInvite(origin, gatewayPin, cluster);
  const invite = readInvite(new URL(link), () => {});
  const nonce = '01'.repeat(32);
  const signature = Buffer.from(await crypto.subtle.sign('Ed25519', gateway.privateKey,
    Buffer.from('SpareRoomJoinChallenge1.' + cluster + '.' + nonce))).toString('hex');
  const requests = [];
  const post = (...args) => requests.push(args);
  await assert.rejects(invite.confirm('friend', account, {nonce: pin, signature}, post));
  await assert.rejects(invite.confirm('bad.login', account, {nonce, signature}, post));
  assert.equal(requests.length, 0);
  await invite.confirm('friend', account, {nonce, signature}, post);
  const [[path, options]] = requests;
  assert.equal(path, '/join/claim');
  assert.equal(options.redirect, 'error');
  assert.equal(options.method, 'POST');
  const body = JSON.parse(options.body);
  assert.equal(body.secret, link.split('.').at(-1));
  const message = ['SpareRoomJoinClaim1', cluster, gatewayPin, nonce, digest, 'friend', body.key].join('.');
  assert.ok(await crypto.subtle.verify('Ed25519', account.publicKey, Buffer.from(body.signature,'hex'), Buffer.from(message)));
});
