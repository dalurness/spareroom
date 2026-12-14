// Prototype, not a reviewed production format. Bundle operations belong in a
// dedicated browser worker; neither passphrase nor private keys go to a server.
import { argon2id } from 'hash-wasm';

const MAGIC = Uint8Array.of(0x53, 0x52, 0x42, 0x4b, 1); // SRBK, version 1
const HEADER = 73;
const SALT = 45;
const NONCE = 61;
const TAG = 16;
const MAX_PKCS8 = 256;
const MAX_PAYLOAD = 4 + MAX_PKCS8 * 2;
const MAX_FRAME = HEADER + MAX_PAYLOAD + TAG;
const PROFILE = Object.freeze({memorySize: 65_536, iterations: 3, parallelism: 4, hashLength: 32});

function check(condition) {
  if (!condition) throw new Error('Invalid recovery bundle');
}

function idBytes(value) {
  check(typeof value === 'string' && value.length === 32 && !/[^0-9a-f]/.test(value));
  const id = Uint8Array.from(value.match(/../g), byte => Number.parseInt(byte, 16));
  check(id.some(byte => byte !== 0));
  return id;
}

function scopeBytes(scope) {
  const bytes = new Uint8Array(40);
  bytes.set(idBytes(scope.cluster), 0);
  bytes.set(idBytes(scope.account), 16);
  check(typeof scope.revision === 'bigint' && scope.revision > 0n && scope.revision <= 0xffffffffffffffffn);
  new DataView(bytes.buffer).setBigUint64(32, scope.revision);
  return bytes;
}

async function derive(passphrase, salt, usage) {
  check(typeof passphrase === 'string' && passphrase.length >= 1 && passphrase.length <= 1024 && passphrase.isWellFormed());
  const password = new TextEncoder().encode(passphrase);
  let derived;
  try {
    derived = await argon2id({password, salt, ...PROFILE, outputType: 'binary'});
    return await crypto.subtle.importKey('raw', derived, 'AES-GCM', false, [usage]);
  } finally {
    password.fill(0);
    derived?.fill(0);
  }
}

function cipher(header) {
  return {name: 'AES-GCM', iv: header.subarray(NONCE), additionalData: header, tagLength: 128};
}

function encodeKeys(signing, wrapping) {
  check(signing.length > 0 && signing.length <= MAX_PKCS8 && wrapping.length > 0 && wrapping.length <= MAX_PKCS8);
  const payload = new Uint8Array(4 + signing.length + wrapping.length);
  const view = new DataView(payload.buffer);
  view.setUint16(0, signing.length);
  view.setUint16(2, wrapping.length);
  payload.set(signing, 4);
  payload.set(wrapping, 4 + signing.length);
  return payload;
}

function decodeKeys(payload) {
  check(payload.length >= 6 && payload.length <= MAX_PAYLOAD);
  const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
  const signing = view.getUint16(0);
  const wrapping = view.getUint16(2);
  check(signing > 0 && signing <= MAX_PKCS8 && wrapping > 0 && wrapping <= MAX_PKCS8 && payload.length === 4 + signing + wrapping);
  return [payload.subarray(4, 4 + signing), payload.subarray(4 + signing)];
}

/** Creates separate Ed25519 and X25519 identities for initial enrollment.
 * Only the sealed bundle and public keys leave the provisioning worker.
 */
export async function provisionBundle(scope, passphrase) {
  const header = new Uint8Array(HEADER);
  header.set(MAGIC);
  header.set(scopeBytes(scope), MAGIC.length);
  crypto.getRandomValues(header.subarray(SALT));
  const key = await derive(passphrase, header.subarray(SALT, NONCE), 'encrypt');
  const signing = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const wrapping = await crypto.subtle.generateKey('X25519', true, ['deriveBits']);
  let signingBytes, wrappingBytes, payload;
  try {
    signingBytes = new Uint8Array(await crypto.subtle.exportKey('pkcs8', signing.privateKey));
    wrappingBytes = new Uint8Array(await crypto.subtle.exportKey('pkcs8', wrapping.privateKey));
    payload = encodeKeys(signingBytes, wrappingBytes);
    const encrypted = new Uint8Array(await crypto.subtle.encrypt(cipher(header), key, payload));
    const sealedBundle = new Uint8Array(HEADER + encrypted.length);
    sealedBundle.set(header);
    sealedBundle.set(encrypted, HEADER);
    return {
      sealedBundle,
      signingPublic: new Uint8Array(await crypto.subtle.exportKey('raw', signing.publicKey)),
      wrappingPublic: new Uint8Array(await crypto.subtle.exportKey('raw', wrapping.publicKey)),
    };
  } finally {
    signingBytes?.fill(0);
    wrappingBytes?.fill(0);
    payload?.fill(0);
  }
}

/** Opens the exact cluster/account/revision that the caller expects. */
export async function unlockBundle(sealedBundle, scope, passphrase) {
  check(sealedBundle instanceof Uint8Array && sealedBundle.length >= HEADER + TAG + 6 && sealedBundle.length <= MAX_FRAME);
  const frame = new Uint8Array(sealedBundle);
  const header = frame.subarray(0, HEADER);
  const expected = {cluster: scope.cluster, account: scope.account, revision: scope.revision};
  check(MAGIC.every((byte, i) => byte === header[i]));
  check(scopeBytes(expected).every((byte, i) => byte === header[MAGIC.length + i]));
  let plain;
  try {
    const key = await derive(passphrase, header.subarray(SALT, NONCE), 'decrypt');
    plain = new Uint8Array(await crypto.subtle.decrypt(cipher(header), key, frame.subarray(HEADER)));
    const [signing, wrapping] = decodeKeys(plain);
    return {
      account: expected.account,
      signingKey: await crypto.subtle.importKey('pkcs8', signing, 'Ed25519', false, ['sign']),
      wrappingKey: await crypto.subtle.importKey('pkcs8', wrapping, 'X25519', false, ['deriveBits']),
    };
  } catch {
    throw new Error('Recovery bundle could not be unlocked');
  } finally {
    plain?.fill(0);
  }
}
