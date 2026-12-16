import * as wasm from './vendor/argon2.js';
const argon2id = globalThis.hashwasm?.argon2id ?? wasm.default.argon2id;
const {subtle} = crypto;
const p256 = {name: 'ECDH', namedCurve: 'P-256'};
const encode = s => new TextEncoder().encode(s);
export const hex = a => Array.from(new Uint8Array(a), n => n.toString(16).padStart(2, '0')).join('');
export function bytes(s) {
  if (typeof s !== 'string' || !/^(?:[0-9a-f]{2})+$/.test(s)) throw Error('Invalid encoding');
  return Uint8Array.from(s.match(/../g), b => parseInt(b, 16));
}

async function passwordKey(password, salt) {
  const raw = await argon2id({password: encode(password), salt, parallelism: 1,
    iterations: 3, memorySize: 65536, hashLength: 32, outputType: 'binary'});
  try { return await subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']); }
  finally { raw.fill(0); }
}

function cipher(scope, iv) {
  return {name: 'AES-GCM', iv, additionalData: encode('SpareRoomAccount1:' + scope)};
}

export async function createAccount(scope, password) {
  if (password.length < 16) throw Error('Use at least 16 characters');
  const signer = await subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const wrapper = await subtle.generateKey(p256, true, ['deriveBits']);
  return {
    ...await sealKeys(scope,password,signer,hex(await subtle.exportKey('pkcs8',wrapper.privateKey))),
    wrappingKey: hex(await subtle.exportKey('raw',wrapper.publicKey)),
  };
}

async function sealKeys(scope,password,signer,wrapping) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await passwordKey(password, salt);
  const raw = encode(JSON.stringify([
    hex(await subtle.exportKey('pkcs8', signer.privateKey)),
    wrapping,
  ]));
  const sealed = await subtle.encrypt(cipher(scope, iv), key, raw);
  raw.fill(0);
  return {
    publicKey: hex(await subtle.exportKey('raw', signer.publicKey)),
    bundle: '01' + hex(salt) + hex(iv) + hex(sealed),
  };
}

async function openKeys(scope, password, bundle) {
  const data = bytes(bundle);
  if (data[0] !== 1 || data.length < 46 || data.length > 16384) throw Error('Invalid account');
  const key = await passwordKey(password, data.slice(1, 17));
  const raw = await subtle.decrypt(cipher(scope, data.slice(17, 29)), key, data.slice(29));
  const [a, b] = JSON.parse(new TextDecoder().decode(raw));
  new Uint8Array(raw).fill(0);
  return [a,b];
}

// Keep the wrapping key for old snapshots. A retired login key must not
// authenticate to a gateway that has learned the new revision.
export async function rotateAccount(scope,current,password,bundle,revision,replaceWrapping=false) {
  if(password.length<16 || current===password || !Number.isSafeInteger(revision) || revision<2) throw Error('Invalid change');
  const [a,b]=await openKeys(scope,current,bundle);
  const old=await subtle.importKey('pkcs8', bytes(a), 'Ed25519', false, ['sign']);
  const signer=await subtle.generateKey('Ed25519',true,['sign','verify']);
  let wrapping = b;
  let publicWrapping;
  if (replaceWrapping) {
    const retained = Array.isArray(b) ? b : [b];
    if (retained.length >= 16) throw Error('Recovery key history is full');
    const fresh = await subtle.generateKey(p256, true, ['deriveBits']);
    wrapping = [hex(await subtle.exportKey('pkcs8',fresh.privateKey)), ...retained];
    publicWrapping = hex(await subtle.exportKey('raw',fresh.publicKey));
  }
  const next=await sealKeys(scope,password,signer,wrapping);
  if (publicWrapping) next.wrappingKey = publicWrapping;
  const prefix = publicWrapping ? 'SpareRoomRekey1:' : 'SpareRoomRotate1:';
  const message=encode(prefix+scope+':'+revision+':'+next.publicKey+':'+next.bundle+(publicWrapping ? ':'+publicWrapping : ''));
  return {...next,revision,proof:hex(await subtle.sign('Ed25519',old,message))};
}

export async function unlock(scope, password, bundle) {
  const [a,b]=await openKeys(scope,password,bundle);
  const keys = Array.isArray(b) ? b : [b];
  if (keys.length < 1 || keys.length > 16) throw Error('Invalid wrapping key history');
  const [wrapping, ...previousWrapping] = await Promise.all(keys.map(key =>
    subtle.importKey('pkcs8', bytes(key), p256, false, ['deriveBits'])));
  return {
    signing: await subtle.importKey('pkcs8', bytes(a), 'Ed25519', false, ['sign']),
    wrapping, previousWrapping,
  };
}

export async function unwrapRoot(privateKey, headId, wrapped) {
  const data = bytes(wrapped);
  if (data[0] !== 1 || data.length !== 126) throw Error('Invalid root key');
  const peer = await subtle.importKey('raw', data.slice(1, 66), p256, false, []);
  const secret = await subtle.deriveBits({name: 'ECDH', public: peer}, privateKey, 256);
  const material = await subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey']);
  const key = await subtle.deriveKey({name: 'HKDF', hash: 'SHA-256', salt: bytes(headId),
    info: encode('SpareRoomRoot1')}, material, {name: 'AES-GCM', length: 256}, false, ['decrypt']);
  return hex(await subtle.decrypt({name: 'AES-GCM', iv: data.slice(66, 78),
    additionalData: bytes(headId)}, key, data.slice(78)));
}
