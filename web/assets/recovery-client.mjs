// Same-origin prototype client. The caller must show the trust warning and
// obtain consent first, then unlock the bundle locally. Keys/passphrases are
// never serialized or sent by this module.
import { signRecoveryProof } from './recovery-proof.mjs';

const MAX_BUNDLE = 16 * 1024;
const MAX_JSON = 36 * 1024;
const ROUTES = Object.freeze({
  challenge: '/recover/challenge',
  proof: '/recover/proof',
  logout: '/recover/logout',
});

function requireValid(condition) {
  if (!condition) throw new Error('Recovery request failed');
}

function decodeHex(value, size) {
  requireValid(typeof value === 'string' && value.length === size * 2 && !/[^0-9a-f]/.test(value));
  return Uint8Array.from(value.match(/../g), byte => Number.parseInt(byte, 16));
}

function encodeHex(bytes) {
  return [...bytes].map(byte => byte.toString(16).padStart(2, '0')).join('');
}

async function request(origin, route, payload, status, fetcher) {
  const res = await fetcher(new URL(route, origin), {
    method: 'POST',
    mode: 'same-origin',
    credentials: 'same-origin',
    cache: 'no-store',
    redirect: 'error',
    referrerPolicy: 'no-referrer',
    ...(payload === undefined ? {} : {
      headers: {'content-type': 'application/json'},
      body: JSON.stringify(payload),
    }),
  });
  requireValid(!res.redirected && res.status === status);
  return res;
}

async function jsonResponse(response) {
  requireValid(response.headers.get('content-type')?.split(';')[0] === 'application/json');
  const reader = response.body?.getReader();
  requireValid(reader);
  const output = new Uint8Array(MAX_JSON);
  let offset = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (!(value instanceof Uint8Array) || value.length > MAX_JSON - offset) {
        await reader.cancel();
        throw new Error('Recovery response is too large');
      }
      output.set(value, offset);
      offset += value.length;
    }
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(output.subarray(0, offset)));
  } finally {
    reader.releaseLock();
  }
}

export function recoveryClient(origin, gateway, {
  pageOrigin = globalThis.location?.origin,
  fetcher = globalThis.fetch,
  now = () => BigInt(Math.floor(Date.now() / 1000)),
} = {}) {
  requireValid(typeof origin === 'string' && pageOrigin === origin && new URL(origin).origin === origin && origin.startsWith('https://'));
  const pin = { cluster: gateway?.cluster, gatewayOwner: gateway?.gatewayOwner, gatewayDevice: gateway?.gatewayDevice };
  for (const id of Object.values(pin)) decodeHex(id, 16);

  return {
    async begin(login) {
      requireValid(typeof login === 'string' && /^[a-z][a-z0-9-]{0,31}$/.test(login) && !/[^a-z0-9-]/.test(login));
      const response = await request(origin, ROUTES.challenge, {login}, 200, fetcher);
      const data = await jsonResponse(response);
      const scope = data?.scope;
      requireValid(scope && Object.entries(pin).every(([field, value]) => scope[field] === value));
      decodeHex(scope.account, 16);
      decodeHex(scope.flow, 32);
      requireValid(typeof scope.revision === 'string' && /^[1-9][0-9]{0,19}$/.test(scope.revision) && !/[^0-9]/.test(scope.revision));
      const revision = BigInt(scope.revision);
      requireValid(revision <= 0xffffffffffffffffn);
      const message = decodeHex(data.message, 162);
      const bundleSize = data.sealed_bundle?.length / 2;
      requireValid(Number.isInteger(bundleSize) && bundleSize >= 1 && bundleSize <= MAX_BUNDLE);
      const sealedBundle = decodeHex(data.sealed_bundle, bundleSize);
      let finished = false;

      return {
        sealedBundle,
        bundleScope: Object.freeze({cluster: pin.cluster, account: scope.account, revision}),
        // This prototype has no path to prove a fresh quorum checkpoint.
        freshnessVerified: false,
        async finish(account, privateKey) {
          requireValid(!finished && scope.account === account && privateKey?.extractable === false);
          finished = true;
          const proof = await signRecoveryProof(message, {
            ...pin, account, flow: scope.flow, revision,
          }, privateKey, now());
          await request(origin, ROUTES.proof, {
            nonce: encodeHex(proof.nonce), signature: encodeHex(proof.signature),
          }, 204, fetcher);
        },
      };
    },
    async logout() {
      await request(origin, ROUTES.logout, undefined, 204, fetcher);
    },
  };
}
