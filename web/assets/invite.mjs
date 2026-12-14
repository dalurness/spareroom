const hex = bytes => Array.from(new Uint8Array(bytes), b => b.toString(16).padStart(2, '0')).join('');
const text = value => new TextEncoder().encode(value);

function bytes(value, length) {
  if (typeof value !== 'string' || value.length !== length * 2 || /[^0-9a-f]/.test(value)) {
    throw new Error('Invalid invitation data');
  }
  return Uint8Array.from(value.match(/../g), b => parseInt(b, 16));
}

async function digest(secret) {
  return hex(await crypto.subtle.digest('SHA-256', bytes(secret, 32)));
}

// Send only the digest to the authenticated issuance endpoint.
export async function createInvite(origin, pin, cluster) {
  const url = new URL('/join', origin);
  if (url.protocol !== 'https:' || url.origin !== origin) throw new Error('Expected HTTPS origin');
  bytes(pin, 32);
  bytes(cluster, 16);
  const secret = hex(crypto.getRandomValues(new Uint8Array(32)));
  url.hash = ['v1', cluster, pin, secret].join('.');
  return { link: url.href, digest: await digest(secret) };
}

// Call immediately on entry. Parsing never initiates network activity.
export function readInvite(url, replaceState) {
  const fragment = url.hash.slice(1);
  replaceState(null, '', '/join');
  const [version, cluster, pin, secret, ...extra] = fragment.split('.');
  if (url.protocol !== 'https:' || url.pathname !== '/join' || url.search ||
      url.username || url.password || version !== 'v1' || extra.length) {
    throw new Error('Invalid invitation link');
  }
  bytes(cluster, 16);
  bytes(pin, 32);
  bytes(secret, 32);

  // Invoke only from the user's confirmation handler. The account key must
  // already have a recovery path. Never create a replacement key on retry.
  async function confirm(login, account, challenge, post = fetch) {
    if (typeof login !== 'string' || !/^[a-z0-9_-]{1,32}$/.test(login)) throw new Error('Invalid login');
    const gateway = await crypto.subtle.importKey('raw', bytes(pin, 32), 'Ed25519', false, ['verify']);
    const nonce = challenge.nonce;
    bytes(nonce, 32);
    const valid = await crypto.subtle.verify('Ed25519', gateway, bytes(challenge.signature, 64),
      text(['SpareRoomJoinChallenge1', cluster, nonce].join('.')));
    if (!valid) throw new Error('Unverified enrollment gateway');
    const key = hex(await crypto.subtle.exportKey('raw', account.publicKey));
    bytes(key, 32);
    const message = ['SpareRoomJoinClaim1', cluster, pin, nonce, await digest(secret), login, key].join('.');
    const signature = hex(await crypto.subtle.sign('Ed25519', account.privateKey, text(message)));
    return post('/join/claim', {
      method: 'POST', mode: 'same-origin', redirect: 'error', credentials: 'omit',
      cache: 'no-store', referrerPolicy: 'no-referrer',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ version: 1, cluster, nonce, secret, login, key, signature }),
    });
  }
  return Object.freeze({ cluster, pin, confirm });
}
