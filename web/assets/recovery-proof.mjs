// Pure, local WebCrypto operation. The caller establishes the expected scope
// using its trusted/pinned gateway flow and submits the returned proof separately.
const prefix = new TextEncoder().encode('SpareRoomReadAuth\x01');

function requireValid(condition) {
  if (!condition) throw new Error('Invalid recovery challenge');
}

function matches(bytes, expected) {
  return bytes.length === expected.length && bytes.every((b, i) => b === expected[i]);
}

function hex(value, bytes) {
  requireValid(typeof value === 'string' && value.length === 2 * bytes && !/[^0-9a-f]/.test(value));
  return Uint8Array.from(value.match(/../g), byte => Number.parseInt(byte, 16));
}

export async function signRecoveryProof(input, expected, privateKey, nowSeconds) {
  requireValid(input instanceof Uint8Array && input.length === 162);
  // Sign a private copy, not a view whose contents can change during key use.
  const message = new Uint8Array(input);
  requireValid(matches(message.subarray(0, 18), prefix));
  for (const [from, to, field] of [
    [18, 34, 'cluster'],
    [34, 50, 'account'],
    [50, 66, 'gatewayOwner'],
    [66, 82, 'gatewayDevice'],
    [82, 114, 'flow'],
  ]) {
    requireValid(matches(message.subarray(from, to), hex(expected[field], to - from)));
  }
  const integers = new DataView(message.buffer);
  const revision = integers.getBigUint64(146);
  const expires = integers.getBigUint64(154);
  requireValid(typeof expected.revision === 'bigint' && revision === expected.revision);
  requireValid(typeof nowSeconds === 'bigint' && nowSeconds >= 0n && nowSeconds < expires && expires - nowSeconds <= 60n);
  requireValid(privateKey?.type === 'private' && privateKey.algorithm?.name === 'Ed25519');
  const signature = new Uint8Array(await crypto.subtle.sign('Ed25519', privateKey, message));
  requireValid(signature.length === 64);
  return {nonce: message.slice(114, 146), signature};
}
