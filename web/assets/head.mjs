// Snapshot head v1. Scope, device key and any previous checkpoint must come
// from trusted state, never from the same untrusted response as the candidate.
const domain = new TextEncoder().encode('SpareRoomSnpHead');
const genesis = '00'.repeat(32);
const hex = bytes => Array.from(new Uint8Array(bytes), byte => byte.toString(16).padStart(2, '0')).join('');

function check(valid, field) {
  if (!valid) throw new Error('Invalid snapshot ' + field);
}

function decode(value) {
  check(typeof value === 'string' && value.length === 64 && !/[^0-9a-f]/.test(value), 'identifier');
  return Uint8Array.from(value.match(/../g), pair => parseInt(pair, 16));
}

async function inventory(root, dependencies) {
  check(Array.isArray(dependencies), 'inventory');
  const objects = new Map();
  for (const {id, kind, bytes} of dependencies) {
    const digest = decode(id);
    check(kind === 1 || kind === 2, 'dependency kind');
    check(typeof bytes === 'bigint' || Number.isSafeInteger(bytes), 'dependency length');
    const length = BigInt(bytes);
    check(length > 0n && length <= 0xffffffffffffffffn, 'dependency length');
    const prior = objects.get(id);
    check(!prior || (prior.length === length && prior.kind === kind), 'duplicate dependency');
    objects.set(id, {digest, kind, length});
  }
  check(objects.get(root)?.kind === 2, 'root dependency');
  const data = new Uint8Array(objects.size * 41);
  const view = new DataView(data.buffer);
  let offset = 0;
  for (const id of Array.from(objects.keys()).sort()) {
    const {digest, kind, length} = objects.get(id);
    data.set(digest, offset);
    data[offset + 32] = kind;
    view.setBigUint64(offset + 33, length);
    offset += 41;
  }
  return hex(await crypto.subtle.digest('SHA-256', data));
}

// Each dependency has a lowercase hex id, numeric kind (chunk=1, metadata=2)
// and positive bytes (safe integer or bigint). The digest authenticates the
// inventory claim only. Storage availability must be verified separately.
export async function verifyHead(scope, publicKey, input, dependencies, previous = null) {
  const data = new Uint8Array(input);
  check(input instanceof Uint8Array, 'head bytes');
  const tip = await verifyLink(scope, publicKey, data, previous);
  check(await inventory(tip.root, dependencies) === hex(data.subarray(137, 169)), 'inventory digest');
  return tip;
}

// Verify the signed chain without downloading every historical inventory.
// Use verifyHead before reading the selected version.
export async function verifyLink({cluster, owner, source}, publicKey, input, previous = null) {
  check(input instanceof Uint8Array && input.length === 233, 'head length');
  const data = new Uint8Array(input);
  check(data[16] === 1 && domain.every((value, i) => data[i] === value), 'format');
  check(hex(data.subarray(17, 33)) === cluster && hex(data.subarray(33, 49)) === owner &&
    hex(data.subarray(49, 65)) === source, 'scope');
  const device = await crypto.subtle.importKey('raw', decode(publicKey), 'Ed25519', false, ['verify']);
  check(await crypto.subtle.verify('Ed25519', device, data.subarray(169), data.subarray(0, 169)), 'signature');

  const sequence = new DataView(data.buffer).getBigUint64(65);
  const parent = hex(data.subarray(73, 105));
  check(sequence > 0n && (sequence === 1n) === (parent === genesis), 'sequence');
  const id = hex(await crypto.subtle.digest('SHA-256', data));
  if (previous === null) {
    check(sequence === 1n, 'initial sequence');
  } else {
    check(previous.cluster === cluster && previous.owner === owner && previous.source === source, 'previous scope');
    if (id === previous.id) {
      check(sequence === previous.sequence, 'retry');
    } else {
      check(sequence === previous.sequence + 1n && parent === previous.id, 'successor');
    }
  }
  const root = hex(data.subarray(105, 137));

  return Object.freeze({cluster, owner, source, root, sequence, id, previous: parent});
}
