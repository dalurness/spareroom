// Start from an authenticated device head. Keep all decryption keys client-side.
// fetchReplica(kind, id, attempt) must bound reads to 4 MiB + 32 bytes and
// select another authorized replica on each retry. Return a Uint8Array.
import * as wasm from './vendor/sha256.js';
const createSHA256 = globalThis.hashwasm?.createSHA256 ?? wasm.default.createSHA256;
const maxPlain = 4 * 1024 * 1024;
const domain = new TextEncoder().encode('SpareRoomEnvelope');

function check(valid) {
  if (!valid) throw new Error('Invalid backup data');
}

function decode(hex, length) {
  check(typeof hex === 'string' && hex.length === 2 * length && !/[^a-f0-9]/.test(hex));
  return Uint8Array.from(hex.match(/../g), b => parseInt(b, 16));
}

function validateRef({id, key}) {
  decode(id, 32);
  decode(key, 32);
}

async function open(input, expected, key, kind, scope) {
  check(input instanceof Uint8Array && input.length >= 32 && input.length <= maxPlain + 32);
  // Snapshot the response before awaiting the digest to prevent mutation.
  const data = new Uint8Array(input);
  check(data[0] === 83 && data[1] === 82 && data[2] === 1 && data[3] === kind);
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', data));
  check(digest.every((byte, i) => byte === expected[i]));
  const aad = new Uint8Array(domain.length + 16 + scope.length);
  aad.set(domain);
  aad.set(data.subarray(0, 16), domain.length);
  aad.set(scope, domain.length + 16);
  const plain = await crypto.subtle.decrypt({
    name: 'AES-GCM', iv: data.subarray(4, 16), additionalData: aad,
  }, key, data.subarray(16));
  return new Uint8Array(plain);
}

export class RestoreSizeLimit extends Error {}

export function recovery({cluster, owner, source, replicaCount = 3}, fetchReplica) {
  check(Number.isInteger(replicaCount) && replicaCount >= 1 && replicaCount <= 32);
  const scope = new Uint8Array(48);
  scope.set(decode(cluster, 16));
  scope.set(decode(owner, 16), 16);
  scope.set(decode(source, 16), 32);

  async function read({id, key}, kind) {
    const expected = decode(id, 32);
    const secret = await crypto.subtle.importKey('raw', decode(key, 32), 'AES-GCM', false, ['decrypt']);
    for (let attempt = 0; attempt < replicaCount; attempt++) {
      try {
        const input = await fetchReplica(kind === 1 ? 'chunks' : 'metadata', id, attempt);
        return await open(input, expected, secret, kind, scope);
      } catch (error) {
        if (error?.name === 'AbortError') throw error;
      }
    }
    throw new Error('No verified replica available');
  }

  async function metadata(ref, type) {
    const bytes = await read(ref, 2);
    const value = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(bytes));
    check(value?.type === type);
    return value;
  }

  async function manifest(ref, type) {
    const value = await metadata(ref, type);
    const field = type === 'directory' ? 'entries' : 'chunks';
    const {size, modified, sha256} = value;
    if (type === 'file') {
      check(Number.isSafeInteger(size) && size >= 0 && Number.isSafeInteger(modified));
      if (value.v === 2) decode(sha256, 32);
    }
    let total = 0;
    let pages;
    if (value.v === 1) {
      check(Array.isArray(value[field]));
      total = value[field].length;
      pages = [{offset:0, rows:value[field]}];
    } else {
      check(value.v === 2 && value[field] === undefined && Array.isArray(value.pages));
      check(value.pages.length > 0 && value.pages.length <= 4096);
      const ids = new Set();
      pages = value.pages.map(({ref, count}) => {
        validateRef(ref);
        check(!ids.has(ref.id) && Number.isInteger(count) && count > 0 && count <= 1024);
        ids.add(ref.id);
        const offset = total;
        total += count;
        return {ref, count, offset};
      });
    }
    if (type === 'file') check(total === Math.ceil(size / maxPlain));
    const seen = new Set();
    async function load(page) {
      let rows = page.rows;
      if (page.ref) {
        const data = await metadata(page.ref, type + '-page');
        rows = data[field];
        check(data.v === 2 && data.offset === page.offset && Array.isArray(rows) && rows.length === page.count);
      }
      if (type === 'file') rows.forEach(validateRef);
      else for (const entry of rows) {
        const {name, type} = entry;
        check(type === 'file' || type === 'directory');
        check(typeof name === 'string' && name.length > 0 && name !== '.' && name !== '..');
        check(!/[\\/\u0000-\u001f]/.test(name) && !seen.has(name));
        seen.add(name);
        validateRef(entry.ref);
      }
      return rows;
    }
    return {size, sha256, pages, load};
  }

  async function* browsePages(ref, onCount) {
    const {pages, load} = await manifest(ref, 'directory');
    onCount?.(pages.length);
    for (const page of pages) yield await load(page);
  }

  async function browse(ref) {
    const entries = [];
    for await (const page of browsePages(ref)) entries.push(...page);
    return entries;
  }

  // A file range needs its chunk and every manifest on its path. Separate
  // objects may survive on different hosts. Deduplicated logical ranges each
  // count once per occurrence, while verification reuses the same evidence.
  async function coverage(root, objects, zones) {
    const bytes = [0, 0, 0];
    const readable = zones.map(() => 0);
    let unknown = 0;
    let visits = 0;
    const narrow = (parent, id) => {
      const copies = new Set(objects.get(id)?.zoneIds || []);
      return {
        count: Math.min(parent.count, copies.size),
        survives: parent.survives.map((available, i) =>
          available && (copies.size > 1 || (copies.size === 1 && !copies.has(zones[i])))),
      };
    };
    async function visit(ref, type, parent, depth) {
      if (++visits > 100000 || depth > 256) throw Error('Snapshot exceeds the coverage scan limit.');
      const path = narrow(parent, ref.id);
      let index;
      try {
        index = await manifest(ref, type);
      } catch (error) {
        if (error?.name === 'AbortError') throw error;
        unknown++;
        return;
      }
      for (const page of index.pages) {
        if (page.ref && ++visits > 100000) throw Error('Snapshot exceeds the coverage scan limit.');
        let rows;
        try {
          rows = await index.load(page);
        } catch (error) {
          if (error?.name === 'AbortError') throw error;
          unknown++;
          continue;
        }
        const branch = page.ref ? narrow(path, page.ref.id) : path;
        if (type === 'directory') {
          for (const entry of rows) await visit(entry.ref, entry.type, branch, depth + 1);
          continue;
        }
        for (const [i, chunk] of rows.entries()) {
          const length = Math.min(maxPlain, index.size - (page.offset + i) * maxPlain);
          const dep = objects.get(chunk.id);
          if (dep?.kind !== 1 || dep.bytes !== length + 32) {
            unknown++;
            continue;
          }
          const range = narrow(branch, chunk.id);
          bytes[range.count] += length;
          range.survives.forEach((yes, j) => { if (yes) readable[j] += length; });
        }
      }
    }
    await visit(root, 'directory', {count:2, survives:zones.map(() => true)}, 0);
    check(Number.isSafeInteger(bytes.reduce((sum,n) => sum + n, 0)));
    return {bytes, readable, unknown};
  }

  // Supply a transactional WritableStream (e.g. a temporary download file).
  // Callers must discard partial data if restore rejects.
  async function restore(ref, destination, {maxBytes = Infinity, signal} = {}) {
    const writer = destination.getWriter();
    try {
      signal?.throwIfAborted();
      const {size, pages, load, sha256} = await manifest(ref, 'file');
      signal?.throwIfAborted();
      if (size > maxBytes) throw new RestoreSizeLimit('File exceeds the selected destination limit');
      const hash = sha256 === undefined ? null : await createSHA256();
      let written = 0;
      for (const page of pages) {
        signal?.throwIfAborted();
        for (const part of await load(page)) {
          signal?.throwIfAborted();
          const bytes = await read(part, 1);
          signal?.throwIfAborted();
          check(bytes.length === Math.min(maxPlain, size - written));
          hash?.update(bytes);
          written += bytes.length;
          await writer.write(bytes);
        }
      }
      check(written === size && (!hash || hash.digest('hex') === sha256));
      signal?.throwIfAborted();
      await writer.close();
      return written;
    } catch (error) {
      await writer.abort(error).catch(() => {});
      throw error;
    } finally {
      writer.releaseLock();
    }
  }

  return {browse, browsePages, restore, coverage};
}
