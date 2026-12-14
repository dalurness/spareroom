// Run with Node against a disposable synthetic Rust export. Never use real keys.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { verifyHead } from './head.mjs';
import { recovery } from './recover.mjs';

const directory = process.argv[2];
assert.ok(directory, 'Usage: node interop.mjs <synthetic-export-directory>');
const index = JSON.parse(await readFile(join(directory, 'index.json'), 'utf8'));
// Only the disposable example supplies its own trust anchor. Production
// clients must resolve the device key independently from trusted enrollment.
assert.match(index.head, /^[0-9a-f]{466}$/);
const tip = await verifyHead(index, index.publicKey, Buffer.from(index.head, 'hex'), index.dependencies);
assert.equal(tip.root, index.root.id);
const objects = new Map(index.dependencies.map(dep => [dep.id, dep]));
let chunks = 0;
let retries = 0;
const reader = recovery(index, async (kind, id, attempt) => {
  assert.match(id, /^[a-f0-9]{64}$/);
  if (kind === 'chunks') chunks++;
  if (attempt) retries++;
  const bytes = await readFile(join(directory, id));
  const dep = objects.get(id);
  assert.equal(dep?.kind, kind === 'chunks' ? 1 : 2);
  assert.equal(dep.bytes, bytes.length);
  return bytes;
});

function entry(entries, name, type) {
  const found = entries.find(item => item.name === name);
  assert.equal(found?.type, type, 'Missing or invalid entry: ' + name);
  return found.ref;
}

const root = await reader.browse(index.root);
const nested = await reader.browse(entry(root, 'nested', 'directory'));
const empty = await reader.browse(entry(root, 'empty', 'directory'));
assert.deepEqual(empty, []);
assert.equal(chunks, 0, 'Directory browsing fetched file content');

async function checkFile(entries, name, expected, count) {
  let offset = 0;
  const before = chunks;
  const result = await reader.restore(entry(entries, name, 'file'), new WritableStream({
    write(bytes) {
      assert.ok(expected.subarray(offset, offset + bytes.length).equals(bytes), 'Incorrect bytes in ' + name);
      offset += bytes.length;
    },
  }));
  assert.equal(result, expected.length);
  assert.equal(offset, expected.length);
  assert.equal(chunks - before, count, 'Unexpected chunk requests for ' + name);
}

await checkFile(nested, 'hello.txt', Buffer.from('hello from SpareRoom'), 1);
await checkFile(root, 'zero', Buffer.alloc(0), 0);
await checkFile(root, 'big.bin', Buffer.alloc(4 * 1024 * 1024 + 1, 7), 2);
assert.equal(retries, 0, 'Synthetic export should never require retries');
console.log('Verified nested, empty and multi-chunk recovery with zero chunk reads while browsing.');
