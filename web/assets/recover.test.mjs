import assert from 'node:assert/strict';
import test from 'node:test';
import { recovery, RestoreSizeLimit } from './recover.mjs';

const context = { cluster: '01'.repeat(16), owner: '02'.repeat(16), source: '03'.repeat(16) };
const size = 4 * 1024 * 1024;
const hex = value => Buffer.from(value).toString('hex');

// Synthetic v1 interoperability vector shared with Rust's envelope tests.
const ref = { id: '3ef3cd477d7ec4d20962c151d064a49b48864bc6513f7470489607739ce4627c', key: '04'.repeat(32) };
const fixture = Buffer.from('53520101050505050505050505050505b6401f9dc182de1db7f76ae2cfbc29839ae6351909e84b112d7ccb56b3285c', 'hex');
const file = { v: 1, type: 'file', modified: 10, size: 15, chunks: [ref] };

function rig() {
  const store = new Map([[ref.id, fixture]]);
  const requests = [];
  const fetch = (kind, id, attempt) => {
    requests.push([kind, id, attempt]);
    return store.get(id);
  };
  async function seal(value, kind = 2) {
    const header = Buffer.concat([Buffer.from([83, 82, 1, kind]), crypto.getRandomValues(new Uint8Array(12))]);
    const key = crypto.getRandomValues(new Uint8Array(32));
    const aad = Buffer.concat([Buffer.from('SpareRoomEnvelope'), header,
      Buffer.from(context.cluster + context.owner + context.source, 'hex')]);
    const data = kind === 2 ? Buffer.from(JSON.stringify(value)) : value;
    const cipher = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: header.subarray(4), additionalData: aad },
      await crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt']), data);
    const bytes = Buffer.concat([header, new Uint8Array(cipher)]);
    const id = hex(await crypto.subtle.digest('SHA-256', bytes));
    store.set(id, bytes);
    return { id, key: hex(key) };
  }
  return { store, requests, seal, fetch };
}

test('directory browse reads only one metadata page, restore fetches only the selected file', async () => {
  const {fetch, seal, requests} = rig();
  const selected = await seal(file);
  const other = await seal({ ...file, chunks: [], size: 0 });
  const root = await seal({ v: 1, type: 'directory', entries: [
    { name: 'one', type: 'file', ref: selected },
    { name: 'two', type: 'file', ref: other },
  ] });
  const reader = recovery(context, fetch);
  const entries = await reader.browse(root);
  assert.deepEqual(requests, [['metadata', root.id, 0]]);
  const output = [];
  assert.equal(await reader.restore(entries[0].ref, new WritableStream({write: b => output.push(b)})), 15);
  assert.equal(Buffer.concat(output).toString(), 'synthetic chunk');
  assert.deepEqual(requests.slice(1), [['metadata', selected.id, 0], ['chunks', ref.id, 0]]);
});

test('retry corrupt and missing replicas before writing and honor backpressure', async () => {
  const {seal, requests, fetch} = rig();
  const first = await seal(new Uint8Array(size), 1);
  const selected = await seal({...file, size: size + 15, chunks: [first, ref]});
  const reader = recovery(context, (...args) => {
    const data = fetch(...args);
    if (args[1] === ref.id && args[2] === 0) return data.subarray(0, 35);
    if (args[1] === ref.id && args[2] === 1) throw new Error('offline');
    return data;
  });
  const sizes = [];
  await reader.restore(selected, new WritableStream({
    async write(bytes) {
      sizes.push(bytes.length);
      await new Promise(resolve => setTimeout(resolve, 2));
      if (sizes.length === 1) assert.equal(requests.length, 2);
    },
  }));
  assert.deepEqual(sizes, [size, 15]);
  assert.deepEqual(requests.slice(2), [0, 1, 2].map(n => ['chunks', ref.id, n]));
});

test('download limit aborts before requesting any file chunk', async () => {
  const {seal, fetch, requests} = rig();
  const selected = await seal(file);
  const reader = recovery(context, fetch);
  const events = [];
  await assert.rejects(reader.restore(selected, new WritableStream({
    write() { events.push('write'); },
    abort() { events.push('abort'); },
    close() { events.push('close'); },
  }), {maxBytes: 14}), RestoreSizeLimit);
  assert.deepEqual(events, ['abort']);
  assert.deepEqual(requests, [['metadata', selected.id, 0]]);
  assert.equal(await reader.restore(selected, new WritableStream(), {maxBytes: 15}), 15);
});

test('cancellation discards a streamed restore before the destination commits', async () => {
  const {seal, fetch, requests} = rig();
  const first = await seal(new Uint8Array(size), 1);
  const selected = await seal({...file, size: size + 15, chunks: [first, ref]});
  const session = new AbortController();
  const events = [];
  await assert.rejects(recovery(context, fetch).restore(selected, new WritableStream({
    write() { events.push('write'); session.abort(); },
    abort() { events.push('abort'); },
    close() { events.push('close'); },
  }), {signal: session.signal}), {name: 'AbortError'});
  assert.deepEqual(events, ['write', 'abort']);
  assert.deepEqual(requests, [['metadata', selected.id, 0], ['chunks', first.id, 0]]);
});

test('wrong whole-file digest aborts before the destination commits', async () => {
  const {seal, fetch} = rig();
  const manifest = await seal({...file, sha256: '00'.repeat(32)});
  const events = [];
  await assert.rejects(recovery(context, fetch).restore(manifest, new WritableStream({
    abort() { events.push('abort'); },
    close() { events.push('close'); },
  })));
  assert.deepEqual(events, ['abort']);
});

test('missing last chunk aborts a partial download and never closes it', async () => {
  const {seal, requests, fetch, store} = rig();
  const first = await seal(new Uint8Array(size), 1);
  const selected = await seal({...file, size: size + 15, chunks: [first, ref]});
  store.delete(ref.id);
  const events = [];
  const stream = new WritableStream({
    write(b) { events.push(b.length); },
    close() { events.push('close'); },
    abort() { events.push('abort'); },
  });
  await assert.rejects(recovery(context, fetch).restore(selected, stream), /No verified replica/);
  assert.deepEqual(events, [size, 'abort']);
  assert.equal(requests.length, 5);
  assert.equal(stream.locked, false);
});

test('reject wrong context, keys, object ids and oversized envelopes', async () => {
  const {seal, fetch, store} = rig();
  const root = await seal({v: 1, type: 'directory', entries: []});
  for (const field of ['owner', 'source', 'cluster']) {
    await assert.rejects(recovery({...context, [field]: '00'.repeat(16)}, fetch).browse(root));
  }
  await assert.rejects(recovery(context, fetch).browse({...root, key: 'ef'.repeat(32)}));
  await assert.rejects(recovery(context, () => store.get(root.id)).browse({...root, id: ref.id}));
  await assert.rejects(recovery(context, () => new Uint8Array(size + 33)).browse(root));
});

test('reject unsafe or duplicate names, future formats, and malformed sizes', async () => {
  const {seal, fetch, requests} = rig();
  const reader = recovery(context, fetch);
  const entry = {type: 'file', ref};
  for (const names of [['.'], ['..'], ['bad/path'], ['bad\\path'], ['a', 'a']]) {
    const root = await seal({v: 1, type: 'directory', entries: names.map(name => ({...entry, name}))});
    await assert.rejects(reader.browse(root));
  }
  for (const update of [{v: 2}, {size: -1}, {chunks: []}, {size: 0}]) {
    await assert.rejects(reader.restore(await seal({...file, ...update}), new WritableStream()));
  }
  assert.ok(requests.every(([k]) => k === 'metadata'));
  await assert.rejects(reader.restore(await seal({...file, size: 14}), new WritableStream()));
  assert.equal(await reader.restore(await seal({...file, size: 0, chunks: []}), new WritableStream()), 0);
});

test('coverage counts logical ranges per path and includes every ancestor in loss estimates', async () => {
  const {fetch, requests, seal} = rig();
  const manifest = await seal(file);
  const entries = ['first', 'second'].map(name => ({name, type:'file', ref:manifest}));
  const dir = await seal({v:1, type:'directory', entries});
  const root = await seal({v:1, type:'directory', entries:[{name:'folder', type:'directory', ref:dir}]});
  const evidence = new Map([
    [root.id, {zoneIds:['a','c']}], [dir.id, {zoneIds:['b']}],
    [manifest.id, {zoneIds:['a','b']}], [ref.id, {kind:1, bytes:47, zoneIds:['a','c']}],
  ]);
  const inspect = () => recovery(context, fetch).coverage(root, evidence, ['a','b','c']);
  const report = await inspect();
  assert.deepEqual(report.bytes, [0, 30, 0]);
  assert.deepEqual(report.readable, [30, 0, 30]);
  assert.equal(report.unknown, 0);
  assert.ok(requests.every(([kind]) => kind === 'metadata'));
  evidence.get(dir.id).zoneIds = ['b','c'];
  assert.deepEqual((await inspect()).bytes, [0,0,30]);
  evidence.get(ref.id).zoneIds = [];
  assert.deepEqual((await inspect()).bytes, [30,0,0]);
  const missing = recovery(context, (kind,id,attempt) => id === dir.id ? null : fetch(kind,id,attempt));
  const partial = await missing.coverage(root, evidence, ['a']);
  assert.equal(partial.unknown, 1);
  assert.deepEqual(partial.bytes, [0,0,0]);
});

test('a multi-chunk file receives separate logical coverage for its tail', async () => {
  const {fetch, requests, seal} = rig();
  const first = {id:'aa'.repeat(32), key:'11'.repeat(32)};
  const manifest = await seal({...file, size:size + 15, chunks:[first, ref]});
  const root = await seal({v:1, type:'directory', entries:[{name:'large', type:'file', ref:manifest}]});
  const evidence = new Map([
    [root.id, {zoneIds:['a','b']}], [manifest.id, {zoneIds:['a','b']}],
    [first.id, {kind:1, bytes:size + 32, zoneIds:['a','b','b']}],
    [ref.id, {kind:1, bytes:47, zoneIds:['b','b']}],
  ]);
  const report = await recovery(context, fetch).coverage(root, evidence, ['a','b']);
  assert.deepEqual(report.bytes, [0,15,size]);
  assert.deepEqual(report.readable, [size + 15,size]);
  assert.equal(report.unknown, 0);
  assert.ok(requests.every(([kind]) => kind === 'metadata'));
});

test('paged metadata loads on demand, streams in order and narrows coverage by page', async () => {
  const {fetch, requests, seal, store} = rig();
  const first = await seal(new Uint8Array(size), 1);
  async function index(type, field, rows, fields = {}) {
    const pages = [];
    for (const row of rows) {
      const page = await seal({v:2, type:type + '-page', offset:pages.length, [field]:[row]});
      pages.push({ref:page, count:1});
    }
    return {root:await seal({v:2, type, pages, ...fields}), pages};
  }
  const hash = hex(await crypto.subtle.digest('SHA-256', Buffer.concat([Buffer.alloc(size), Buffer.from('synthetic chunk')])));
  const large = await index('file', 'chunks', [first, ref], {size:size + 15, modified:10, sha256:hash});
  const empty = await seal({...file, size:0, chunks:[]});
  const dir = await index('directory', 'entries', [
    {name:'a', type:'file', ref:large.root}, {name:'b', type:'file', ref:empty},
  ]);
  const reader = recovery(context, fetch);
  const listing = reader.browsePages(dir.root);
  assert.equal((await listing.next()).value[0].name, 'a');
  assert.deepEqual(requests.map(r => r[1]), [dir.root.id, dir.pages[0].ref.id]);
  assert.equal((await listing.next()).value[0].name, 'b');
  assert.ok(requests.every(([kind]) => kind === 'metadata'));
  requests.length = 0;
  await reader.restore(large.root, new WritableStream());
  assert.deepEqual(requests.map(r => r[1]), [large.root.id, large.pages[0].ref.id, first.id, large.pages[1].ref.id, ref.id]);
  const evidence = new Map([...store.keys()].map(id => [id, {zoneIds:['a','b']}]));
  for (const id of [first.id, ref.id]) Object.assign(evidence.get(id), {kind:1, bytes:store.get(id).length});
  evidence.get(large.pages[1].ref.id).zoneIds = ['a'];
  requests.length = 0;
  const inspect = () => reader.coverage(dir.root, evidence, ['a','b']);
  assert.deepEqual(await inspect(), {bytes:[0,15,size], readable:[size,size + 15], unknown:0});
  evidence.get(dir.pages[0].ref.id).zoneIds = ['b'];
  assert.deepEqual((await inspect()).bytes, [0,size + 15,0]);
  store.delete(large.pages[0].ref.id);
  assert.deepEqual(await inspect(), {bytes:[0,15,0], readable:[0,0], unknown:1});
  assert.ok(requests.every(([kind]) => kind === 'metadata'));
});

test('directory pages reject repeated names, invalid offsets, counts and duplicate references', async () => {
  const {fetch, requests, seal} = rig();
  const entry = {name:'x', type:'file', ref};
  const page = async offset => ({count:1, ref:await seal({v:2, type:'directory-page', entries:[entry], offset})});
  const first = await page(0);
  const reader = recovery(context, fetch);
  for (const pages of [[], [first, first], [first, await page(1)], [await page(1)],
    [{...first, count:2}], [{...first, count:1025}], Array(4097).fill(first)]) {
    await assert.rejects(reader.browse(await seal({v:2, type:'directory', pages})));
  }
  assert.ok(requests.every(([kind]) => kind === 'metadata'));
});

test('a malformed second chunk page aborts after the first write', async () => {
  const {fetch, requests, seal} = rig();
  const first = await seal(new Uint8Array(size), 1);
  const pages = [];
  for (const chunk of [first, ref]) {
    pages.push({count:1, ref:await seal({v:2, type:'file-page', offset:0, chunks:[chunk]})});
  }
  const root = await seal({v:2, type:'file', modified:0, size:size + 15, sha256:'00'.repeat(32), pages});
  const events = [];
  await assert.rejects(recovery(context, fetch).restore(root, new WritableStream({
    write(bytes) { events.push(bytes.length); },
    abort() { events.push('abort'); },
    close() { events.push('close'); },
  })), /Invalid backup/);
  assert.deepEqual(events, [size, 'abort']);
  assert.deepEqual(requests.filter(([kind]) => kind === 'chunks'), [['chunks', first.id, 0]]);
});
