import {createAccount, rotateAccount, unlock, unwrapRoot, hex, bytes} from './account.mjs';
import {signRecoveryProof} from './recovery-proof.mjs';
import {verifyHead, verifyLink} from './head.mjs';
import {recovery, RestoreSizeLimit} from './recover.mjs';
import {readVault} from './vault.mjs';

const $ = id => document.getElementById(id);
const el = (tag, text) => {
  const element = document.createElement(tag);
  element.textContent = text;
  return element;
};
const size = n => n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(1) + ' KiB'
  : n < 1073741824 ? (n / 1048576).toFixed(1) + ' MiB' : (n / 1073741824).toFixed(2) + ' GiB';
let identity, wrapping, reader, path, pages = [], tips = [], seq, idle, poll, session, absoluteExpiry;
let busy = false;
$('origin').textContent = location.origin;

function expire() {
  clearTimeout(idle);
  idle = setTimeout(logout, 120000);
}
async function logout() {
  clearTimeout(poll);
  clearTimeout(idle);
  clearTimeout(absoluteExpiry);
  session?.abort();
  wrapping = reader = path = null;
  $('admin').replaceChildren();
  $('manage').hidden = $('admin').hidden = $('workspace').hidden = true;
  $('entries').replaceChildren();
  $('vault').replaceChildren();
  try { await api('logout'); } finally { location.replace('/'); }
}
$('logout').onclick = logout;
window.addEventListener('pageshow', e => { if (e.persisted) location.reload(); });

async function api(op, data = {}) {
  if (identity?.multi && ['status','index','object'].includes(op)) data.device = identity.source;
  const timeout = AbortSignal.timeout(op === 'object' ? 300000 : 60000);
  const signal = session && op !== 'logout' ? AbortSignal.any([session.signal, timeout]) : timeout;
  const r = await fetch('/api', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({op, ...data}), signal});
  if (!r.ok) {
    if (r.status === 403 && wrapping) { session?.abort(); location.replace('/'); }
    throw Error('Request failed');
  }
  if (wrapping && op !== 'logout') expire();
  if (op !== 'object') return r.json();
  const length = Number(r.headers.get('content-length'));
  if (!Number.isSafeInteger(length) || length < 32 || length > 4194336) {
    await r.body.cancel();
    throw Error('Unexpected object length');
  }
  const buffer = new Uint8Array(length);
  let offset = 0;
  for await (const part of r.body) { buffer.set(part, offset); offset += part.length; }
  if (offset !== length) throw Error('Incomplete object');
  return buffer;
}

async function consent() {
  identity = await api('consent');
  if (!$('login')) {
    $('auth').append($('credentials').content.cloneNode(true));
    $('login').onsubmit = signIn;
  }
  showLogin(identity.setup);
}

function showLogin(setup, pairing = false) {
  identity.setup = setup;
  identity.pairing = pairing;
  $('pair').hidden = !setup || !identity.multi || pairing;
  $('pair').onclick = () => { $('login').reset(); showLogin(true,true); };
  $('pairFields').hidden = !pairing;
  $('existing').hidden = !setup || !identity.multi;
  $('existing').onclick = () => { $('login').reset(); showLogin(false); };
  $('user').readOnly = setup && identity.multi && !pairing;
  $('user').value = setup && !pairing ? identity.login || '' : '';
  if (identity.multi) $('setupCommand').textContent = 'docker compose -f compose.host.yaml exec node cat /state/setup';
  $('first').hidden = $('confirmRow').hidden = !setup;
  $('code').required = $('confirm').required = setup;
  $('pass').minLength = 16;
  $('pass').autocomplete = setup ? 'new-password' : 'current-password';
  $('title').textContent = setup ? 'Create your account' : 'Unlock backups';
  $('submit').textContent = setup ? 'Create account and back up' : 'Unlock';
  if (pairing) {
    $('title').textContent = 'Pair ' + identity.login + ' with your account';
    $('confirmRow').hidden = true;
    $('confirm').required = false;
    $('pass').autocomplete = 'current-password';
    $('submit').textContent = 'Authorize device';
  }
  $('gate').hidden = true;
  $('auth').hidden = false;
  $(setup ? 'code' : 'user').focus();
}
$('continue').onclick = () => consent().catch(() => {
  $('message').textContent = 'Gateway unavailable. Check its address and try again.';
});

async function signIn(e) {
  e.preventDefault();
  const password = $('pass').value;
  const login = $('user').value;
  const code = $('code').value.trim();
  const replace = $('replaceDevice').value.trim();
  if (identity.setup && !identity.pairing && password !== $('confirm').value) {
    $('message').textContent = 'The passphrases do not match.';
    return;
  }
  $('submit').disabled = true;
  $('message').textContent = '';
  $('login').reset();
  try {
    const {cluster, gatewayOwner, device} = identity;
    if (identity.setup && !identity.pairing) {
      const account = await createAccount(cluster + gatewayOwner, password);
      await api('setup', {login, code, ...account});
    }
    const {bundle, revision, message, flow, owner, source, publicKey, role} = await api('start', {login});
    Object.assign(identity, {bundle,revision,owner, source, publicKey, role});
    const keys = await unlock(cluster + owner, password, bundle);
    const proof = await signRecoveryProof(bytes(message), {
      cluster, account: owner, gatewayOwner, gatewayDevice: device, flow, revision: BigInt(revision),
    }, keys.signing, BigInt(Math.floor(Date.now() / 1000)));
    await api('finish', {nonce: hex(proof.nonce), signature: hex(proof.signature)});
    if (identity.pairing) {
      const message = ['SpareRoomPair1',cluster,owner,device,identity.roster,revision,replace || '-'].join(':');
      const signature = await crypto.subtle.sign('Ed25519',keys.signing,new TextEncoder().encode(message));
      await api('pair',{code,replace,proof:hex(signature)});
      $('auth').hidden = true;
      $('message').textContent = 'Device paired. Restarting this host…';
      setTimeout(() => location.replace('/'), 3000);
      return;
    }
    wrapping = [keys.wrapping, ...keys.previousWrapping];
    session = new AbortController();
    expire();
    absoluteExpiry = setTimeout(logout, 600000);
  } catch {
    $('message').textContent = identity.pairing ?
      'Pairing unconfirmed. Check your login, setup code, published backup and voting majority. Replace a lost voting role before retiring that device.' :
      'Could not unlock. Check the credentials and make sure a backup is available.';
    $('gate').hidden = false;
    $('auth').hidden = true;
    return;
  } finally {
    $('submit').disabled = false;
  }
  $('role').textContent = identity.role === 'source' ? 'Source' : 'Recovery gateway';
  $('who').textContent = login;
  if (identity.multi) await configureDevices(login);
  if (identity.multi && identity.role === 'source') {
    $('securityForm').replaceWith($('securityForm').content.cloneNode(true));
    $('rotate').onsubmit = changePassphrase;
    import('./manage.mjs').then(({mount}) => mount(expire, () => run(refresh), async (plan, password) => {
      const {cluster,owner,bundle,revision} = identity;
      const keys = await unlock(cluster + owner, password, bundle);
      const message = plan.policy ?
        ['SpareRoomRolling1',cluster + owner,revision,plan.policy.keep,plan.policy.start,plan.policy.authorized,plan.grace].join(':') :
        ['SpareRoomExpire1',cluster + owner,revision,plan.through,plan.preview_tip,plan.created,plan.grace].join(':');
      const text = message + ':' + identity.source;
      const proof = hex(await crypto.subtle.sign('Ed25519', keys.signing, new TextEncoder().encode(text)));
      return {...plan, revision, proof, device:identity.source};
    }, async (n, evidence, zones) => {
      const {reader, root, dependencies} = await openSnapshot(n);
      if (evidence.size !== dependencies.length || dependencies.some(dep => {
        const result = evidence.get(dep.id);
        return result?.bytes !== dep.bytes || result?.kind !== dep.kind;
      })) throw Error('Coverage inventory differs from the signed snapshot.');
      return reader.coverage(root, evidence, zones);
    }))
      .catch(() => { $('message').textContent = 'Reload this page to access host management.'; });
  }
  $('backup').hidden = identity.role !== 'source';
  $('auth').hidden = true;
  $('workspace').hidden = $('logout').hidden = false;
  run(refresh);
}

async function configureDevices(login) {
  const devices = await api('devices');
  if (devices.length < 2) return;
  const picker = $('devices');
  for (const device of devices) {
    picker.add(new Option(device.name + (device.retired ? ' (retired)' : ''),device.name));
    if (device.source === identity.source) picker.value = device.name;
  }
  $('deviceRow').hidden = false;
  const local = devices.find(d => d.local);
  $('who').textContent = login + ' · ' + picker.value;
  picker.onchange = () => run(async () => {
    const selected = devices.find(d => d.name === picker.value);
    Object.assign(identity, {source:selected.source,publicKey:selected.publicKey,role:selected.local?'source':'recovery'});
    pages = [];
    tips = [];
    seq = reader = path = null;
    for (const id of ['entries','vault','crumbs','result','versions']) $(id).replaceChildren();
    $('backup').hidden = !selected.local;
    if (local) {
      $('manage').hidden = !selected.local;
      $('security').hidden = !selected.local;
    }
    $('role').textContent = selected.local ? 'Source' : 'Recovery gateway';
    $('who').textContent = login + ' · ' + selected.name;
    await refresh();
  });
}

async function run(action) {
  if (busy) return;
  busy = true;
  $('message').textContent = '';
  $('workspace').inert = true;
  try { await action(); }
  catch (e) {
    if (e.name !== 'AbortError') $('message').textContent = 'Unable to verify or retrieve the data. Check the workers and try again.';
  } finally {
    $('workspace').inert = false;
    busy = false;
  }
}

async function refresh() {
  clearTimeout(poll);
  const status = await api('status');
  const chain = [];
  for (const page of status.pages) {
    const tip = await verifyLink(identity, identity.publicKey, bytes(page.head), chain.at(-1));
    if (tip.sequence !== BigInt(chain.length + 1)) throw Error('Broken chain');
    chain.push(tip);
  }
  if (tips.some((tip, i) => tip.id !== chain[i]?.id)) throw Error('History changed');
  tips = chain;
  const changed = status.pages.length !== pages.length;
  pages = status.pages;
  $('workers').replaceChildren();
  $('workers').parentElement.hidden = status.workers.length === 0;
  if (identity.multi) {
    $('peersTitle').textContent = 'Cluster hosts';
    const underQuota = status.peers.filter((peer, i) => {
      const worker = status.workers[i];
      return peer.eligible && worker && worker.occupied + worker.temporary < worker.quota;
    });
    const zones = new Set(underQuota.map(peer => peer.zone)).size;
    const voters = status.peers.filter((peer, i) => peer.voter && status.workers[i]).length;
    $('zones').textContent = zones + (zones === 1 ? ' remote zone' : ' remote zones') +
      ' under quota · ' + voters +
      ' of 3 voters online. Zone labels are supplied by members. Verify physical separation.';
  }
  status.workers.forEach((worker, i) => {
    const peer = status.peers[i];
    const row = el('div', '');
    row.className = 'worker';
    const name = identity.multi ? peer.name + (peer.local ? ' · this host' : '') : 'Worker ' + (i + 1);
    row.append(el('strong', name), el('small', peer?.retired ? 'Retired' : worker ? 'Online' : 'Offline'));
    if (identity.multi) row.append(el('small', 'Zone ' + peer.zone + (peer.voter ? ' · voter' : '') +
      (peer.eligible ? '' : ' · excluded from this backup')));
    if (worker) {
      const meter = el('progress', '');
      meter.max = Math.max(1, worker.quota);
      meter.value = worker.occupied + worker.temporary;
      const used = worker.occupied + worker.temporary;
      row.append(meter, el('small', size(used) + ' used of ' + size(worker.quota) + ' · ' + worker.repaired + ' repairs'));
      if (worker.quota === 0) row.append(el('small', 'New writes disabled'));
      else if (used >= worker.quota) row.append(el('small', 'Quota reached'));
    }
    $('workers').append(row);
  });
  $('job').textContent = identity.role === 'source' ? status.job : 'Read-only recovery';
  const pending = $('pending-capture');
  pending.hidden = identity.role !== 'source' || status.pendingCapture !== true;
  pending.textContent = pending.hidden ? '' :
    'A saved backup attempt is awaiting completion. It is not proof of a new recoverable version.';
  $('backup').disabled = status.job === 'Backing up';
  if ($('backup').disabled) {
    const retry = () => busy ? (poll = setTimeout(retry, 1000)) : run(refresh);
    poll = setTimeout(retry, 2000);
  }
  $('versions').replaceChildren();
  for (let i = pages.length; i > (status.expired || 0); i--) {
    $('versions').add(new Option('#' + i + ' · ' + new Date(pages[i-1].created * 1000).toLocaleString(), i));
  }
  if (pages.length) {
    if (changed || !seq || seq <= status.expired || !path) await select(pages.length);
    else $('versions').value = seq;
  }
  else {
    $('size').textContent = '—';
    $('entries').textContent = 'No completed snapshot yet.';
    $('summary').textContent = 'Add files to your mounted backup folder, then choose Back up now.';
  }
}

async function openSnapshot(n) {
  const page = pages[n - 1];
  const {dependencies, wrapped} = await api('index', {seq: n});
  const tip = await verifyHead(identity, identity.publicKey, bytes(page.head), dependencies, tips[n-2]);
  let key;
  for (const candidate of wrapping) {
    try { key = await unwrapRoot(candidate, tip.id, wrapped); break; }
    catch (error) { if (error.name !== 'OperationError') throw error; }
  }
  if (!key) throw Error('No recovery key could unlock this snapshot');
  const objects = new Map(dependencies.map(d => [d.id, d]));
  const reader = recovery(identity, async (resource, id, attempt) => {
    const kind = resource === 'chunks' ? 1 : 2;
    const dep = objects.get(id);
    if (dep?.kind !== kind) throw Error('Outside signed inventory');
    const body = await api('object', {seq:n, id, kind, attempt});
    if (body.length !== dep.bytes) throw Error('Wrong length');
    return body;
  });
  return {reader, root:{id:tip.root, key}, dependencies};
}

async function select(n) {
  $('vault').replaceChildren();
  $('entries').replaceChildren();
  $('crumbs').replaceChildren();
  $('result').textContent = '';
  $('versions').value = n;
  const {reader: selected, dependencies, root} = await openSnapshot(n);
  const page = pages[n - 1];
  seq = n;
  reader = selected;
  $('size').textContent = size(page.logical);
  $('summary').textContent = 'Snapshot ' + n + ' of ' + pages.length + ' · ' + dependencies.length +
    ' encrypted objects · ' + page.skipped + ' skipped links or special files';
  await browse([{name: 'My files', ref: root}]);
}

async function browse(next) {
  $('vault').replaceChildren();
  let count = 0;
  const listing = reader.browsePages(next.at(-1).ref, n => { count = n; });
  path = next;
  $('crumbs').replaceChildren();
  path.forEach(({name}, i) => {
    if (i) $('crumbs').append(' / ');
    const button = el('button', name);
    button.onclick = () => run(() => browse(path.slice(0, i+1)));
    $('crumbs').append(button);
  });
  $('entries').replaceChildren();
  async function more() {
    const {value} = await listing.next();
    appendEntries(value || []);
    if (--count > 0) {
      const button = el('button', 'Show more files');
      button.onclick = () => run(async () => { button.remove(); await more(); });
      $('entries').append(button);
    }
  }
  await more();
}

function appendEntries(entries) {
  if (!entries.length) $('entries').textContent = 'Empty folder';
  for (const entry of entries) {
    const row = el('div', '');
    row.className = 'file';
    const dir = entry.type === 'directory';
    const button = el('button', dir ? 'Open' : 'Download');
    button.onclick = () => run(() => dir ? browse([...path, entry]) : download(entry));
    row.append(el('span', entry.name), el('b', dir ? 'Folder' : 'File'), button);
    if (!dir && entry.name === 'vault.srvault.json') {
      const view = el('button', 'View vault');
      view.onclick = () => run(() => viewVault(entry.ref));
      row.append(view);
    }
    $('entries').append(row);
  }
  $('result').textContent = window.showSaveFilePicker ? '' : 'This browser supports downloads up to 64 MiB.';
}

async function viewVault(ref) {
  const panel = $('vault');
  const current = reader;
  panel.replaceChildren();
  let entries;
  try { entries = await readVault(current, ref); }
  catch (error) {
    if (reader === current && error.message === 'This export needs its original vault recovery secret.') {
      panel.append(el('p', error.message));
      return;
    }
    throw error;
  }
  if (reader !== current) return;
  const heading = el('h3', 'Recovered vault');
  const close = el('button', 'Close vault');
  close.onclick = () => panel.replaceChildren();
  const search = el('input', '');
  search.type = 'search';
  search.autocomplete = 'off';
  search.setAttribute('aria-label', 'Search vault entries');
  const list = el('ul', '');
  const render = () => {
    list.replaceChildren();
    const term = search.value.toLowerCase();
    for (const entry of entries.filter(item =>
      item.name.toLowerCase().includes(term) || item.username.toLowerCase().includes(term)).slice(0, 50)) {
      const row = el('li', '');
      const reveal = el('button', 'Reveal password');
      const secret = el('span', '');
      reveal.onclick = () => {
        const show = reveal.textContent === 'Reveal password';
        secret.textContent = show ? entry.password : '';
        reveal.textContent = show ? 'Hide password' : 'Reveal password';
      };
      row.append(el('strong', entry.name), ' ', el('span', entry.username), ' ', reveal, ' ', secret);
      list.append(row);
    }
    if (!list.children.length) list.append(el('li', 'No matching logins.'));
  };
  search.oninput = render;
  render();
  panel.append(heading, close, search, list);
}

async function download({name, ref}) {
  $('result').textContent = '';
  let destination;
  const selected = reader;
  const signal = session.signal;
  const streaming = typeof window.showSaveFilePicker === 'function';
  const maxBytes = streaming ? Infinity : 64 * 1024 * 1024;
  if (streaming) {
    const file = await window.showSaveFilePicker({suggestedName: name});
    signal.throwIfAborted();
    destination = await file.createWritable();
  } else {
    const parts = [];
    let length = 0;
    destination = new WritableStream({
      write(part) {
        length += part.length;
        if (length > maxBytes) throw new RestoreSizeLimit();
        parts.push(part);
      },
      close() {
        const a = el('a', '');
        a.href = URL.createObjectURL(new Blob(parts, {type: 'application/octet-stream'}));
        a.download = name;
        a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 30000);
      },
    });
  }
  try {
    const length = await selected.restore(ref, destination, {maxBytes, signal});
    signal.throwIfAborted();
    $('result').textContent = 'Verified ' + name + ' · ' + size(length);
  } catch (error) {
    if (!(error instanceof RestoreSizeLimit)) throw error;
    $('result').textContent = 'This file exceeds this browser’s 64 MiB download limit. Use a browser with streaming file downloads.';
  }
}
$('versions').onchange = () => run(() => select(Number($('versions').value)));
$('refresh').onclick = () => run(refresh);
$('backup').onclick = () => run(async () => { await api('backup'); await refresh(); });

function changePassphrase(e) {
  e.preventDefault();
  const result = $('rotationResult');
  const current = $('oldPass').value, password = $('newPass').value;
  if (password !== $('repeatPass').value || password === current) {
    result.textContent = 'Choose a different passphrase and enter it twice.';
    return;
  }
  const replaceWrapping = $('replaceWrapping').checked;
  $('rotate').reset();
  run(async () => {
    const {cluster,owner,bundle,revision} = identity;
    result.textContent = 'Checking current passphrase…';
    let change;
    try { change = await rotateAccount(cluster+owner,current,password,bundle,revision+1,replaceWrapping); }
    catch { result.textContent = 'Check your current passphrase and try again.'; return; }
    result.textContent = 'Waiting for the voters and copying the new login…';
    try {
      const {copies} = await api('rotate',{change});
      sessionStorage.setItem('rotation',String(copies));
      location.replace('/');
    } catch {
      result.textContent = 'Change unconfirmed. Keep both passphrases. Sign in again when a majority is available and check which passphrase works.';
    }
  });
}
const copies = sessionStorage.getItem('rotation');
if (copies !== null) {
  sessionStorage.removeItem('rotation');
  $('message').textContent = 'Passphrase changed. Updated ' + copies + ' remote hosts. Sign in with your new passphrase.';
}
