import {addPage, baselineText, replicaFloor} from './coverage-progress.mjs';
// Served only on the private listener. Never store codes or signed transfers in browser storage.
const $ = id => document.getElementById(id);
const wizard = !!$('setup');
let scanEpoch = 0;
let lastObservation, coverageSelection;
let code, state, touch, timer, signPlan, inspectCoverage, plan, scan, tab = 'overview';
const escape = value => String(value).replace(/[&<>"']/g, c =>
  ({'&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'})[c]);
const card = (title, body) => '<section class="card"><h2>' + title + '</h2>' + body + '</section>';
const note = text => '<p class="muted">' + text + '</p>';
const field = (name, title, extra = '') => '<label>' + title + '<input required name="' + name + '" ' + extra + '></label>';
const label = 'maxlength="32" pattern="[a-z]([a-z0-9\\-]{0,30}[a-z0-9])?" title="Use lowercase letters, digits and hyphens. Start with a letter and end with a letter or digit."';
const login = field('name', 'Username', label);
const address = field('address', 'Peer address with port', 'placeholder="nas.example.org:8443"');
const form = (action, title, contents = '', style = 'primary') =>
  '<form id="do-' + action + '" data-action="' + action + '" autocomplete="off">' + contents +
  '<button class="' + style + '">' + title + '</button></form>';
const transfer = (kind, fingerprint) => '<label>' + kind + ' JSON<textarea name="payload" required spellcheck="false" rows="3" placeholder="Paste here or choose a file below"></textarea></label>' +
  '<input type="file" aria-label="Import ' + kind + '" accept=".json,application/json">' +
  (fingerprint ? field('pin', fingerprint + ' fingerprint', 'pattern="[a-f0-9]{64}" maxlength="64" spellcheck="false"') +
    note('Check all 64 characters with the sender using a separate trusted channel.') : '');
const fingerprint = (type, value) => '<p>' + type + ' fingerprint</p><code id="' + type.toLowerCase() + '-pin">' + escape(value) + '</code>';
const bytes = n => n < 1048576 ? n.toLocaleString() + ' B' : n < 1073741824 ?
  (n / 1048576).toFixed(1) + ' MiB' : (n / 1073741824).toFixed(2) + ' GiB';

async function request(action, data = {}) {
  const response = await fetch(wizard ? '/setup' : '/api', {
    method: 'POST', headers: {'Content-Type':'application/json'},
    body: JSON.stringify({op:'admin', action, code, ...data}), signal: AbortSignal.timeout(120000),
  });
  if (response.status === 403) {
    if (!wizard) location.replace('/');
    throw Error('Access denied. Check the installation code and dashboard address.');
  }
  const result = await response.json();
  if (!response.ok) throw Error(result.error || 'Request failed.');
  touch();
  return result;
}

function identity() {
  const {me, root, pin} = state;
  return card('This host', '<p><strong>' + escape(me.name) + '</strong> · ' + escape(me.address) + '</p>' +
    note(me.zone ? 'Zone ' + escape(me.zone) : 'Uses its own account zone') +
    fingerprint('Device', pin) + (root ? fingerprint('Cluster', root) : ''));
}
function invitations() {
  const tickets = state.tickets.map(t =>
    '<div class="worker"><span>' + escape(t.name) + '<br><small>' +
    (t.approved ? 'Approved' : 'Expires ' + new Date(t.expires * 1000).toLocaleString()) +
    '</small></span><button data-revoke="' + escape(t.id) + '">Revoke</button></div>').join('');
  return card('Invite a member', note('Send each invitation privately. The default is 24 hours. Choose a shorter lifetime when the recipient is ready. The invitation is shown once. Share the cluster fingerprint separately.') +
    form('invite', 'Create invitation', login +
      '<label>Expires after<select name="minutes"><option value="1440" selected>24 hours</option>' +
      '<option value="60">1 hour</option><option value="15">15 minutes</option>' +
      '<option value="1">1 minute</option></select></label>') + tickets) +
    card('Approve a device', form('approve', 'Approve claim', transfer('Claim', 'Device')));
}
function setup() {
  if (state.phase === 'new') return '<section class="panel"><div class="eyebrow">Host identity</div><h1>Name this host</h1>' +
    note('Choose a permanent username. Other hosts must be able to reach this peer address.') +
    form('init', 'Create host keys', login + address +
      '<label>Shared zone (optional)<input name="zone" ' + label + '></label>' +
      note('Hosts in the same building should use the same zone. Leave blank for a separate site.')) + '</section>';
  let main = '';
  switch (state.phase) {
    case 'ready':
      main = card('Start a new cluster', note('Only one host creates the cluster. It issues the initial invitations and seals the roster.') +
        form('found', 'Create cluster')) +
        card('Join a cluster', form('claim', 'Create signed claim', transfer('Invitation', 'Cluster')));
      break;
    case 'claimed':
      main = card('Join with the signed roster', note('Send your claim to the inviting host. Verify your device fingerprint separately. After approval, import the signed roster here.') +
        form('install', 'Install roster', transfer('Roster'))) +
        card('Replace a lost claim', note('Use the same cluster and an unexpired invitation.') +
          form('claim', 'Create claim again', transfer('Invitation', 'Cluster'), ''));
      break;
    case 'founder':
      main = invitations() + card('Choose three voters', note('Select three reliable hosts in separate zones. Two must agree to publish changes. To replace one later, both continuing voters must approve.') +
        form('seal', 'Seal initial roster', state.members.map(m =>
          '<label class="choice"><input type="checkbox" name="voters" value="' + escape(m.name) + '">' +
          escape(m.name) + ' · ' + escape(m.zone || 'own zone') + '</label>').join('')));
      break;
    case 'active':
      main = card('Ready to start', note('Give the signed roster to every approved host. Start all voters before creating accounts. Enter this same installation code again at account creation.') +
        form('export', 'Get signed roster', '', '') + form('activate', 'Start host'));
  }
  return title('Host setup') + '<div class="columns"><div class="stack">' + main + '</div>' + identity() + '</div>';
}
function title(heading) {
  return '<div class="heading"><div><div class="eyebrow">' + escape(state.me.name) +
    (state.founder ? ' · Founder' : '') + '</div><h1>' + heading +
    '</h1></div><button data-refresh>Refresh</button></div>';
}
function overview() {
  const {members, workers, voters, retired, local} = state;
  const online = voters.filter(i => workers[i]).length;
  const nodes = members.map((m, i) => {
    const w = workers[i];
    const status = retired.includes(i) ? 'Retired' : w ? 'Online' : 'Unavailable';
    return '<div class="host-row"><div><strong>' + escape(m.name) + (i === local ? ' · you' : '') +
      '</strong><small>' + escape(m.address) + ' · ' + escape(m.zone || 'own zone') +
      '</small></div><span>' + (voters.includes(i) ? 'Voter' : 'Member') +
      '</span><span>' + status + '</span><div>' + (w ? '<small>' + bytes(w.occupied) + ' hosted · ' + bytes(w.temporary) + ' temporary · ' + (w.reserved == null ? 'unknown' : bytes(w.reserved)) + ' reserved · ' + bytes(w.quota) + ' quota' +
        '</small><progress aria-label="Storage used" max="' + Math.max(w.quota, 1) + '" value="' + (w.occupied + w.temporary) + '"></progress>' : '—') + '</div></div>';
  }).join('');
  const versions = $('versions').cloneNode(true);
  versions.id = 'check-version';
  versions.name = 'sequence';
  const selected = [...versions.options].some(option => option.value === coverageSelection)
    ? coverageSelection : $('versions').value;
  for (const option of versions.options) option.defaultSelected = option.value === selected;
  return '<div class="stack">' + card('Cluster hosts', '<p class="badge">' + online + ' of 3 voters reachable</p>' +
    note('Two voters must agree to commit a change. Reachability alone cannot confirm agreement. Verify that zones correspond to separate sites.') + nodes) +
    card('Snapshot health', note('A published version is not proof of current protection. Check remote copies and read encrypted manifests to measure logical file bytes. Offline hosts may hold more copies.') +
      (versions.options.length ? form('coverage', 'Check copies', versions.outerHTML) : 'No published snapshots yet.') +
      '<div id="last-coverage">' + lastCoverage(Number(selected)) + '</div>' +
      '<div id="coverage" aria-live="polite"></div>') + '</div>';
}
function handoff() {
  const {members, voters, retired, prior} = state;
  const eligible = members.filter((_, i) => !voters.includes(i) && !retired.includes(i) && !prior.flat().includes(i));
  const options = list => list.map(m => '<option>' + escape(m.name) + '</option>').join('');
  return card('Replace a voter', note('Both continuing voters must be online. The incoming member must be in a separate zone from each of them. Pause changes and distribute the roster immediately. The outgoing host stays a member.') +
    (eligible.length ? form('replace','Replace voter',
      '<label>Outgoing voter <select name="name">' + options(voters.map(i => members[i])) + '</select></label>' +
      '<label>Incoming member <select name="incoming">' + options(eligible) + '</select></label>' +
      field('confirm','Type the outgoing voter name to confirm'), 'danger') :
      note('Enroll a member who has never voted before starting a handoff.')));
}
function membership() {
  const {members, voters, retired, pending} = state;
  const candidates = members.filter((_, i) => i !== state.local && !voters.includes(i) && !retired.includes(i));
  return '<div class="columns"><div class="stack">' +
    card('Signed roster', note('The running host uses revision ' + state.loaded + '. The saved roster is revision ' + state.revision + '.') +
      note('Give new hosts the signed file. Send it to existing hosts before reloading here. Updated hosts restart and sign users out.') +
        form('send', 'Send to existing hosts') + form('export', 'Get signed roster', '', '') +
      (state.revision !== state.loaded ? form('activate', 'Reload this host') : '') +
      '<details><summary>Import a signed update</summary>' + form('update', 'Save roster', transfer('Roster')) + '</details>') +
    (pending ? card('Unfinished roster change', form('retry', 'Retry change')) : invitations() + handoff() +
      card('Approve a relocation', form('move', 'Approve move', transfer('Move', 'Move'))) +
      (candidates.length ? card('Retire a member', note('Drain storage and verify restores first. Retirement blocks peer access once updates reach each host. It does not erase copies.') +
        form('retire', 'Retire member', '<label>Member <select name="name">' + candidates.map(m =>
          '<option>' + escape(m.name) + '</option>').join('') + '</select></label>' + field('confirm', 'Type the member name to confirm'), 'danger')) : '')) +
    '</div><aside>' + identity() + card('Move this host', note('Stage a new address and TLS certificate. Give the signed request and fingerprint to a member. Keep the old endpoint reachable during the change.') +
      form('prepare', 'Prepare move', address, '')) +
      card('Change this host’s zone', note('Choose the physical site this host occupies. Finish pending backups and drains before the move. Distribute the signed roster, reload and recheck retained snapshot coverage.') +
        form('zone', 'Change zone', '<label>Physical zone<input name="zone" ' + label +
          ' value="' + escape(state.me.zone) + '"></label>' + note('Leave blank for the account’s own zone.') +
          field('confirm', 'Type ' + escape(state.me.name) + ' to confirm'))) + '</aside></div>';
}
function retention() {
  const {expired, count, rolling, scheduled, committing, status} = state.retention;
  return card('Snapshot retention',
    note((count - expired) + ' available · ' + expired + ' expired. All snapshots are kept unless you schedule an expiration.') +
    (rolling ? note('Automatically keep the newest ' + rolling.keep + ' snapshots. Each batch gets ' + rolling.grace/60 + ' minutes of grace.') : '') +
    (rolling || scheduled || committing ? '<p id="scheduled">' + (committing ? 'Waiting for the voting majority to finish expiration.' :
      !scheduled ? 'Waiting for more snapshots.' : 'Snapshots up to #' + scheduled.through + ' are scheduled to expire after ' + new Date(scheduled.due * 1000).toLocaleString() + '.') + '</p>' +
      (committing ? '' : form('cancel',rolling ? 'Disable policy and cancel pending expiration' : 'Cancel expiration','','')) + note(escape(status)) :
        form('retention','Preview expiration',field('keep','Keep this many newest snapshots','type="number" min="1" max="1000000000"') +
          field('grace','Grace period in minutes','type="number" min="1" max="525600" value="10080"') +
          '<label class="choice"><input name="recurring" type="checkbox">Repeat automatically as new backups arrive</label>', '') +
        '<div id="expiration-preview"></div>'));
}
function contribution(worker, reserved) {
  const title = 'Local contribution';
  if (!worker) return card(title, note('Storage measurements unavailable. Refresh or check this host’s logs.'));
  const {occupied, temporary, quota, free} = worker;
  const measure = (key, label, n) => '<dt>' + label + '</dt><dd><data id="contribution-' + key +
    '" value="' + n + '">' + n.toLocaleString() + ' B</data></dd>';
  return card(title, '<dl class="contribution">' +
    measure('used', 'Charged to quota', occupied + temporary) +
    measure('stored', 'Stored files and directories', occupied) +
    measure('staging', 'Temporary writes', temporary) +
    (Number.isSafeInteger(reserved) ? measure('reserved', 'Reserved for active writes', reserved) :
      '<dt>Reserved for active writes</dt><dd>Unavailable</dd>') +
    measure('quota', 'Storage quota', quota) +
    measure('free', 'Filesystem space available', free) + '</dl>' +
    note('Quota charges include filesystem blocks and retained evidence, not the size of your backed-up files. Filesystem space can be shared with other apps. Reservations can overlap temporary writes. Don’t add them to the disk charge. New writes may be refused even when there is space left.'));
}
function storageObservation(result) {
  const title = 'Local storage audit';
  if (!result) return card(title, note('No completed local audit is available. Check this host’s logs.'));
  const labels = {orphan:'Unclaimed ciphertext', missing:'Missing claimed objects',
    corrupt:'Integrity problems', unexpected:'Unexpected files'};
  const scope = result.scope === 'sweep' ? 'Background sweep completed' : 'Startup audit completed';
  return card(title, '<p id="storage-audit-summary">' + scope + ' ' +
    escape(new Date(result.at * 1000).toLocaleString()) + '</p>' +
    '<dl class="contribution">' + Object.entries(labels).map(([key, label]) =>
      '<dt>' + label + '</dt><dd id="storage-audit-' + key + '">' +
      (Number.isSafeInteger(result[key]) ? result[key] : 'Unavailable') + '</dd>').join('') + '</dl>' +
    note('These are observations from the last completed local check, not live recovery or replica counts. Unclaimed ciphertext stays on disk and can also have an integrity problem. Don’t delete it based on this report.'));
}
function storage() {
  const {me, interval, maximum, quota, custom, local, voters, drain} = state;
  return '<div class="columns"><div class="stack">' + contribution(state.workers[local], state.localReserved) + storageObservation(state.localStorageObservation) + card('Storage and backups',
    note('This host can offer up to ' + bytes(maximum) + ' under its Docker configuration. A lower quota limits new writes. Existing data stays in place.') +
    form('save', 'Save settings', field('quota', 'Storage quota in bytes', 'type="number" min="0" max="' + maximum + '" value="' + quota + '"') +
      field('interval', 'Backup interval in seconds', 'type="number" min="0" max="31536000" value="' + interval + '"') +
      note('Use 60 seconds to one year, or 0 for startup and manual backups only.') +
      note('Peer transfers in KiB/s, shared across backups, repairs and restores. Use 0 for unlimited or at least 128.') +
      ['upload','download'].map(k => field(k,k === 'upload' ? 'Upload limit' : 'Download limit','type="number" min="0" max="1048576" value="' + state[k] + '"')).join('') +
      '<label class="choice"><input name="balance" type="checkbox" ' + (state.balance ? 'checked' : '') + '>Automatically rebalance when over quota</label>' +
      note('A non-voter can release one allocation per pass after two voters verify replacement copies. Zero quota requests a full drain when enabled.') +
      '<label class="choice"><input name="smooth" type="checkbox" ' + (state.smooth ? 'checked' : '') + '>Balance healthy copies and remove verified excess copies</label>' +
      note('Within quota, a non-voter waits at least six hours before moving a copy to a less full voter or releasing an extra copy. Two voters must verify the bytes and a majority must approve.') +
      note('Moved since startup · ' + state.balanceStatus.moved + '. ' + escape(state.balanceStatus.message))) +
    (custom ? form('defaults', 'Use Docker defaults', '', '') : '')) +
    retention() + (voters.includes(local) ? card('Protected voter', note('Replace this voter before draining or retiring it.')) :
      card('Drain storage', note('Set quota to zero first. A drain can remove local allocations only after verifying replacement copies on two eligible voters and committing each release. Unverified data stays here.') +
        form('preview', 'Preview drain', '', '') +
        (quota === 0 ? form('drain', 'Drain this host', field('confirm', 'Type ' + escape(me.name) + ' to confirm'), 'danger') : '') +
        (drain ? '<p id="drain-result">' + escape(drain) + '</p>' + note('Refresh for the latest result.') : ''))) +
    '</div>' + identity() + '</div>';
}

function render() {
  scanEpoch++;
  scan = null;
  const nav = ['overview','membership','storage'].map(name =>
    '<button data-tab="' + name + '" aria-pressed="' + (tab === name) + '">' +
    name[0].toUpperCase() + name.slice(1) + '</button>').join('');
  $('admin').innerHTML = '<div id="notice" role="status"></div><div id="transfer" hidden></div>' +
    (wizard ? setup() : title('Manage cluster') + '<nav aria-label="Cluster administration">' + nav + '</nav>' +
      (state.loaded !== state.revision ? '<p class="badge">New roster saved. Open Membership to distribute and reload it.</p>' : '') +
      ({overview, membership, storage})[tab]());
}
function downloadText(contents, filename, type) {
  const a = document.createElement('a');
  const url = URL.createObjectURL(new Blob([contents], {type}));
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}
function output(action, result) {
  const kind = ({invite:'Invitation', claim:'Claim', prepare:'Move'})[action] || 'Roster';
  const box = $('transfer');
  box.hidden = false;
  box.className = 'card';
  box.innerHTML = '<div class="tools"><h2>' + kind + '</h2><button data-dismiss>Dismiss</button></div>' +
    (action === 'invite' ? note('Save this invitation before continuing. Anyone with a copy can claim it.') : '') +
    (result.pin ? fingerprint('Move', result.pin) : '') +
    '<textarea readonly id="transfer-text" aria-label="Signed transfer" rows="4"></textarea>' +
    '<div class="actions"><button data-copy>Copy</button><button data-download>Download JSON</button></div>';
  $('transfer-text').value = result.output;
  box.querySelector('[data-download]').onclick = () => {
    downloadText(result.output, 'spareroom-' + kind.toLowerCase() + '.json', 'application/json');
  };
  box.querySelector('[data-copy]').onclick = async e => {
    const button = e.currentTarget;
    try {
      await navigator.clipboard.writeText(result.output);
      button.textContent = 'Copied';
    } catch { $('transfer-text').select(); }
  };
  box.querySelector('[data-dismiss]').onclick = () => { box.replaceChildren(); box.hidden = true; };
  box.scrollIntoView({block:'start'});
}
function rebuildEstimate(objects, lost) {
  let needed = 0;
  const workers = state.workers.flatMap((worker, i) => worker && state.eligible[i] && state.zones[i] !== lost ?
    [{zone: state.zones[i], free: worker.headroom ?? 0, known: worker.headroom != null}] : []);
  const headroom = workers.reduce((sum, worker) => sum + worker.free, 0);
  let missing = false, noRoom = false;
  for (const object of objects.values()) {
    const surviving = object.zoneIds.filter(zone => zone !== lost);
    if (!surviving.length) missing = true;
    if (surviving.length === 1) {
      needed += object.bytes;
      if (!workers.some(w => w.zone !== surviving[0] && w.free >= object.bytes)) noRoom = true;
    }
  }
  if (missing) return 'Rebuild blocked on checked copies. An object has no verified survivor.';
  if (needed === 0) return 'Two verified zones remain for every checked object.';
  if (workers.some(w => !w.known)) return bytes(needed) + ' to copy · some capacity readings unavailable.';
  const reason = noRoom || headroom < needed ? 'Insufficient observed capacity or zone diversity.' :
    'Placement and reservations still need confirmation.';
  return bytes(needed) + ' to copy · ' + bytes(headroom) + ' reported headroom. ' + reason;
}
function protectionSample(floor) {
  return ({
    0: 'Some required objects had no verified remote copy.',
    1: 'Recoverable at the check: every required object had a verified remote copy, but some had only one zone.',
    2: 'Protected at the check: every required object had verified copies in at least two remote zones.',
  })[floor] ?? 'Protection was not verified for the complete snapshot.';
}
function lastCoverage(sequence) {
  const value = lastObservation;
  if (!value || value.sequence !== sequence || value.revision !== state.loaded ||
      state.loaded !== state.revision) return '';
  const {checked, counts, unknown, floor} = value;
  return note('Last sampled result for snapshot #' + sequence + ' (' +
    escape(new Date(checked * 1000).toLocaleString()) + '): ' +
    bytes(counts[2]) + ' in two or more zones, ' + bytes(counts[1]) + ' in one zone, ' +
    bytes(counts[0]) + ' without a verified copy on the full path.' +
    (unknown ? ' Partial totals.' : '') + ' ' + protectionSample(floor) + ' Run a new check for current observations.');
}

async function check() {
  const sequence = Number($('check-version').value);
  coverageSelection = String(sequence);
  $('last-coverage').innerHTML = lastCoverage(sequence);
  const output = $('coverage');
  scan = null;
  const epoch = ++scanEpoch;
  let progress = null;
  const objects = new Map();
  let offset = 0, total, checked, firstCheck;
  do {
    output.textContent = 'Checking remote copies · ' + offset + ' objects checked';
    const page = await request('coverage', {sequence, offset, ...(progress ? {view: progress.view} : {})});
    if (epoch !== scanEpoch) return;
    progress = addPage(progress, offset, page);
    total = page.total;
    checked = page.checked;
    firstCheck ??= page.started;
    for (const object of page.objects) objects.set(object.id, object);
    offset = progress.checked;
  } while (offset < total);
  output.textContent = 'Reading snapshot manifests…';
  const zones = [...new Set(state.zones)];
  const {bytes: counts, readable, unknown} = await inspectCoverage(sequence, objects, zones);
  if (epoch !== scanEpoch) return;
  scan = progress;
  const floor = replicaFloor(objects, unknown);
  lastObservation = {sequence, revision:state.loaded, checked, counts, unknown, floor};
  $('last-coverage').replaceChildren(); // The fresh, detailed result follows.
  const zoneName = zone => {
    const names = state.members.filter((member, i) => state.zones[i] === zone && !member.zone).map(m => m.name);
    return escape(names.length ? names.join(', ') + ' (owner zone)' : zone);
  };
  const rows = [...objects.values()];
  output.innerHTML = '<h3>Snapshot #' + sequence + '</h3>' + note('Remote checks from ' +
    new Date(firstCheck * 1000).toLocaleTimeString() + ' to ' + new Date(checked * 1000).toLocaleString() + '.') +
    '<p id="protection-sample" class="muted">' + protectionSample(floor) + ' This is not a restore test.</p>' +
    '<p><strong>' + bytes(counts[2]) + '</strong> in two or more zones · ' + bytes(counts[1]) +
    ' in one zone · ' + bytes(counts[0]) + ' with no verified copy on the full path</p>' +
    (unknown ? note('Partial totals. Unknown size for ' + unknown + ' unreadable manifests or invalid ranges.') : '') +
    '<h3>Simulated zone loss</h3>' + note('Readable bytes assume an unlocked account, a surviving gateway and access to the snapshot index. Rebuild estimates use the host capacity shown above.') +
    zones.map((zone, i) => '<p><strong>' + zoneName(zone) + ' lost</strong> · ' + bytes(readable[i]) +
      ' readable<br><small>' + rebuildEstimate(objects, zone) + '</small></p>').join('') +
    (baselineText(scan) ? '<button data-baseline>Download baseline IDs</button>' +
      note('Keep this rehearsal file private. It lists ciphertext IDs, not a restore result.') : '') +
    '<details><summary>Replica locations for ' + rows.length + ' encrypted objects</summary><div id="copy-rows"></div></details>';
  // Limit rendered rows for large snapshots. Keep the logical totals for the full scan.
  function renderPage(start) {
    const container = $('copy-rows');
    container.innerHTML = rows.slice(start, start + 16).map(o =>
      '<div class="worker"><code title="' + escape(o.id) + '">' + escape(o.id.slice(0, 12)) +
      '…</code> ' + bytes(o.bytes) + '<span>' + escape(o.copies.join(', ') || 'No verified copies') +
      '</span><strong>' + o.zones + ' zones</strong></div>').join('');
    for (const [index,label] of [[start - 16,'Previous objects'], [start + 16,'Next objects']]) {
      if (index < 0 || index >= rows.length) continue;
      const button = document.createElement('button');
      button.textContent = label;
      button.onclick = () => renderPage(index);
      container.append(button);
    }
  }
  renderPage(0);
}
async function restart() {
  $('admin').innerHTML = '<section class="panel"><h1>Starting host…</h1><p>Sign in again when the dashboard opens.</p></section>';
  await new Promise(resolve => setTimeout(resolve, 1800));
  for (let i = 0; i < 30; i++) {
    try {
      const response = await fetch('/healthz', {cache:'no-store', signal:AbortSignal.timeout(2000)});
      if ((await response.text()).trim() === 'ok') return location.replace('/');
    } catch { /* The listener is restarting. */ }
    await new Promise(resolve => setTimeout(resolve, 1000));
  }
  throw Error('Host has not restarted yet. Check its Docker logs and reload the page.');
}
async function perform(fn) {
  if ($('admin').inert) return;
  $('admin').inert = true;
  $('admin').setAttribute('aria-busy', 'true');
  $('message').textContent = '';
  try { await fn(); }
  catch (e) {
    $('message').textContent = e.message;
    $('message').scrollIntoView({block:'center'});
  } finally {
    $('admin').inert = false;
    $('admin').removeAttribute('aria-busy');
  }
}
async function refresh() {
  state = await request('info');
  render();
}
async function apply(action, data) {
  if (action === 'unlock') {
    code = data.code;
    await refresh();
    $('logout').hidden = false;
    return;
  }
  if (action === 'coverage') {
    try { await check(); }
    catch (error) {
      $('coverage').textContent = 'Scan incomplete. Run Check copies to retry.';
      throw error;
    }
    return;
  }
  if (action === 'seal') {
    if (data.voters.length !== 3) throw Error('Choose exactly three voters.');
    const zones = state.members.filter(m => data.voters.includes(m.name)).map(m => m.zone || '@' + m.name);
    if (new Set(zones).size !== 3) throw Error('Choose voters in three distinct zones.');
  }
  if (action === 'retention') {
    plan = await request('retention', {recurring:data.recurring === 'on', keep:Number(data.keep), grace:Number(data.grace) * 60});
    $('expiration-preview').innerHTML = '<p class="badge">' + (plan.through < plan.first ? 'No snapshots eligible yet' : 'Expire #' + plan.first + ' through #' + plan.through) +
      ' · ' + bytes(plan.bytes) + ' in ' + plan.objects + ' unshared objects before replication</p>' +
      note((plan.policy ? 'Automatically expire older snapshots each time more than ' + plan.policy.keep + ' remain, with ' + plan.grace/60 + ' minutes of grace per batch.' : 'This one-time action keeps later backups and shared chunks.') + ' Cancel during the grace period. Once committed, expiration is permanent. Sign within 30 seconds or preview again.') +
      form('expire', 'Schedule expiration', field('confirm','Type ' + escape(state.me.name) + ' to confirm') +
        field('password','Confirm passphrase','type="password" autocomplete="current-password"'), 'danger');
    $('expiration-preview').scrollIntoView({block:'center'});
    return;
  }
  if (action === 'expire') {
    $('do-expire').reset();
    try { data = {...await signPlan(plan, data.password), confirm:data.confirm}; }
    catch { throw Error('Unable to authorize expiration. Verify your passphrase and preview again.'); }
  }
  if (action === 'save') {
    data.balance = data.balance === 'on';
    data.smooth = data.smooth === 'on';
    data.quota = Number(data.quota);
    for (const k of ['upload','download']) {
      data[k] = Number(data[k]);
      if (data[k] && data[k] < 128) throw Error('Choose 0 or at least 128 KiB/s.');
    }
    data.interval = Number(data.interval);
    if (!Number.isSafeInteger(data.quota)) throw Error('Enter a whole number of bytes.');
    if (data.interval && data.interval < 60) throw Error('Choose 0 or at least 60 seconds.');
  }
  const result = action === 'defaults' ? await request('save', {defaults:true}) : await request(action, data);
  if (action === 'activate') return restart();
  if (result.output) output(action, result);
  if (action === 'send') {
    $('notice').textContent = result.failed.length ? 'Give the roster manually or retry for ' + result.failed.join(', ') :
      'Existing hosts accepted the roster. Reload this host if its revision changed.';
  } else {
    // Preserve one-time outputs even if the subsequent status request fails.
    const transfer = $('transfer');
    await refresh();
    if (result.output) $('transfer').replaceWith(transfer);
    else $('notice').textContent = ({save:'Settings saved.', defaults:'Docker defaults restored.',
      approve:'Device approved.', revoke:'Invitation revoked.', update:'Roster saved.',
      cancel:'Expiration canceled.', expire:'Expiration scheduled.', preview:'Preview started.', drain:'Drain started.'})[action] || '';
  }
  window.scrollTo(0,0);
}
$('admin').onsubmit = event => {
  event.preventDefault();
  const action = event.target.dataset.action;
  const fields = new FormData(event.target);
  const data = Object.fromEntries(fields);
  if (action === 'seal') data.voters = fields.getAll('voters');
  perform(() => apply(action, data));
};
$('admin').onchange = event => {
  const input = event.target;
  if (input.id === 'check-version') {
    scanEpoch++;
    scan = null;
    coverageSelection = input.value;
    $('last-coverage').innerHTML = lastCoverage(Number(input.value));
    $('coverage').replaceChildren();
  }
  if (input.type !== 'file' || !input.files.length) return;
  perform(async () => {
    const file = input.files[0];
    if (file.size > 1048576) throw Error('Signed files must be at most 1 MiB.');
    input.form.elements.payload.value = await file.text();
  });
};
$('admin').onclick = e => {
  const data = e.target.dataset;
  if (data.tab) { tab = data.tab; render(); }
  if ('baseline' in data) {
    const contents = baselineText(scan);
    if (contents) downloadText(contents, 'baseline.ids', 'text/plain');
  }
  if (data.revoke) perform(() => apply('revoke', {pin:data.revoke}));
  if ('refresh' in data) perform(refresh);
};
if (wizard) {
  touch = () => {
    clearTimeout(timer);
    timer = setTimeout(() => location.reload(), 600000);
  };
  $('origin').textContent = location.origin;
  $('logout').onclick = () => location.reload();
  window.addEventListener('pageshow', e => { if (e.persisted) location.reload(); });
  $('continue').onclick = () => {
    $('gate').hidden = true;
    $('admin').innerHTML = '<section class="panel"><div class="eyebrow">Private setup</div><h1>Unlock installation</h1>' +
      note('Use the unique code you set for this host in Docker.') +
      form('unlock', 'Continue', field('code', 'Installation code', 'type="password" minlength="24" maxlength="128"')) + '</section>';
    $('admin').querySelector('input').focus();
  };
}
export function mount(expire, refreshBackups, authorize, inspect) {
  lastObservation = coverageSelection = undefined;
  inspectCoverage = inspect;
  signPlan = authorize;
  touch = expire;
  $('manage').hidden = false;
  $('manage').onclick = () => {
    if ($('admin').inert) return;
    const open = $('admin').hidden;
    $('workspace').hidden = open;
    $('admin').hidden = !open;
    $('manage').textContent = open ? 'My backups' : 'Manage';
    $('admin').replaceChildren();
    if (open) perform(refresh);
    else refreshBackups();
  };
}
