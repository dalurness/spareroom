// Disposable five-host acceptance test. No private credentials cross host boundaries.
import assert from 'node:assert/strict';
import {execFile, execFileSync, spawnSync} from 'node:child_process';
import {createHash,randomBytes} from 'node:crypto';
import {chmodSync, mkdirSync, readFileSync, rmSync, writeFileSync, unlinkSync} from 'node:fs';
import {setTimeout as delay} from 'node:timers/promises';
import {resolve} from 'node:path';
import {chromium} from 'playwright-core';
import {recoveryProxy} from './recovery-proxy.mjs';

const prefix = 'srhosts' + randomBytes(5).toString('hex');
const hosts = ['alice','bob','carol','dan','eve'];
const all = hosts.map((_, i) => i);
const others = all.slice(1);
const initial = [0,1,2,3];
const cappedWorkers = new Set();
let draining = false;
let httpsRecovery;
const candidateImage = process.env.SPAREROOM_TEST_IMAGE || 'spareroom:host';
let runningImage = process.env.SPAREROOM_UPGRADE_FROM || candidateImage;
function live(i,args,input,fail) {
  return compose(i,['exec','-T','node','sh','/app/host.sh',...args],input,fail);
}
async function expand({root,pins,roster}) {
  const offer=live(0,['invite','eve']).stdout;
  const claim=cli(4,['claim',root],offer).stdout;
  const next=live(0,['approve',pins[4]],claim).stdout;
  const fake=JSON.parse(next);
  delete fake.edits[0].votes[0];
  fake.edits[0].votes={};
  live(1,['update'],JSON.stringify(fake),true);
  for(const i of initial.slice(1)) live(i,['update'],next);
  cli(4,['install'],next);
  for(const i of initial) compose(i,['restart','-t','1','node']);
  compose(4,['up','-d','--no-build']);
  await delay(6000);
  live(1,['update'],roster,true);
  const move=live(4,['prepare-move',router+':9010','eve']);
  const moved=live(0,['move',fingerprint(move)],move.stdout).stdout;
  for(const i of others) live(i,['update'],moved);
  for(const i of all) compose(i,['restart','-t','1','node']);
  await delay(6500);
  live(0,['retire','bob'],undefined,true);
  console.log('Quorum enrollment, tamper rejection, rollback rejection, TLS relocation and voter retirement guard passed.');
}
const router = prefix + 'router';
const project = i => prefix + i;
const name = i => project(i) + '-node-1';
const path = i => resolve('target',prefix,hosts[i]);
const origin = (i,readOnly=false) => readOnly&&i===3&&httpsRecovery ? httpsRecovery.origin
  : 'http://localhost:' + ((readOnly?18600:18400)+i);
const contents = i => Buffer.from('Private file on ' + hosts[i]);
console.log('Testing',prefix);
function docker(args, env = {}, input, fail = false) {
  const p = spawnSync('docker', args, {env:{...process.env,...env},encoding:'utf8',input,timeout:90000});
  if (p.error || p.status===null || (fail!=='either' && (fail ? !p.status : p.status!==0))) {
    throw Error('Unexpected docker result: '+(p.error?.message??p.stderr.slice(-1400)));
  }
  return p;
}
function composeCommand(i, args) {
  return [['compose','-p',project(i),'-f','compose.host.yaml','-f','compose.volume.yaml','-f','compose.recovery.yaml',...args], {
    SPAREROOM_QUOTA_BYTES:cappedWorkers.has(i)||(i===4&&draining)?'0':'10737418240',
    SPAREROOM_SOURCE:path(i), SPAREROOM_BIND:'127.0.0.1',SPAREROOM_IMAGE:runningImage,
    SPAREROOM_RECOVERY_PORT:String(18600+i), SPAREROOM_RECOVERY_ORIGIN:origin(i,true),
    SPAREROOM_PORT:String(18400+i), SPAREROOM_PEER_PORT:String(18500+i), SPAREROOM_INTERVAL:'0',
  }];
}
function compose(i, args, input, fail) {
  const [command,env]=composeCommand(i,args);
  return docker(command,env,input,fail);
}
function startDrain(i) {
  const [command,env]=composeCommand(i,['exec','-T','node','sh','/app/host.sh','drain','apply']);
  return new Promise((resolve,reject) => {
    execFile('docker',command,{env:{...process.env,...env},timeout:90000},(error,stdout,stderr) => {
      if (error && !Number.isInteger(error.code)) reject(error);
      else resolve({status:error?.code??0,stdout,stderr});
    });
  });
}
function cli(i, args, input, fail) {
  return compose(i,['run','--no-deps','--rm','-T','node',...args],input,fail);
}
const fingerprint = p => p.stderr.match(/fingerprint ([a-f0-9]{64})/)[1];
function enroll() {
  const pins = hosts.map((login,i) => {
    mkdirSync(path(i));
    writeFileSync(path(i)+'/'+login+'.txt', contents(i));
    writeFileSync(path(i)+'/large.bin',Buffer.alloc(4194305,i+1));
    return fingerprint(cli(i,['init',login,router+':'+(9000+i)]));
  });
  const root = fingerprint(cli(0,['found']));
  assert.equal(JSON.parse(cli(0,['cluster-fingerprint']).stdout),root);
  for (const i of initial.slice(1)) {
    if (i===1) {
      const revoked=cli(0,['invite',hosts[i]]);
      const signed=cli(i,['claim',root],revoked.stdout).stdout;
      cli(0,['revoke',revoked.stderr.match(/Invitation ID ([a-f0-9]{64})/)[1]]);
      cli(0,['approve',pins[i]],signed,true);
    }
    const offer = cli(0,['invite',hosts[i]]).stdout;
    if (i === 1) cli(i,['claim','0'.repeat(64)],offer,true);
    const claim = cli(i,['claim',root],offer).stdout;
    if (i === 1) cli(0,['approve',pins[2]],claim,true);
    cli(0,['approve',pins[i]],claim);
    if (i === 1) cli(0,['approve',pins[i]],claim.replace('"signature"','"invalid"'),true);
  }
  const roster = cli(0,['seal']).stdout;
  cli(1,['install'],roster.replace('alice','mallory'),true);
  for (const i of initial.slice(1)) cli(i,['install'],roster);
  return {root,pins,roster};
}

// This TCP forwarder has no TLS keys. Each host sees a different network.
function network() {
  const relays = hosts.map((_,i)=>[9000+i,name(i)]);
  relays.push([9010,name(4)]);
  const code = readFileSync(new URL('./relay.cjs',import.meta.url),'utf8')
    + '\nmodule.exports.listen(JSON.parse(process.argv[1]));';
  docker(['run','--name',router,'--network',project(0)+'_default','-d','node:22-alpine','node','-e',code,JSON.stringify(relays)]);
  for (const i of others) docker(['network','connect',project(i)+'_default',router]);
  for (const i of initial) compose(i,['up','-d','--no-build']);
}

async function waitForNode(i) {
  const url=origin(i)+'/healthz';
  const deadline=Date.now()+30000;
  let detail='not ready';
  do {
    try {
      const response=await fetch(url,{cache:'no-store',signal:AbortSignal.timeout(1500)});
      if (response.ok && (await response.text()).trim()==='ok') return;
      detail='HTTP '+response.status();
    } catch (error) {
      detail=error.cause?.code??error.message;
    }
    await delay(300);
  } while (Date.now()<deadline);
  throw Error('Node did not start at '+url+': '+detail);
}

const credentials = hosts.map(()=>randomBytes(32).toString('hex'));
let browser;
async function login(i, owner, setup=false, readOnly=false, observe) {
  const page = await browser.newPage();
  if (observe) page.on('request', observe);
  page.setDefaultTimeout(35000);
  page.on('pageerror',e=>console.log(e.message));
  const destination = origin(i,readOnly);
  const pathOf = request => new URL(request.url()).pathname;
  page.on('response', response => {
    if (!response.ok()) {
      const req = response.request();
      console.log(response.status(),pathOf(req),req.method()==='POST' ? req.postDataJSON()?.op : '');
    }
  });
  page.on('requestfailed', req => console.log('Browser request failed:',pathOf(req),req.failure()?.errorText));
  await page.addInitScript(()=>{delete window.showSaveFilePicker;});
  const navigation = await page.goto(destination);
  assert.ok(navigation?.ok(), 'The gateway warning document did not load');
  // Do not interact with the static warning before the module displays
  // the exact gateway origin and wires up the consent control.
  await page.waitForFunction(expected => document.getElementById('origin')?.textContent === expected, destination);
  assert.equal(await page.locator('input').count(),0);
  await page.click('#continue');
  await page.waitForSelector('#user');
  if (setup) {
    const code=compose(i,['exec','-T','node','cat','/state/setup']).stdout.trim();
    await page.fill('#code',code);
    await page.fill('#confirm',credentials[i]);
  } else {
    if(await page.isVisible('#existing')) await page.click('#existing');
    await page.fill('#user',hosts[owner]);
  }
  await page.fill('#pass',credentials[owner]);
  await page.click('#submit');
  await page.waitForSelector('#workspace');
  if (setup) await page.locator('#job').filter({hasText:'Complete'}).waitFor();
  await page.locator('.file').filter({hasText:hosts[owner]+'.txt'}).waitFor();
  assert.equal(await page.isVisible('#backup'),i===owner&&!readOnly);
  assert.equal(await page.locator('#rotate').count(),i===owner&&!readOnly ? 1 : 0);
  return page;
}
async function download(page,owner,expected=contents(owner)) {
  const next=page.waitForEvent('download');
  await page.locator('.file').filter({hasText:hosts[owner]+'.txt'}).getByRole('button').click();
  assert.deepEqual(readFileSync(await (await next).path()),expected);
}
async function request(page,i,data,readOnly=false) {
  return page.request.post(origin(i,readOnly)+'/api',{headers:{origin:origin(i,readOnly)},data});
}
async function quotaPause(owner) {
  // Keep all voters reachable and only one remote worker able to admit
  // bytes. This isolates lack of capacity from the separate quorum drill.
  const capped=[1,3,4];
  const workerInventory=i=>compose(i,[
    'exec','-T','node','find','/storage/chunks','-type','f',
  ]).stdout.trim().split('\n').sort();
  for (const i of capped) {
    cappedWorkers.add(i);
    compose(i,['up','-d','--no-build','--timeout','1']);
  }
  const ownerState=async()=>{
    const response=await request(owner,0,{op:'status'});
    assert.equal(response.status(),200);
    return response.json();
  };
  let seen;
  const deadline=Date.now()+35000;
  do {
    seen=await ownerState();
    if (capped.every(i=>seen.workers[i]?.quota===0) &&
        [0,1,2].every(i=>seen.workers[i]) && seen.workers[2].quota>0) break;
    await delay(800);
  } while (Date.now()<deadline);
  assert.ok([0,1,2].every(i=>seen.workers[i]),'All three voters remain reachable');
  assert.ok(seen.workers[2].quota>0,'A remote worker must still accept new bytes');
  assert.deepEqual(capped.map(i=>seen.workers[i]?.quota),[0,0,0]);
  const before=seen.pages;
  assert.ok(before.length>0);
  const inventory=capped.map(workerInventory);

  const file=resolve(path(0),'quota-check.txt');
  const expected=Buffer.from('Two independent workers are required for these new bytes.');
  writeFileSync(file,expected,{flag:'wx'});
  await owner.click('#backup');
  await owner.locator('#job').filter({hasText:'fewer than two verified writes'}).waitFor();
  assert.deepEqual((await ownerState()).pages,before);
  assert.match(await owner.locator('#zones').textContent(),/^1 remote zone under quota · 3 of 3 voters online/);
  for (const i of capped) {
    const row=owner.locator('#workers .worker').filter({hasText:hosts[i]});
    assert.equal(await row.getByText('Online',{exact:true}).count(),1);
    assert.equal(await row.getByText('New writes disabled',{exact:true}).count(),1);
  }
  assert.deepEqual(capped.map(workerInventory),inventory,
    'A zero quota must not accept new chunks or delete existing copies');

  const readOnly=await login(3,0,false,true);
  await download(readOnly,0);
  assert.equal(await readOnly.locator('.file').filter({hasText:'quota-check.txt'}).count(),0);
  await readOnly.close();

  for (const i of capped) {
    cappedWorkers.delete(i);
    compose(i,['up','-d','--no-build','--timeout','1']);
  }
  const readyDeadline=Date.now()+35000;
  do {
    seen=await ownerState();
    if (capped.every(i=>seen.workers[i]?.quota>0)) break;
    await delay(800);
  } while (Date.now()<readyDeadline);
  assert.ok(capped.every(i=>seen.workers[i]?.quota>0),'Contributed capacity restored');
  await owner.click('#backup');
  await owner.waitForFunction(n=>document.querySelectorAll('#versions option').length===n+1,
    before.length,{timeout:55000});
  const selected=owner.waitForEvent('download');
  await owner.locator('.file').filter({hasText:'quota-check.txt'}).getByRole('button').click();
  assert.deepEqual(readFileSync(await (await selected).path()),expected);
  unlinkSync(file);
  console.log('Quota exhaustion blocked the new snapshot while old recovery stayed readable; restoring capacity allowed publication.');
}
async function returningWorkerCatchUp(owner) {
  const returning=4;
  const device=JSON.parse(compose(0,['exec','-T','node','cat','/state/host.json']).stdout).device;
  assert.equal(device.length,16);
  const dir='/state/history/'+Buffer.from(device).toString('hex');
  const indexes=i=>compose(i,[
    'exec','-T','node','find',dir,'-maxdepth','1','-type','f','-name','*.json','-exec','sha256sum','{}','+',
  ]).stdout.trim().split('\n').filter(Boolean).sort((a,b)=>a.split(' ').at(-1).localeCompare(b.split(' ').at(-1)));
  // Explicitly sync once before the outage so the budget has a known baseline.
  const baseline=await login(returning,0,false,true);
  await download(baseline,0);
  await baseline.close();
  const before=indexes(0);
  assert.ok(before.length>0);
  assert.deepEqual(indexes(returning),before);
  compose(returning,['stop','-t','1','node']);

  const file=resolve(path(0),'catch-up.txt');
  const sample=n=>Buffer.from('Signed history catch-up fixture version '+n);
  for (let added=1;added<=9;added++) {
    writeFileSync(file,sample(added));
    assert.equal((await request(owner,0,{op:'backup'})).status(),200);
    const deadline=Date.now()+40000;
    let status;
    do {
      const result=await request(owner,0,{op:'status'});
      assert.equal(result.status(),200);
      status=await result.json();
      if (status.job==='Complete'&&status.pages.length===before.length+added) break;
      assert.ok(!status.job.startsWith('Backup paused:'),status.job);
      await delay(500);
    } while (Date.now()<deadline);
    assert.equal(status.job,'Complete');
    assert.equal(status.pages.length,before.length+added);
  }
  const expected=indexes(0);
  assert.equal(expected.length,before.length+9);
  assert.deepEqual(expected.slice(0,before.length),before);

  compose(returning,['start','node']);
  await waitForNode(returning);
  // Do not use this worker's browser or admin API until both phases have
  // passed. Those routes may request immediate synchronization themselves.
  const deadline=Date.now()+145000;
  let sawFirstTick=false;
  let actual=[];
  do {
    actual=indexes(returning);
    assert.deepEqual(actual,expected.slice(0,actual.length));
    if (actual.length===before.length+8) sawFirstTick=true;
    if (actual.length===expected.length) break;
    await delay(1500);
  } while (Date.now()<deadline);
  assert.ok(sawFirstTick,'Expected eight durable pages before the final page arrived');
  assert.deepEqual(actual,expected);
  const restored=await login(returning,0,false,true);
  const selected=restored.waitForEvent('download');
  await restored.locator('.file').filter({hasText:'catch-up.txt'}).getByRole('button').click();
  assert.deepEqual(readFileSync(await (await selected).path()),sample(9));
  await restored.close();
  unlinkSync(file);
  console.log('Returning worker installed eight signed indexes, then the ninth, and restored the latest file.');
}

try {
  mkdirSync('target',{recursive:true});
  mkdirSync(resolve('target',prefix));
  httpsRecovery=await recoveryProxy(18603);
  const genesis=enroll();
  network();
  browser=await chromium.launch({channel:process.env.BROWSER_CHANNEL,headless:true,args:httpsRecovery.chromiumArgs});
  await delay(5500);
  await expand(genesis);
  let alice=await login(0,0,true);
  let bob=await login(1,1,true);
  await download(alice,0);
  if (process.env.SPAREROOM_UPGRADE_FROM) {
    const previous = docker(['image','inspect','-f','{{.Id}}',runningImage]).stdout.trim();
    const next = docker(['image','inspect','-f','{{.Id}}',candidateImage]).stdout.trim();
    assert.notEqual(previous,next,'The upgrade drill needs two distinct images');
    // Exercise codecs in both directions before upgrading the whole
    // group. With Carol stopped, the new and old voters are both needed.
    const before=await (await request(alice,0,{op:'status'})).json();
    assert.deepEqual(before.peers.filter(p=>p.voter).map(p=>p.name),['alice','bob','carol']);
    compose(2,['stop','-t','2','node']);
    compose(0,['stop','-t','2','node']);
    // The source starts a capture during startup. Stage the fixture before
    // starting the new image so the first new certified version has it.
    const mixedFile=path(0)+'/codec-upgrade.txt';
    const mixedBytes=Buffer.from('Synthetic backup committed by a mixed-codec voting pair');
    writeFileSync(mixedFile,mixedBytes,{flag:'wx'});
    runningImage = candidateImage;
    compose(0,['up','-d','--no-build','node']);
    await waitForNode(0);
    const imageId = i => docker(['inspect','-f','{{.Image}}',name(i)]).stdout.trim();
    assert.equal(imageId(0),next);
    assert.equal(imageId(1),previous);
    assert.equal(docker(['inspect','-f','{{.State.Running}}',name(2)]).stdout.trim(),'false');
    const mixed=await login(0,0);
    const mixedDeadline=Date.now()+65000;
    let published;
    do {
      const response=await request(mixed,0,{op:'status'});
      assert.ok(response.ok());
      published=await response.json();
      if (published.pages.length>before.pages.length && published.job==='Complete') break;
      if (published.job!=='Backing up') {
        assert.ok((await request(mixed,0,{op:'backup'})).ok());
      }
      await delay(2500);
    } while (Date.now()<mixedDeadline);
    assert.ok(published.pages.length>before.pages.length && published.job==='Complete',
      'Mixed-image voting pair did not publish: '+published.job);
    const olderGateway=await login(1,0,false,true);
    await olderGateway.waitForFunction(n => Array.from(document.querySelectorAll('#versions option'))
      .some(option => option.value===String(n)),published.pages.length);
    await olderGateway.locator('#versions').selectOption(String(published.pages.length));
    const selected=olderGateway.locator('.file').filter({hasText:'codec-upgrade.txt'}).getByRole('button');
    await selected.waitFor();
    const [fetched]=await Promise.all([olderGateway.waitForEvent('download'),selected.click()]);
    assert.deepEqual(readFileSync(await fetched.path()),mixedBytes);
    await olderGateway.close();
    await mixed.close();
    unlinkSync(mixedFile);
    console.log('A mixed-codec voting pair published with the third voter offline, and the old gateway restored the bytes.');
    for (const i of all) compose(i,['stop','-t','5','node']);
    runningImage = candidateImage;
    for (const i of [2,3,4,1,0]) compose(i,['up','-d','--no-build','node']);
    await Promise.all(all.map(waitForNode));
    for (const i of all) assert.equal(docker(['inspect','-f','{{.Image}}',name(i)]).stdout.trim(),next);
    const restored = await login(3,0,false,true);
    await restored.selectOption('#versions','1');
    await download(restored,0);
    await restored.close();
    // Session state is volatile. Reauthenticate after restarting the hosts.
    await alice.close();
    await bob.close();
    alice = await login(0,0);
    bob = await login(1,1);
    console.log('Restored the pre-upgrade snapshot on the candidate image from the existing volumes.');
  }
  const index=await (await request(alice,0,{op:'index',seq:1})).json();
  const foreign=index.dependencies.find(dep=>dep.kind===1);
  assert.equal((await request(bob,1,{op:'object',seq:1,kind:1,id:foreign.id,attempt:0})).status(),403);
  console.log('Independent snapshots and known-ID cross-account denial verified.');
  const carol=await login(2,2,true);
  assert.equal((await request(alice,0,{op:'status'},true)).status(),403);
  const portal=await login(0,0,false,true);
  for(const op of ['backup','setup']) assert.equal((await request(portal,0,{op},true)).status(),403);
  const status=await (await request(portal,0,{op:'status'},true)).json();
  assert.deepEqual(status.peers,[]);
  assert.equal(Object.hasOwn(status,'pendingCapture'),false,'Private work is not exposed on recovery');
  assert.deepEqual(status.workers,[]);
  const previousCount=status.pages.length;
  const old=credentials[0];
  credentials[0]=randomBytes(32).toString('hex');
  await alice.click('#security summary');
  await alice.fill('#oldPass',old);
  await alice.fill('#newPass',credentials[0]);
  await alice.fill('#repeatPass',credentials[0]);
  await alice.check('#replaceWrapping');
  await alice.click('#rotate button');
  await alice.locator('#message').filter({hasText:'Passphrase changed'}).waitFor();
  assert.equal((await request(portal,0,{op:'status'},true)).status(),403);
  await portal.close();
  const changed=await login(4,0,false,true);
  await download(changed,0);
  await changed.click('#logout');
  await changed.waitForSelector('#gate');
  await changed.click('#continue');
  await changed.fill('#user','alice');
  await changed.fill('#pass',old);
  await changed.click('#submit');
  await changed.locator('#message').filter({hasText:'Could not unlock'}).waitFor();
  await changed.close();
  console.log('Login key rotated, remote recovery verified, prior passphrase and session refused.');
  console.log('Separate read-only listener refused private cookies, setup and owner backups.');
  await alice.close();
  await bob.close();
  compose(0,['stop','-t','2','node']);
  compose(1,['stop','-t','2','node']);
  await delay(1000);
  const restore=await login(2,0,false,true);
  await download(restore,0);
  assert.equal((await request(restore,2,{op:'backup'},true)).status(),403);
  await restore.close();
  console.log('Recovered through a surviving host with source and two voters offline. Remote backup refused.');
  // Show that the partition is a voting failure, not a storage failure.
  const storageDeadline=Date.now()+30000;
  let alive;
  do {
    const status=await (await request(carol,2,{op:'status'})).json();
    alive=[3,4].filter(slot=>status.workers[slot]?.quota>0);
    if(alive.length===2) break;
    await delay(1000);
  } while(Date.now()<storageDeadline);
  assert.deepEqual(alive,[3,4],'Both eligible non-voting storage workers must be reachable');
  await carol.click('#backup');
  await carol.locator('#job').filter({hasText:'voting majority'}).waitFor({timeout:55000});
  assert.equal(await carol.locator('#versions option').count(),1);
  await carol.locator('#pending-capture').filter({hasText:'awaiting completion'}).waitFor();
  const reloadedCarol=await login(2,2);
  await reloadedCarol.locator('#pending-capture').filter({hasText:'awaiting completion'}).waitFor();
  await reloadedCarol.close();
  console.log('Minority publication blocked despite two eligible storage zones.');
  compose(0,['start','node']);
  compose(1,['start','node']);
  await delay(5000);
  await carol.click('#backup');
  await carol.waitForFunction(()=>document.querySelectorAll('#versions option').length===2);
  await carol.locator('#pending-capture').waitFor({state:'hidden'});
  await download(carol,2);
  const returning=await login(0,0);
  await returning.waitForFunction(n=>document.querySelectorAll('#versions option').length>n, previousCount);
  await download(returning,0);
  const rekeyed = (await (await request(returning,0,{op:'status'})).json()).pages.length;
  const freshIndex = await (await request(returning,0,{op:'index',seq:rekeyed})).json();
  const exposed = new Set(index.dependencies.map(dep=>dep.id));
  assert.ok(freshIndex.dependencies.every(dep=>!exposed.has(dep.id)),
    'Fresh capture reused ciphertext accessible with an earlier key');
  console.log('New wrapping key preserved the old snapshot and replaced all ciphertext on the next capture.');
  console.log('Durable voter restart, re-election and next snapshot verified.');
  await quotaPause(returning);
  await returningWorkerCatchUp(returning);
  await returning.close();
  // The same digest on two peers is not a committed allocation or release.
  // Write only to stopped disposable test volumes, using no journal API.
  const orphan = 'unclaimed synthetic drain fixture '+prefix;
  const orphanId = createHash('sha256').update(orphan).digest('hex');
  const orphanPath = '/storage/chunks/'+orphanId.slice(0,2)+'/'+orphanId;
  const orphanLine = orphanId+'  '+orphanPath;
  for (const i of [3,4]) {
    compose(i,['stop','-t','1','node']);
    compose(i,['run','--rm','--no-deps','-T','--entrypoint','sh','node','-ec',
      'mkdir -p "${1%/*}"; set -C; printf "%s" "$2" > "$1"',
      'sh',orphanPath,orphan]);
    compose(i,['start','node']);
    await waitForNode(i);
  }

  live(4,['drain','apply'],undefined,true);
  draining=true;
  compose(4,['up','-d','--no-build','--timeout','1']);
  await delay(2000);
  const preview=live(4,['drain','preview']).stdout;
  const published=Number(preview.match(/^([1-9]\d*) published/)?.[1]);
  assert.ok(published>0,'Drain fixture must contain published allocations');
  const drainInventory=i=>compose(i,[
    'exec','-T','node','find','/storage/chunks','/storage/metadata',
    '-type','f','-exec','sha256sum','{}','+',
  ]).stdout.trim().split('\n').filter(line=>/^[a-f0-9]{64}  \/storage\/(chunks|metadata)\/[a-f0-9]{2}\/[a-f0-9]{64}$/.test(line)).sort();
  const beforeDrain=drainInventory(4);
  assert.ok(beforeDrain.includes(orphanLine)&&drainInventory(3).includes(orphanLine),
    'Both unjournaled fixtures must survive startup with correct digests');
  assert.ok(beforeDrain.length>=published,'Every published allocation must have installed bytes');

  // Isolate two running voters at the relay, without stopping their
  // processes or touching their state. Published local HTTP ports stay up.
  const partitioned = [0,1];
  for (const i of partitioned) docker(['network','disconnect',project(i)+'_default',router]);
  try {
    await Promise.all(partitioned.map(waitForNode));
    assert.match(live(4,['drain','preview']).stdout,new RegExp('^'+published+' published'));
    const minorityDrain=live(4,['drain','apply'],undefined,true);
    assert.match(minorityDrain.stdout,new RegExp('^'+published+' published allocations .*?, 0 released','m'));
    assert.match(minorityDrain.stderr,/drain incomplete/);
    assert.deepEqual(drainInventory(4),beforeDrain,'Minority drain must preserve all installed ciphertext');
    console.log('Live voter partition released nothing and preserved all installed ciphertext.');
  } finally {
    for (const i of partitioned) docker(['network','connect',project(i)+'_default',router]);
  }

  let released=0;
  let finished=false;
  const accountDrain=result=>{
    const counts=result.stdout.match(/^(\d+) published allocations .*?, (\d+) released/m);
    assert.ok(counts,result.stderr);
    released+=Number(counts[2]);
    if (result.status===0) {
      assert.equal(counts[1],counts[2]);
      finished=true;
    } else {
      assert.match(result.stderr,/drain incomplete/);
      console.log('Drain kept unverified or already released copies:',result.stdout.trim());
    }
  };
  // Duplicate operator submissions can overlap after connectivity returns.
  // Count releases across both callers, then compare against physical paths.
  await Promise.all([0,1].map(()=>startDrain(4))).then(results=>results.forEach(accountDrain));
  for (let attempt=0;!finished&&attempt<3;attempt++) {
    await delay(3500);
    accountDrain(live(4,['drain','apply'],undefined,'either'));
  }
  assert.ok(finished&&released>0,'Drain must finish with verified replacements');
  assert.match(live(4,['drain','preview']).stdout,/^0 published/);
  const remaining=drainInventory(4);
  assert.ok(remaining.includes(orphanLine)&&drainInventory(3).includes(orphanLine),
    'Changing quorum and completing a certified drain must not delete unjournaled copies');
  assert.ok(remaining.every(line=>beforeDrain.includes(line)),
    'Draining must not replace or rewrite existing ciphertext');
  const removed=beforeDrain.filter(line=>!remaining.includes(line));
  assert.equal(removed.length,released,'Across overlapping drains, each object removed from disk must be counted only once');

  // Inspect disk again, independently of the drain API's success response.
  // The three initial voters are in distinct configured zones in this fixture.
  const voterInventories=[0,1,2].map(i=>new Set(drainInventory(i)));
  assert.ok(voterInventories.every(inventory=>!inventory.has(orphanLine)),
    'Unjournaled copies must not be migrated as published allocations');
  for (const line of removed) {
    const digest=line.split('  ')[0];
    assert.ok(line.endsWith('/'+digest),'Released bytes must match their content address');
    assert.ok(voterInventories.filter(inventory=>inventory.has(line)).length>=2,
      'Released ciphertext must remain byte-identical on two voters: '+line);
  }
  compose(4,['restart','-t','1','node']);
  await waitForNode(4);
  assert.deepEqual(drainInventory(4),remaining,'Restart must not recreate released copies');
  assert.match(live(4,['drain','preview']).stdout,/^0 published/);
  console.log('Both unjournaled copies survived startup, minority and majority drain without migrating to voters.');
  console.log('Drain removed',released,'outgoing generations, verified two replacement checksums each, and survived worker restart.');
  await carol.close();
  const before=await login(0,0);
  const prior=(await (await request(before,0,{op:'status'})).json()).pages.length;
  assert.ok(prior>=2);
  await before.close();
  const retired=live(0,['retire','eve']).stdout;
  live(4,['update'],retired,true);
  compose(4,['stop','-t','1','node']);
  for (const i of [1,2,3]) live(i,['update'],retired);
  compose(0,['stop','-t','1','node']);
  const postRetirement=Buffer.from('Captured after the non-voter retired');
  writeFileSync(path(0)+'/alice.txt',postRetirement);
  const vaultStage=resolve('target',prefix,'vault-stage');
  mkdirSync(vaultStage);
  // The exporter needs Linux directory fsync. Use the actual exporter
  // inside Docker Desktop on Windows with only this fixture tree writable.
  const vaultVersion=process.platform==='win32' ? docker(['run','--rm','--network','none','--user','10001:10001',
    '--mount','type=bind,src='+resolve('plugins/vault/export.py')+',dst=/export.py,readonly',
    '--mount','type=bind,src='+resolve('tests/fixtures/bitwarden-synthetic.csv')+',dst=/test.csv,readonly',
    '--mount','type=bind,src='+resolve('target',prefix)+',dst=/drill',
    'python:3.14-slim','python3','/export.py','/test.csv','/drill/alice','/drill/vault-stage']).stdout.trim()
    : execFileSync('python3',['plugins/vault/export.py',
    'tests/fixtures/bitwarden-synthetic.csv',path(0),vaultStage],{encoding:'utf8'}).trim();
  assert.match(vaultVersion,/^vault-\d{8}T\d{6}Z-[0-9a-f]{32}$/);
  const vaultDirectory=resolve(path(0),vaultVersion);
  // The CI runner and container use different UIDs. Only this synthetic
  // fixture gets widened permissions; never do this with real exports.
  chmodSync(vaultDirectory,0o755);
  chmodSync(resolve(vaultDirectory,'vault.srvault.json'),0o644);
  for (const i of [1,2,3]) compose(i,['restart','-t','1','node']);
  compose(0,['start','node']);
  // Docker start can return while the application is still reopening its
  // inventory. Wait for the real dashboard listener, not a fixed sleep.
  await waitForNode(0);
  const after=await login(0,0);
  await after.locator('#workers').filter({hasText:'Retired'}).waitFor();
  // A startup attempt can legitimately pause while peers reconnect. Wait
  // for all three surviving remote workers before retrying through the
  // normal owner API, and require a strictly newer committed snapshot.
  const readyDeadline=Date.now()+80000;
  let state;
  do {
    state=await (await request(after,0,{op:'status'})).json();
    if(state.pages.length>prior&&state.job==='Complete') break;
    if(state.job!=='Backing up' && [1,2,3].every(slot=>state.workers[slot]?.quota>0)){
      assert.equal((await request(after,0,{op:'backup'})).status(),200);
    }
    await delay(2500);
  } while(Date.now()<readyDeadline);
  assert.ok(state.pages.length>prior&&state.job==='Complete',
    'New snapshot after retirement did not complete: '+state.job);
  const newest=state.pages.length;
  const indexAfter=await (await request(after,0,{op:'index',seq:newest})).json();
  const chunks=indexAfter.dependencies.filter(dep=>dep.kind===1).map(dep=>dep.id);
  const baseline=resolve('target',prefix,'source-loss.ids');
  const dependencies=indexAfter.dependencies;
  assert.ok(dependencies.some(dep=>dep.kind===2),'Baseline must include metadata');
  writeFileSync(baseline,dependencies.map(dep=>dep.id).sort().join('\n')+'\n',{flag:'wx'});
  const inventoryArgs=['exec','-T','node','find','/storage/chunks','/storage/metadata','-type','f'];
  const reportScript=readFileSync(new URL('./rehearsal_inventory.sh',import.meta.url),'utf8');
  const collectReports=phase=>[2,3].map(i=>{
    const report=resolve('target',prefix,hosts[i]+'-'+phase+'.sha256');
    const bytes=compose(i,['exec','-T','node','sh','-s'],reportScript).stdout;
    writeFileSync(report,bytes,{flag:'wx'});
    return report;
  });
  assert.equal(chunks.length,4);
  const countCopies=()=>{
    const files=[2,3].map(i=>compose(i,inventoryArgs).stdout);
    return dependencies.map(({id})=>files.filter(paths=>paths.includes('/'+id+'\n')).length);
  };
  await after.close();
  const history=await login(0,0);
  const selectHistory=async seq=>{
    const response=history.waitForResponse(r=>r.request().postDataJSON()?.op==='index');
    await history.locator('#versions').selectOption(String(seq));
    assert.ok((await response).ok());
  };
  await selectHistory(prior);
  await download(history,0);
  await selectHistory(newest);
  await download(history,0,postRetirement);
  await history.close();
  const selected=['alice.txt','large.bin'];
  const plaintextBaseline=resolve('target',prefix,'restore-expected.sha256');
  writeFileSync(plaintextBaseline,selected.map(name=>{
    const digest=createHash('sha256').update(readFileSync(resolve(path(0),name))).digest('hex');
    return digest+'  '+name+'\n';
  }).join(''),{flag:'wx'});
  const trackChunks=()=>{
    const seen=new Set();
    const observe=request=>{
      if(request.method()!=='POST'||!request.url().endsWith('/api')) return;
      const data=request.postDataJSON();
      if(data?.op==='object'&&data.kind===1) seen.add(data.id);
    };
    return {seen,observe};
  };
  const restoreSelected=async(page,phase,seen)=>{
    const directory=resolve('target',prefix,phase+'-downloads');
    mkdirSync(directory);
    assert.equal(seen.size,0,'Logging in and browsing must request no file chunks');
    for (const [i,name] of selected.entries()){
      const next=page.waitForEvent('download');
      await page.locator('.file').filter({hasText:name}).getByRole('button').click();
      const download=await next;
      assert.equal(download.suggestedFilename(),name);
      await download.saveAs(resolve(directory,name));
      assert.equal(seen.size,[1,3][i],'Restore must request only the selected file chunks');
    }
    for(const id of seen) assert.ok(chunks.includes(id),'Requested chunk must be in the signed index');
    console.log(execFileSync('python3',['tests/rehearsal_restore.py',plaintextBaseline,directory],
      {encoding:'utf8'}).trim());
  };
  console.log('Non-voter retirement preserved history and a new snapshot completed with the smaller group.');
  // Only this random project and these two files were created for the drill.
  compose(0,['stop','-t','1','node']);
  compose(0,['rm','-f','node']);
  docker(['volume','rm',project(0)+'_state',project(0)+'_worker-data']);
  unlinkSync(path(0)+'/alice.txt');
  unlinkSync(path(0)+'/large.bin');
  rmSync(vaultDirectory,{recursive:true});
  compose(1,['stop','-t','1','node']);
  // The public entry point must see the exact Host and Origin even
  // behind TLS termination. Forwarded metadata cannot authorize a POST.
  assert.equal((await httpsRecovery.probe({host:'other.invalid'})).status,403);
  const invalidOrigin=await httpsRecovery.probe({path:'/api',method:'POST',
    site:'https://other.invalid',data:{op:'consent'},
    extra:{'x-forwarded-host':new URL(httpsRecovery.origin).host,
      'x-forwarded-proto':'https'}});
  assert.equal(invalidOrigin.status,403);
  assert.equal(invalidOrigin.headers['set-cookie'],undefined);
  const oversized=await httpsRecovery.probe({path:'/api',method:'POST',
    data:{op:'consent',padding:'x'.repeat(40000)}});
  assert.equal(oversized.status,413);
  assert.equal(oversized.headers['cache-control'],'no-store');
  assert.equal(oversized.headers['set-cookie'],undefined);
  const firstRestore=trackChunks();
  const fresh=await login(3,0,false,true,firstRestore.observe);
  const cookies=await fresh.context().cookies(httpsRecovery.origin);
  assert.equal(cookies.length,1);
  const [ticket]=cookies;
  assert.equal(ticket.domain,new URL(httpsRecovery.origin).hostname);
  assert.equal(await fresh.evaluate(()=>window.isSecureContext),true);
  assert.match(ticket.name,/^__Host-sr-.*-read$/);
  assert.equal(ticket.path,'/');
  assert.equal(ticket.sameSite,'Strict');
  assert.ok(ticket.secure&&ticket.httpOnly);
  await fresh.waitForFunction(n=>document.querySelectorAll('#versions option').length===n,newest);
  await restoreSelected(fresh,'before-return',firstRestore.seen);
  const selectedChunks=new Set(firstRestore.seen);
  await fresh.locator('.file').filter({hasText:vaultVersion}).getByRole('button',{name:'Open'}).click();
  await fresh.getByRole('button',{name:'View vault'}).waitFor();
  assert.deepEqual(firstRestore.seen,selectedChunks);
  await fresh.getByRole('button',{name:'View vault'}).click();
  await fresh.getByRole('heading',{name:'Recovered vault'}).waitFor();
  await fresh.getByRole('searchbox',{name:'Search vault entries'}).fill('Pilot');
  assert.equal(await fresh.getByText('not-a-real, password',{exact:true}).count(),0);
  await fresh.getByRole('button',{name:'Reveal password'}).click();
  await fresh.getByText('not-a-real, password',{exact:true}).waitFor();
  assert.deepEqual(firstRestore.seen,new Set(chunks));
  await fresh.getByRole('button',{name:'Close vault'}).click();
  assert.equal(await fresh.getByText('not-a-real, password',{exact:true}).count(),0);
  console.log('Opened one synthetic vault password through HTTPS with only the cluster credentials.');
  await fresh.click('#logout');
  await fresh.waitForSelector('#gate');
  assert.equal((await fresh.context().cookies(httpsRecovery.origin)).length,0);
  console.log('Fresh browser restored both files over HTTPS after source destruction; logout cleared the recovery ticket.');
  const deadline=Date.now()+110000;
  let copies=countCopies();
  while(copies.some(n=>n<2) && Date.now()<deadline){
    await delay(5000);
    copies=countCopies();
  }
  assert.ok(copies.every(n=>n>=2),JSON.stringify(copies));
  const beforeReturn=collectReports('before-return');
  console.log('All snapshot dependencies present on both surviving hosts without the source.');
  // Reconnect only Bob, keeping Alice's source and state destroyed. Check
  // the same snapshot via the recovery-only HTTPS listener in a new context.
  // Rejoining by itself is not permission to delete either repaired copy.
  compose(1,['start','node']);
  await waitForNode(1);
  const secondRestore=trackChunks();
  const rejoined=await login(3,0,false,true,secondRestore.observe);
  await rejoined.waitForFunction(n=>document.querySelectorAll('#versions option').length===n,newest);
  await restoreSelected(rejoined,'after-return',secondRestore.seen);
  assert.deepEqual(secondRestore.seen,selectedChunks);
  await rejoined.close();
  const afterReturn=collectReports('after-return');
  console.log(execFileSync('python3',['tests/rehearsal_evidence.py',baseline,
    ...beforeReturn,'--after-return',...afterReturn],{encoding:'utf8'}).trim());
  assert.equal(compose(0,['ps','-q','node']).stdout.trim(),'','Source must stay unavailable');
  console.log('Returning peer did not invalidate browser recovery or either repaired copy. Automatic cleanup was not tested.');
} catch(error) {
  for(const context of browser?.contexts()??[])for(const page of context.pages()){
    console.error((await page.locator('body').innerText().catch(()=>'' )).slice(-900));
  }
  for (const i of all) {
    const p=spawnSync('docker',['logs','--tail','12',name(i)],{encoding:'utf8'});
    console.log(hosts[i],p.stderr.slice(-800));
  }
  throw error;
} finally {
  await browser?.close();
  await httpsRecovery?.close();
  spawnSync('docker',['rm','-f',router]);
  for (const i of all) compose(i,['down','--timeout','1','--volumes']);
}
