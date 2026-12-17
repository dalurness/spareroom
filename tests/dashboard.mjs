// Exercise the shipped UI and storage with disposable local volumes and distinct signing keys.
import assert from 'node:assert/strict';
import {execFileSync,spawnSync} from 'node:child_process';
import {createHash, randomBytes} from 'node:crypto';
import {mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {setTimeout as wait} from 'node:timers/promises';
import {chromium} from 'playwright-core';

const prefix = 'srdash' + randomBytes(5).toString('hex');
const hosts = ['alice','bob','carol','dan','eve','contender'];
const auditSample='Disposable unclaimed storage audit fixture';
const auditDigest=createHash('sha256').update(auditSample).digest('hex');
const auditPath='/storage/chunks/'+auditDigest.slice(0,2)+'/'+auditDigest;
const auditLookalike=auditPath.slice(0,-64)+'.tmp-operator';
const coverageFiles=Array.from({length:17},(_,i)=>'Unique synthetic coverage file '+i);
const coverageBytes=Buffer.byteLength('Synthetic browser setup alice')+
  coverageFiles.reduce((sum,file)=>sum+Buffer.byteLength(file),0);
const disaster = process.argv.includes('--majority-loss');
const fresh = process.argv.includes('--fresh-voter');
const zoneChange = process.argv.includes('--zone-change');
const survivor = fresh ? 2 : 0;
const image = process.env.SPAREROOM_TEST_IMAGE || 'spareroom:host';
const pairing = process.argv.includes('--devices');
const initial = (disaster && !fresh) || pairing ? 5 : 4;
const projects = [];
const secret = () => randomBytes(32).toString('hex');
const codes = hosts.map(secret);
const passwords = hosts.map(secret);
const port = pairing ? 22700 : fresh ? 20700 : disaster ? 19700 : process.argv.includes('--zone-change') ? 21700 : 18700;
const origin = (i, recovery = false) => 'http://localhost:' + ((recovery ? port+200 : port) + i);
const address = i => prefix + i + '-node-1';
const source = i => resolve('target', prefix, hosts[i]);
const extra = resolve('target', prefix, 'extra');
const override = resolve('target', prefix, 'extra.json');
const docker = (args, env = {}) => execFileSync('docker', args, {
  env:{...process.env,...env}, encoding:'utf8', timeout:90000, stdio:['ignore','pipe','pipe'],
});
function compose(i, ...args) {
  const nested = pairing && i === 4;
  docker(['compose','-p',prefix+i,'-f','compose.host.yaml','-f','compose.volume.yaml','-f','compose.recovery.yaml',
    ...(nested ? ['-f',override] : []), ...args], {
    SPAREROOM_SOURCE_MOUNTS:nested ? 'photos' : '',
    SPAREROOM_SOURCE:source(i), SPAREROOM_BIND:'127.0.0.1', SPAREROOM_IMAGE:image,
    SPAREROOM_RECOVERY_PORT:String(port+200+i), SPAREROOM_RECOVERY_ORIGIN:origin(i,true),
    SPAREROOM_PORT:String(port+i), SPAREROOM_PEER_PORT:String(port+100+i), SPAREROOM_INTERVAL:'0',
    SPAREROOM_SETUP_CODE:codes[i], SPAREROOM_QUOTA_BYTES:'10737418240',
  });
}
const browser = await chromium.launch({channel:process.env.BROWSER_CHANNEL});
const pages = [];
async function submit(page, action, data = {}, fails = false) {
  const form = page.locator('#do-' + action);
  for (const [key,value] of Object.entries(data)) await form.locator('[name="' + key + '"]').fill(value);
  await form.locator('button').click();
  await page.locator('#admin[aria-busy]').waitFor({state:'hidden'});
  if (action === 'activate') return;
  const error = await page.textContent('#message');
  if (fails) assert.ok(error, action + ' should fail');
  else assert.equal(error, '', action);
}
async function transfer(page) {
  return page.inputValue('#transfer-text');
}
async function open(i, name = hosts[i]) {
  const p = await browser.newPage();
  p.setDefaultTimeout(30000);
  p.on('pageerror', err => console.error(err.message));
  await p.goto(origin(i));
  assert.equal(await p.locator('input').count(), 0);
  await p.click('#continue');
  if (!i) await submit(p, 'unlock', {code:secret()}, true);
  await submit(p, 'unlock', {code:codes[i]});
  await submit(p, 'init', {name,address:address(i)+':8443'});
  return p;
}
async function login(i, owner, create = false, recovery = false) {
  const p = await browser.newPage();
  p.setDefaultTimeout(40000);
  // Exercise the browser download path without an OS save dialog.
  await p.addInitScript(()=>{delete window.showSaveFilePicker;});
  p.on('pageerror', err => console.error(err.message));
  await p.goto(origin(i, recovery));
  await p.click('#continue');
  await p.waitForSelector('#user');
  if (create) {
    await p.fill('#code',codes[i]);
    await p.fill('#confirm',passwords[i]);
  } else {
    if (await p.isVisible('#existing')) await p.click('#existing');
    await p.fill('#user',hosts[owner]);
  }
  await p.fill('#pass',passwords[owner]);
  await p.click('#submit');
  await p.waitForSelector('#workspace');
  if (create) await p.locator('#job').filter({hasText:'Complete'}).waitFor();
  return p;
}
async function drainResult(page) {
  for (let attempt=0; attempt<40; attempt++) {
    await wait(500);
    await page.click('[data-refresh]');
    await page.locator('#admin[aria-busy]').waitFor({state:'hidden'});
    const text = await page.textContent('#drain-result');
    if (text !== 'Running') return text;
  }
  throw Error('Drain timed out');
}
async function denied(p) {
  assert.equal(await p.isVisible('#manage'), false);
  assert.equal(await p.evaluate(async () => (await fetch('/api', {
    method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({op:'admin',action:'info'}),
  })).status), 403);
}

try {
  console.log('Starting disposable dashboard hosts',prefix);
  const testCompetingClaim = !disaster && !zoneChange;
  for (let i=0; i<(testCompetingClaim ? hosts.length : 5); i++) {
    mkdirSync(source(i),{recursive:true});
    writeFileSync(source(i)+'/dashboard.txt', 'Synthetic browser setup ' + hosts[i]);
    if (i===4) writeFileSync(source(i)+'/shared.txt','retained shared chunk');
    if (pairing && i===4) {
      mkdirSync(source(i)+'/photos');
      mkdirSync(extra);
      writeFileSync(extra+'/image.txt','independent source');
      writeFileSync(override, JSON.stringify({services:{node:{volumes:[
        {type:'bind',source:extra,target:'/backup/photos',read_only:true,bind:{create_host_path:false}}
      ]}}}));
    }
    projects.unshift(i);
    compose(i,'up','-d','--no-build');
    let ready = false;
    for (let attempt=0; attempt<30; attempt++) {
      try {
        const r = await fetch(origin(i)+'/healthz');
        if ((await r.text()).trim() === 'setup') { ready = true; break; }
      } catch { /* Waiting for the listener. */ }
      await wait(350);
    }
    if (!ready) throw Error('Host setup listener unavailable for ' + hosts[i]);
    // The setup listener is running, but before activation no receiver owns Bob's disposable volume.
    if (i===1 && !disaster && !zoneChange) {
      docker(['exec',address(i),'sh','-ec',
        'mkdir -p "${1%/*}"; (set -C; printf "%s" "$2" > "$1"; printf "%s" "$2" > "$3")',
        'sh',auditPath,auditSample,auditLookalike]);
    }
    if (i) docker(['network','connect',prefix+'0_default',address(i)]);
  }
  for (let i=0; i<initial; i++) pages.push(await open(i));
  const contender = testCompetingClaim ? await open(5,'bob') : null;
  const founder = pages[0];
  await submit(founder, 'found');
  const pin = await founder.textContent('#cluster-pin');
  if (contender && !pairing) {
    const started = Math.floor(Date.now() / 1000);
    await founder.selectOption('#do-invite [name=minutes]','1');
    await submit(founder,'invite',{name:'bob'});
    const payload = await transfer(founder);
    const deadline = JSON.parse(payload).ticket.data.expires;
    assert.ok(deadline >= started+60 && deadline <= Math.ceil(Date.now()/1000)+60,
      'The issuer signed the short deadline');
    await submit(contender,'claim',{pin,payload});
    const early = {pin:await contender.textContent('#device-pin'),payload:await transfer(contender)};
    // All disposable containers share the runner's wall clock. Wait for
    // the signed deadline rather than altering the application clock.
    await wait(Math.max(0,deadline*1000-Date.now())+500);
    await submit(pages[1],'claim',{pin,payload},true);
    assert.match(await pages[1].textContent('#message'),/invalid, expired, used or revoked/);
    await submit(founder,'approve',early,true);
    assert.match(await founder.textContent('#message'),/invalid, expired, used or revoked/);
    console.log('The expired invitation rejected both a late claim and approval of an earlier claim.');
  }
  for (let i=1; i<initial; i++) {
    const member = pages[i];
    await submit(founder, 'invite', {name:hosts[i]});
    const payload = await transfer(founder);
    if (i === 1) {
      await submit(member, 'claim', {pin:secret(),payload}, true);
      if (contender) {
        await submit(pages[2], 'claim', {pin,payload}, true);
        await submit(contender, 'claim', {pin,payload});
      }
    }
    await submit(member, 'claim', {pin,payload});
    const claim = {pin:await member.textContent('#device-pin'),payload:await transfer(member)};
    if (i === 1 && contender) {
      const competing = {pin:await contender.textContent('#device-pin'),payload:await transfer(contender)};
      assert.notEqual(competing.pin,claim.pin);
      await submit(founder, 'approve', {...competing,pin:claim.pin}, true);
      await submit(founder, 'approve', claim);
      await submit(founder, 'approve', competing, true);
      await submit(founder, 'approve', claim); // An exact retry is safe.
    } else {
      await submit(founder, 'approve', claim);
    }
  }
  const voters = pairing ? [2,3,4] : [0,2,3];
  for (const i of voters) await founder.check('[name=voters][value='+hosts[i]+']');
  await submit(founder, 'seal');
  const roster = await transfer(founder);
  assert.deepEqual(JSON.parse(roster).data.voters,voters);
  const tampered = JSON.parse(roster);
  tampered.data.voters = [0,1,2];
  await submit(pages[1], 'install', {payload:JSON.stringify(tampered)}, true);
  for (const page of pages.slice(1)) await submit(page, 'install', {payload:roster});
  if (contender) {
    await submit(contender, 'install', {payload:roster}, true);
    await contender.close();
    console.log('Forwarded and competing invitation claims did not replace the separately confirmed device.');
  }
  console.log('Browser enrollment, fingerprint rejection and custom voters passed.');
  await Promise.all(pages.map(p => submit(p, 'activate')));
  await Promise.all(pages.map(p => p.waitForSelector('#gate')));
  await wait(5500);
  if (disaster) compose(3,'stop','-t','1','node');
  if (!disaster && !zoneChange) {
    for (const [i,file] of coverageFiles.entries()) writeFileSync(source(0)+'/coverage-'+i+'.txt',file);
  }
  const alice = await login(survivor,survivor,true);
  if (disaster) {
    if (fresh) {
      await open(4);
      compose(4,'stop','-t','1','node');
    }
    await majorityLoss(alice,roster,pin);
  } else if (pairing) {
    await deviceLifecycle();
  } else if (zoneChange) {
    await alice.click('#manage');
    await alice.click('[data-tab=membership]');
    await submit(alice,'zone',{zone:'north',confirm:'alice'});
    await submit(alice,'send');
    await submit(alice,'activate');
    await wait(6500);
    const moved = await login(0,0);
    await moved.locator('#versions').selectOption('1');
    const restored = moved.waitForEvent('download');
    await moved.locator('.file').filter({hasText:'dashboard.txt'}).getByRole('button').click();
    assert.equal(readFileSync(await (await restored).path(),'utf8'),'Synthetic browser setup alice');
    const other = await login(2,2,true);
    await other.click('#manage');
    await other.click('[data-tab=membership]');
    await submit(other,'zone',{zone:'north',confirm:'carol'},true);
    await moved.click('#manage');
    await moved.locator('[data-tab=overview]').click();
    await submit(moved,'coverage');
    assert.match(await moved.textContent('#coverage'), /29 B in two or more zones/);
    console.log('Replayed immutable pre-move history and rejected a voter zone collision.');
  } else await operations(alice,roster,pin);
} catch (e) {
  for (const i of projects) {
    try { console.error(execFileSync('docker',['logs','--tail','6',address(i)],{encoding:'utf8'})); } catch {}
  }
  for (const p of browser.contexts().flatMap(c=>c.pages())) {
    console.error(p.url(), await p.locator('#message,#job,#notice,#drain-result').allTextContents().catch(()=>[]));
  }
  throw e;
} finally {
  await browser.close();
  for (const i of projects) compose(i,'down','--volumes','--timeout','1');
}

async function deviceLifecycle() {
  async function pair(slot, replace = '', reject = false) {
    const p = await browser.newPage();
    await p.goto(origin(slot));
    await p.click('#continue');
    await p.click('#pair');
    await p.fill('#code', codes[slot]);
    await p.fill('#user', 'alice');
    await p.fill('#pass', passwords[0]);
    await p.fill('#replaceDevice', replace);
    await p.click('#submit');
    if (reject) {
      await p.locator('#message').filter({hasText:'Pairing unconfirmed'}).waitFor();
      await p.close();
      return;
    }
    await p.locator('#message').filter({hasText:'Device paired'}).waitFor({timeout:60000});
    await p.close();
    await wait(9000);
    const sourcePage = await login(slot,0);
    await sourcePage.locator('#versions option').first().waitFor({state:'attached'});
    assert.ok(await sourcePage.isVisible('#backup'));
    await sourcePage.close();
  }
  await pair(1,'carol',true);
  await pair(1);
  compose(0,'stop','-t','1','node');
  await pair(4,'alice');
  const token = () => docker(['exec',address(4),'preflight','--mount-token']).trim();
  const before = token();
  assert.match(before,/^[0-9a-f]{64}$/);
  const replacement = await login(4,0);
  const versions = replacement.locator('#versions option');
  await versions.first().waitFor({state:'attached'});
  const published = await versions.count();
  async function restoreNested(gateway, expected, filename = 'image.txt') {
    await gateway.locator('.file').filter({hasText:'photos'}).getByRole('button').click();
    const download = gateway.waitForEvent('download');
    await gateway.locator('.file').filter({has:gateway.getByText(filename,{exact:true})}).getByRole('button').click();
    const file = await download;
    assert.equal(file.suggestedFilename(),filename);
    assert.equal(readFileSync(await file.path(),'utf8'),expected);
  }
  renameSync(extra+'/image.txt',extra+'.saved');
  try {
    assert.throws(token, error => /empty/.test(error.stderr));
    await replacement.click('#backup');
    await replacement.locator('#job').filter({hasText:"Backup paused: source check failed"}).waitFor();
    assert.equal(await versions.count(),published,'An empty nested source must not publish');
    assert.equal(await replacement.locator('#pending-capture').isVisible(),false,
      'An empty registered source must fail before a new attempt can be saved');
    const old = await login(2,0,false,true);
    try {
      await old.selectOption('#devices','eve');
      await restoreNested(old,'independent source');
    } finally {
      await old.close();
    }
  } finally {
    renameSync(extra+'.saved',extra+'/image.txt');
  }
  assert.equal(token(),before);
  async function publishVersion(expectedCount) {
    await replacement.click('#backup');
    await replacement.waitForFunction(n=>document.querySelectorAll('#versions option').length===n,expectedCount);
    await replacement.locator('#job').filter({hasText:'Complete'}).waitFor();
    return replacement.inputValue('#versions');
  }
  const returned = 'independent source after return';
  writeFileSync(extra+'/image.txt',returned);
  const modifiedVersion = await publishVersion(published+1);
  console.log('An empty registered source blocked publication without blocking browser recovery; restoring it resumed capture.');
  writeFileSync(extra+'/keep.txt','keep registered source nonempty',{flag:'wx'});
  renameSync(extra+'/image.txt',extra+'/renamed.txt');
  const renamedVersion = await publishVersion(published+2);
  unlinkSync(extra+'/renamed.txt');
  const deletedVersion = await publishVersion(published+3);
  await replacement.click('#security summary');
  await replacement.fill('#oldPass', passwords[0]);
  passwords[0] = secret();
  await replacement.fill('#newPass', passwords[0]);
  await replacement.fill('#repeatPass', passwords[0]);
  await replacement.click('#rotate button');
  await replacement.locator('#message').filter({hasText:'Passphrase changed'}).waitFor();
  await replacement.close();
  await (await login(1,0)).close();
  const gateway = await login(2,0,false,true);
  await denied(gateway);
  for (const name of ['alice','bob','eve']) {
    await gateway.selectOption('#devices', name);
    await gateway.locator('#who').filter({hasText:name}).waitFor();
    const file = gateway.locator('.file').filter({hasText:'dashboard.txt'}).getByRole('button');
    const download = gateway.waitForEvent('download');
    await file.click();
    assert.equal(readFileSync(await (await download).path(),'utf8'),'Synthetic browser setup '+name);
    if (name==='eve') {
      assert.equal(await gateway.inputValue('#versions'),deletedVersion);
      await gateway.locator('.file').filter({hasText:'photos'}).getByRole('button').click();
      await gateway.getByText('keep.txt',{exact:true}).waitFor();
      assert.equal(await gateway.getByText('image.txt',{exact:true}).count(),0);
      assert.equal(await gateway.getByText('renamed.txt',{exact:true}).count(),0);
      for (const [version, filename, content] of [
        [renamedVersion, 'renamed.txt', returned],
        [modifiedVersion, 'image.txt', returned],
        [String(published), 'image.txt', 'independent source'],
      ]) {
        await gateway.selectOption('#versions',version);
        await restoreNested(gateway,content,filename);
      }
      console.log('Deletion stayed in the latest snapshot; rename and both historical file contents restored.');
    }
  }
  compose(0,'start','node');
  await wait(4000);
  assert.throws(() => docker(['exec',address(0),'sh','/app/host.sh','invite','stale-device']),
    error => /voting majority|retired/.test(error.stderr));
  console.log('One login restored all device histories and the replaced host lost its write authority.');
}

async function majorityLoss(alice,roster,cluster) {
  const offline=(i,args,input='',error=null)=>{
    const result=spawnSync('docker',['run','--rm','-i','--network','none','--entrypoint','sh',
      '--mount','type=volume,source='+prefix+i+'_state,target=/state',image,'/app/host.sh',...args],
      {input,encoding:'utf8',timeout:40000});
    if(error){
      assert.notEqual(result.status,0);
      assert.match(result.stderr,error);
    }else assert.equal(result.status,0,result.stderr);
    return result;
  };
  const api=(p,op)=>p.evaluate(async op=>{
    const r=await fetch('/api',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({op})});
    if(!r.ok)throw Error('Status '+r.status);
    return r.json();
  },op);
  const first=await api(alice,'status');
  assert.ok(first.pages.length);
  offline(survivor,['recover-export','bob','eve'],'',/Stop the node/);
  // Dan has been offline throughout publication. Every pair of copies has
  // at least one survivor when the second voter also disappears.
  for(const i of [2,1,4,0]) compose(i,'stop','-t','1','node');
  if(fresh) offline(4,['recover-join',secret()],roster,/cluster fingerprint/);
  const candidate=fresh ? offline(4,['recover-join',cluster],roster).stdout : '';
  const draft=offline(survivor,['recover-export','bob','eve',...(fresh?['--join']:[])],candidate);
  if(fresh) assert.ok(draft.stderr.includes(JSON.parse(candidate).data.member.name));
  const id=draft.stderr.match(/Recovery fingerprint ([0-9a-f]{64})/)[1];
  const ack='OLD-VOTERS-FENCED';
  const sign=['recover-sign',id,ack];
  const install=['recover-install',id,ack];
  offline(survivor,['recover-sign',secret(),ack],draft.stdout,/confirm the fingerprint/);
  offline(1,['recover-inspect'],draft.stdout);
  const changed=JSON.parse(draft.stdout);
  assert.ok(changed.records.pop());
  offline(survivor,sign,JSON.stringify(changed),/changed recovery log/);
  let bundle=offline(survivor,sign,draft.stdout).stdout;
  offline(survivor,install,bundle,/missing survivor approvals/);
  for(const i of [1,4]) bundle=offline(i,sign,bundle).stdout;
  const invalid=JSON.parse(bundle);
  invalid.approvals[1]=invalid.approvals[survivor];
  offline(1,install,JSON.stringify(invalid),/invalid cluster data/);
  for(const i of [survivor,1,4]) offline(i,install,bundle);
  assert.match(offline(1,install,bundle).stderr,/Already installed/);
  console.log('Recovered a committed prefix with two voters lost. Rejected live export, tampering, wrong pin and incomplete approvals.');
  for(const i of [1,4,survivor]) compose(i,'start','node');
  await wait(8000);
  const owner=await login(survivor,survivor);
  const state=await api(owner,'status');
  assert.deepEqual(state.peers.filter(p=>p.voter).map(p=>p.name),[hosts[survivor],hosts[1],hosts[4]].sort());
  assert.deepEqual(state.peers.filter(p=>p.retired).map(p=>p.name),[hosts[survivor===0?2:0],hosts[3]]);
  assert.equal(state.pages[0].head,first.pages[0].head);
  const remote=await login(1,survivor,false,true);
  await remote.locator('#versions').selectOption('1');
  const restore=remote.waitForEvent('download');
  await remote.locator('.file').filter({hasText:'dashboard.txt'}).getByRole('button').click();
  assert.equal(readFileSync(await (await restore).path(),'utf8'),'Synthetic browser setup '+hosts[survivor]);
  await owner.click('#manage');
  await owner.click('[data-tab=storage]');
  await submit(owner,'save',{upload:'64'},true);
  await submit(owner,'save',{upload:'256',download:'256'});
  const before=await api(owner,'status');
  const bytes=randomBytes(1024*1024);
  writeFileSync(source(survivor)+'/paced.bin',bytes);
  const start=Date.now();
  await api(owner,'backup');
  for(let i=0;i<60;i++){
    await wait(600);
    const next=await api(owner,'status');
    if(next.job==='Complete' && next.pages.length>before.pages.length) break;
    assert.ok(i<59,'post-recovery publication: '+next.job);
  }
  const upload=Date.now()-start;
  assert.ok(upload>=7800,'two 1 MiB uploads at 256 KiB/s');
  const reader=await login(survivor,survivor);
  const file=reader.locator('.file').filter({hasText:'paced.bin'}).getByRole('button');
  await file.waitFor();
  const download=reader.waitForEvent('download');
  const then=Date.now();
  await file.click();
  assert.deepEqual(readFileSync(await (await download).path()),bytes);
  const elapsed=Date.now()-then;
  assert.ok(elapsed>=3900,'one 1 MiB download at 256 KiB/s');
  console.log('Verified pre-loss restore and post-recovery publication, timed upload and download (ms)',upload,elapsed);
}

async function checkStorage(page, host, quota) {
  // Independently measure the dedicated synthetic volume, including directory
  // blocks and the logical floor for sparse files. Never inspect file contents.
  const lines = docker(['exec',address(host),'find','/storage','-exec','stat',
    '--printf','%s %b %n\\n','{}','+']).trim().split('\n');
  let occupied = 0, staging = 0;
  for (const line of lines) {
    const match = line.match(/^(\d+) (\d+) (\/storage(?:\/.*)?)$/);
    assert.ok(match, 'expected a disposable volume stat line');
    const charge = Math.max(Number(match[1]), Number(match[2]) * 512);
    if (/^\/storage\/(?:chunks|metadata)\/[0-9a-f]{2}\/\.tmp[A-Za-z0-9]{6}$/.test(match[3])) staging += charge;
    else occupied += charge;
  }
  const size = docker(['exec',address(host),'stat','-f','-c','%S %b','/storage']);
  const [unit, blocks] = size.trim().split(' ').map(Number);
  const amount = async id => {
    const value = await page.locator('#contribution-'+id).getAttribute('value');
    assert.match(value, /^\d+$/);
    return Number(value);
  };
  assert.ok(occupied > 0);
  assert.equal(await amount('stored'), occupied);
  assert.equal(await amount('staging'), staging);
  assert.equal(await amount('used'), occupied + staging);
  assert.equal(await amount('quota'), quota);
  assert.equal(await amount('reserved'), 0, 'finished transfers have no active reservation');
  const free = await amount('free');
  assert.ok(free > 0 && free <= unit * blocks, 'expected available filesystem space, not quota');
}

async function operations(alice,roster,pin) {
  await alice.click('#manage');
  await alice.locator('.badge').filter({hasText:'3 of 3'}).waitFor();
  assert.match(await alice.locator('.host-row').nth(1).innerText(), /Member/);
  await alice.setViewportSize({width:375,height:760});
  assert.ok(await alice.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  await alice.setViewportSize({width:1280,height:900});
  const observed=[];
  const onResponse=response=>{
    const request=response.request();
    if (request.method()!=='POST' || !request.url().endsWith('/api')) return;
    const input=request.postDataJSON();
    if (input?.op==='admin' && input.action==='coverage'){
      observed.push(response.json().then(output=>({input,output,ok:response.ok()})));
    }
  };
  alice.on('response',onResponse);
  try { await submit(alice,'coverage'); }
  finally { alice.off('response',onResponse); }
  const scans=await Promise.all(observed);
  assert.ok(scans.length>1,'Fixture must exercise automatic paging');
  const firstScan=scans[0].output;
  const collected=new Set();
  let offset=0;
  for (const {input,output,ok} of scans){
    assert.ok(ok);
    assert.equal(input.offset,offset);
    if (offset) assert.equal(input.view,firstScan.view,'Continuation must bind to the same signed snapshot and roster');
    assert.equal(output.view,firstScan.view);
    assert.equal(output.total,firstScan.total);
    assert.ok(output.objects.length>0 && output.objects.length<=16);
    for (const {id} of output.objects){
      assert.ok(!collected.has(id),'Page must not replay an object');
      collected.add(id);
    }
    offset+=output.objects.length;
  }
  assert.equal(offset,firstScan.total);
  const coverage=await alice.textContent('#coverage');
  assert.ok(coverage.includes(coverageBytes+' B in two or more zones'));
  const sample=await alice.textContent('#protection-sample');
  assert.match(sample,/Protected at the check: every required object/);
  assert.match(sample,/This is not a restore test/);
  assert.match(coverage,/Simulated zone loss/);
  assert.ok(coverage.includes(coverageBytes+' B readable'));
  const exported = alice.waitForEvent('download');
  await alice.getByRole('button', {name:'Download baseline IDs'}).click();
  const file = await exported;
  assert.equal(file.suggestedFilename(), 'baseline.ids');
  const seq = Number(await alice.inputValue('#check-version'));
  const signedIndex = await alice.evaluate(async seq => {
    const result = await fetch('/api', {method:'POST', headers:{'Content-Type':'application/json'},
      body:JSON.stringify({op:'index',seq})});
    if (!result.ok) throw Error('Signed index unavailable');
    return result.json();
  },seq);
  const ids = signedIndex.dependencies.map(object => object.id).sort();
  assert.deepEqual([...collected].sort(),ids);
  assert.equal(readFileSync(await file.path(),'utf8'), ids.join('\n')+'\n');
  console.log('Verified '+scans.length+' signed coverage pages and the exact baseline export.');
  await alice.click('[data-tab=storage]');
  await alice.click('[data-tab=overview]');
  assert.equal(Number(await alice.inputValue('#check-version')),seq);
  assert.match(await alice.textContent('#last-coverage'),new RegExp('Last sampled result for snapshot #'+seq));
  assert.match(await alice.textContent('#last-coverage'),/Protected at the check/);
  assert.match(await alice.textContent('#last-coverage'),/Run a new check/);
  assert.equal(await alice.getByRole('button',{name:'Download baseline IDs'}).count(),0,
    'A historical summary must not offer a fresh rehearsal baseline');
  const other = await alice.locator('#check-version option').evaluateAll(
    (entries, current) => entries.find(entry=>entry.value!==current)?.value, String(seq));
  if (other) {
    await alice.selectOption('#check-version', other);
    assert.equal(await alice.textContent('#last-coverage'),'');
    await alice.selectOption('#check-version', String(seq));
  }
  if (process.env.SR_SCREENSHOT) await alice.screenshot({path:'target/dashboard.png',fullPage:true});
  await denied(await login(1,0));
  const recovery = await login(0,0,false,true);
  await denied(recovery);
  assert.equal((await recovery.request.get(origin(0,true)+'/manage.mjs')).status(),404);
  assert.equal((await recovery.request.get(origin(0,true)+'/coverage-progress.mjs')).status(),404);
  console.log('Real snapshot receipts and both recovery access boundaries passed.');
  const bob = await login(1,1,true);
  await bob.click('#manage');
  await bob.click('[data-tab=storage]');
  await submit(bob, 'save', {quota:'0', interval:'3600',upload:'128',download:'256'});
  await checkStorage(bob, 1, 0);
  assert.match(await bob.locator('#storage-audit-summary').textContent(),/^(Startup audit|Background sweep) completed /);
  for (const category of ['orphan','missing','corrupt','unexpected']) {
    assert.equal(await bob.locator('#storage-audit-'+category).textContent(),
      ['orphan','unexpected'].includes(category) ? '1' : '0', 'Expected local audit count for '+category);
  }
  console.log('Dashboard storage charges matched the disposable volume at zero quota.');
  await submit(bob, 'preview');
  assert.match(await drainResult(bob), /published allocations/);
  await submit(bob, 'drain', {confirm:'dan'}, true);
  await submit(bob, 'drain', {confirm:'bob'});
  assert.match(await drainResult(bob), /released/);
  assert.equal(docker(['exec',address(1),'cat',auditPath]),auditSample,
    'The audit and drain must not remove unclaimed files');
  assert.equal(docker(['exec',address(1),'cat',auditLookalike]),auditSample,
    'Temporary-looking operator files remain stored and are never removed by the audit');
  await alice.click('[data-tab=membership]');
  await submit(alice,'invite',{name:'eve'});
  await alice.click('[data-revoke]');
  await alice.locator('[data-revoke]').waitFor({state:'hidden'});
  await bob.click('[data-tab=membership]');
  await submit(bob,'prepare',{address:address(1)+':8443'});
  await submit(alice,'move',{pin:await bob.textContent('#move-pin'),payload:await transfer(bob)});
  await alice.getByText('Import a signed update').click();
  await submit(alice,'update',{payload:roster},true);
  await submit(alice,'send');
  assert.match(await alice.textContent('#notice'), /accepted/);
  await submit(alice,'activate');
  await wait(6500);
  const updated = await login(1,1);
  await updated.click('#manage');
  await updated.click('[data-tab=storage]');
  assert.equal(await updated.inputValue('[name=quota]'),'0');
  assert.equal(await updated.inputValue('[name=interval]'),'3600');
  assert.equal(await updated.inputValue('[name=upload]'),'128');
  assert.equal(await updated.inputValue('[name=download]'),'256');
  await submit(updated,'defaults');
  assert.equal(await updated.inputValue('[name=upload]'),'0');
  assert.equal(await updated.inputValue('[name=quota]'),'10737418240');
  console.log('Live invitation and revocation, drain, signed TLS move, distribution, reload and persisted preferences passed.');
  compose(0,'stop','-t','1','node');
  const active = await login(1,1);
  const eve = await open(4);
  await active.click('#manage');
  await active.click('[data-tab=membership]');
  await submit(active, 'invite', {name:'eve'});
  await submit(eve, 'claim', {pin, payload:await transfer(active)});
  await submit(active, 'approve', {pin:await eve.textContent('#device-pin'),payload:await transfer(eve)});
  await submit(eve,'install',{payload:await transfer(active)});
  await submit(active,'send');
  assert.match(await active.textContent('#notice'), /retry for alice$/);
  await Promise.all([active,eve].map(p => submit(p,'activate')));
  await wait(7500);
  compose(0,'start','node');
  let caughtUp = false;
  for (let i=0; i<80; i++) {
    try {
      caughtUp = JSON.parse(docker(['exec',address(0),'cat','/state/roster.json'])).edits.at(-1).change.data.Add?.name === 'eve';
    } catch { /* The returning founder is starting. */ }
    if (caughtUp) break;
    await wait(1000);
  }
  assert.ok(caughtUp, 'returning founder missed the non-founder admission');
  const member = await login(4,4,true);
  await member.click('#manage');
  await member.locator('.host-row').nth(4).waitFor();
  assert.match(await member.locator('.host-row').nth(4).innerText(), /Member/);
  await member.click('[data-tab=membership]');
  assert.equal(await member.locator('#do-invite').count(),1);
  assert.equal(await member.evaluate(async () => (await fetch('/api', {
    method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({op:'admin',action:'invite',name:'test'}),
  })).status),200);
  console.log('Existing group approved a fifth host, which published a backup and issued an invitation.');

  // Remove a voter before the handoff. The two continuing voters must
  // persist the barrier and the incoming voter must learn the old log.
  const coordinator = await login(4,4);
  await coordinator.click('#manage');
  await coordinator.click('[data-tab=membership]');
  compose(3,'stop','-t','1','node');
  await coordinator.selectOption('#do-replace [name=name]','dan');
  await coordinator.selectOption('#do-replace [name=incoming]','eve');
  await submit(coordinator,'replace',{confirm:'dan'});
  const handoff = JSON.parse(await transfer(coordinator));
  assert.equal(handoff.edits.at(-1).author,4);
  assert.deepEqual(Object.keys(handoff.edits.at(-1).votes),['0','2']);
  await submit(coordinator,'send');
  assert.match(await coordinator.textContent('#notice'),/retry for dan$/);
  await submit(coordinator,'activate');
  await wait(8500);
  const promoted = await login(4,4);
  const call = (p,data) => p.evaluate(async input => {
    const response=await fetch('/api',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(input)});
    return response.ok ? response.json() : {failure:response.status};
  },data);
  const status = p => call(p,{op:'status'});
  const until = async (check,description,ms=40000) => {
    const end=Date.now()+ms;
    while(Date.now()<end){
      if(await check())return;
      await wait(1200);
    }
    throw Error('Timed out waiting for '+description);
  };
  await until(async ()=>(await status(promoted)).job!=='Backing up','post-handoff catch-up');
  const old = await status(promoted);
  assert.equal(old.peers[4].voter,true);
  assert.equal(old.peers[3].voter,false);
  const chunks = async seq => (await call(promoted,{op:'index',seq})).dependencies.filter(d=>d.kind===1).map(d=>d.id);
  assert.equal((await chunks(1)).length,2);
  // One continuing voter also goes offline. A new publication now needs Eve.
  compose(2,'stop','-t','1','node');
  writeFileSync(source(4)+'/dashboard.txt','new file after voter replacement');
  await call(promoted,{op:'backup'});
  await until(async () => {
    const s=await status(promoted);
    return s.job==='Complete' && s.pages.length>old.pages.length;
  },'new voter to certify a snapshot',55000);
  const baseline=(await status(promoted)).pages.length;
  // The first degraded backup can legitimately re-encrypt a chunk whose
  // previous replicas went offline. Compare two captures on the same pair.
  const first=await chunks(baseline);
  writeFileSync(source(4)+'/dashboard.txt','second version on the surviving pair');
  await call(promoted,{op:'backup'});
  await until(async () => {
    const s=await status(promoted);
    return s.job==='Complete' && s.pages.length>baseline;
  },'retention fixture',55000);
  const newest=(await status(promoted)).pages.length;
  const latest=await chunks(newest);
  const shared=first.filter(id=>latest.includes(id));
  const unique=first.filter(id=>!latest.includes(id));
  assert.equal(shared.length,1);
  assert.equal(unique.length,1);
  compose(2,'start','node');
  console.log('Replaced an offline voter and published with the promoted voter and one survivor.');
  await wait(6500);
  await promoted.click('#manage');
  await promoted.click('[data-tab=storage]');
  const plan=async()=>submit(promoted,'retention',{keep:'1',grace:'1'});
  const schedule=async()=>submit(promoted,'expire',{confirm:'eve',password:passwords[4]});
  await plan();
  await submit(promoted,'expire',{confirm:'eve',password:secret()},true);
  await schedule();
  await submit(promoted,'cancel');
  await promoted.check('#do-retention [name=recurring]');
  await plan();
  await schedule();
  assert.equal((await status(promoted)).expired,0);
  console.log('Owner proof, cancellation and grace period verified.');
  // Eve is the source and a voter. Pause both other voters before the
  // scheduled deadline; Bob remains reachable but cannot vote. Observe
  // a real post-grace commit attempt, not merely an incomplete countdown.
  assert.deepEqual(old.peers.filter(p=>p.voter).map(p=>p.name),['alice','carol','eve']);
  const inventory=i=>docker(['exec',address(i),'find','/storage/chunks','-type','f']).split('\n');
  const hasChunk=(list,id)=>list.includes('/storage/chunks/'+id.slice(0,2)+'/'+id);
  assert.ok(hasChunk(inventory(1),unique[0]),'Bob must hold a pre-existing exclusive chunk');
  compose(0,'stop','-t','1','node');
  compose(2,'stop','-t','1','node');
  const info=p=>call(p,{op:'admin',action:'info'});
  await until(async () => {
    const retention=(await info(promoted)).retention;
    return retention?.committing && /majority|quorum/i.test(retention.status);
  },'post-grace expiration attempt without quorum',110000);
  assert.equal((await status(promoted)).expired,0);
  assert.ok((await chunks(baseline)).includes(unique[0]),'Older snapshot must remain visible');
  assert.ok(hasChunk(inventory(1),unique[0]),'The minority must not reclaim exclusive ciphertext');
  compose(0,'start','node');
  compose(2,'start','node');
  await until(async () => {
    try {
      const checks=await Promise.all([0,2].map(i=>fetch(origin(i)+'/healthz')));
      return checks.every(r=>r.ok);
    } catch { return false; }
  },'returning voters');
  console.log('Post-grace expiration waited for quorum without hiding history or reclaiming ciphertext.');
  // A dashboard opened before the outage need not still have a usable
  // session after grace and re-election. Observe the durable commit from
  // a fresh authenticated browser without resubmitting the signed plan.
  const afterQuorum=await login(4,4);
  let observation;
  // First observe the saved expiration commit and its reclamation with
  // normal quota. Do not add a competing release during Raft re-election.
  try {
    await until(async () => {
      observation=await status(afterQuorum);
      if (observation.failure) return false;
      const {expired}=observation;
      assert.ok(Number.isSafeInteger(expired), 'Status must include an expiration counter');
      assert.ok(expired<=newest-1,'Expiration crossed its signed cutoff');
      return expired===newest-1;
    },'signed tombstone after quorum returns',95000);
  } catch(error) {
    const report=await info(afterQuorum).catch(()=>null);
    const state=report?.retention;
    console.error('Retention after voter return:', JSON.stringify({
      statusHttp:observation?.failure, infoHttp:report?.failure,
      expired:state?.expired, committing:state?.committing, status:state?.status,
    }));
    throw error;
  }
  const retained=await call(afterQuorum,{op:'index',seq:newest});
  assert.ok(retained.dependencies?.length,'Fresh session can read the retained index');
  assert.ok((await call(afterQuorum,{op:'index',seq:1})).failure,'Expired index is refused');
  const files=()=>[0,1,2].map(inventory);
  await until(async()=>files().every(list=>!hasChunk(list,unique[0])),'exclusive chunk reclamation',55000);
  assert.ok(files().filter(list=>hasChunk(list,shared[0])).length>=2);
  const survivor=await login(0,4,false,true);
  await survivor.locator('.file').filter({hasText:'shared.txt'}).waitFor();
  assert.equal(await survivor.locator('#versions option').count(),1);
  const download=survivor.waitForEvent('download');
  await survivor.locator('.file').filter({hasText:'shared.txt'}).getByRole('button').click();
  assert.equal(readFileSync(await (await download).path(),'utf8'),'retained shared chunk');
  console.log('Reclaimed only expired ciphertext and restored a shared chunk through a different gateway.');
  const worker=await login(1,1);
  await worker.click('#manage');
  await worker.click('[data-tab=storage]');
  await worker.check('#do-save [name=balance]');
  await submit(worker,'save',{quota:'1',interval:'0'});
  await until(async () => (await info(worker)).balanceStatus?.moved>0,'a quota-triggered release');
  console.log('Automatic migration released an allocation after a nonzero quota reduction.');
  // Restore previously expired plaintext on the source. A restarted voter
  // must preserve its log and expiration, and allocate fresh ciphertext.
  writeFileSync(source(4)+'/dashboard.txt','new file after voter replacement');
  compose(4,'restart','-t','1','node');
  await until(async () => {
    try { return (await (await fetch(origin(4)+'/healthz')).text()).trim()==='ok'; }
    catch { return false; }
  }, 'restarted voter');
  const restarted=await login(4,4);
  await until(async () => {
    const s=await status(restarted);
    if (s.job==='Complete' && s.pages.length>newest) return true;
    if (s.job!=='Backing up') await call(restarted,{op:'backup'});
    return false;
  },'publication after restarting the new voter',65000);
  const finalState=await status(restarted);
  assert.equal(finalState.expired,newest-1);
  const again=await call(restarted,{op:'index',seq:finalState.pages.length});
  assert.ok(!again.dependencies.some(d=>d.id===unique[0]));
  console.log('Voter restart preserved expiration and reintroduced content used a new allocation.');
  assert.equal((await info(restarted)).retention.rolling.keep,1);
  await until(async () => (await status(restarted)).expired===finalState.pages.length-1,'second automatic expiration',105000);
  await restarted.click('#manage');
  await restarted.click('[data-tab=storage]');
  await submit(restarted,'cancel');
  assert.equal((await info(restarted)).retention.rolling,null);
  console.log('Recurring policy expired a second batch after restart and was disabled.');
  compose(3,'start','node');
  await until(async () => {
    try {
      const roster = JSON.parse(docker(['exec',address(3),'cat','/state/roster.json']));
      return roster.edits.at(-1).change.signature === handoff.edits.at(-1).change.signature;
    } catch { return false; }
  }, 'returning host to install the certified handoff automatically', 95000);
  const retiring = await login(1,1);
  await retiring.click('#manage');
  await retiring.click('[data-tab=membership]');
  await retiring.selectOption('#do-retire [name=name]','dan');
  await submit(retiring,'retire',{confirm:'dan'});
  await submit(retiring,'send');
  await submit(retiring,'activate');
  await wait(5000);
  assert.throws(() => docker(['exec',address(3),'sh','/app/host.sh','invite','retired-claim']),
    error => /voting majority|retired/.test(error.stderr));
  console.log('A returning host caught up and could no longer authorize invitations after retirement.');
}
