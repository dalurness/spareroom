// Exercise the shipped UI and storage with disposable local volumes and distinct signing keys.
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import {mkdirSync, writeFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {setTimeout as wait} from 'node:timers/promises';
import {chromium} from 'playwright-core';

const prefix = 'srdash' + randomBytes(5).toString('hex');
const hosts = ['alice','bob','carol','dan','eve'];
const initial = 4;
const projects = [];
const secret = () => randomBytes(32).toString('hex');
const codes = hosts.map(secret);
const passwords = hosts.map(secret);
const origin = (i, recovery = false) => 'http://localhost:' + ((recovery ? 18900 : 18700) + i);
const address = i => prefix + i + '-node-1';
const source = i => resolve('target', prefix, hosts[i]);
const docker = (args, env = {}) => execFileSync('docker', args, {
  env:{...process.env,...env}, encoding:'utf8', timeout:90000, stdio:['ignore','pipe','pipe'],
});
function compose(i, ...args) {
  docker(['compose','-p',prefix+i,'-f','compose.host.yaml','-f','compose.volume.yaml','-f','compose.recovery.yaml',...args], {
    SPAREROOM_SOURCE:source(i), SPAREROOM_BIND:'127.0.0.1', SPAREROOM_IMAGE:'spareroom:host',
    SPAREROOM_RECOVERY_PORT:String(18900+i), SPAREROOM_RECOVERY_ORIGIN:origin(i,true),
    SPAREROOM_PORT:String(18700+i), SPAREROOM_PEER_PORT:String(18800+i), SPAREROOM_INTERVAL:'0',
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
async function open(i) {
  const p = await browser.newPage();
  p.setDefaultTimeout(30000);
  p.on('pageerror', err => console.error(err.message));
  await p.goto(origin(i));
  assert.equal(await p.locator('input').count(), 0);
  await p.click('#continue');
  if (!i) await submit(p, 'unlock', {code:secret()}, true);
  await submit(p, 'unlock', {code:codes[i]});
  await submit(p, 'init', {name:hosts[i],address:address(i)+':8443'});
  return p;
}
async function login(i, owner, create = false, recovery = false) {
  const p = await browser.newPage();
  p.setDefaultTimeout(40000);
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
  for (let i=0; i<hosts.length; i++) {
    mkdirSync(source(i),{recursive:true});
    writeFileSync(source(i)+'/dashboard.txt', 'Synthetic browser setup ' + hosts[i]);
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
    if (i) docker(['network','connect',prefix+'0_default',address(i)]);
  }
  for (let i=0; i<initial; i++) pages.push(await open(i));
  const founder = pages[0];
  await submit(founder, 'found');
  const pin = await founder.textContent('#cluster-pin');
  for (let i=1; i<initial; i++) {
    const member = pages[i];
    await submit(founder, 'invite', {name:hosts[i]});
    const payload = await transfer(founder);
    if (i === 1) await submit(member, 'claim', {pin:secret(),payload}, true);
    await submit(member, 'claim', {pin,payload});
    await submit(founder, 'approve', {pin:await member.textContent('#device-pin'),payload:await transfer(member)});
  }
  for (const i of [0,2,3]) await founder.check('[name=voters][value='+hosts[i]+']');
  await submit(founder, 'seal');
  const roster = await transfer(founder);
  assert.deepEqual(JSON.parse(roster).data.voters,[0,2,3]);
  const tampered = JSON.parse(roster);
  tampered.data.voters = [0,1,2];
  await submit(pages[1], 'install', {payload:JSON.stringify(tampered)}, true);
  for (const page of pages.slice(1)) await submit(page, 'install', {payload:roster});
  console.log('Browser enrollment, fingerprint rejection and custom voters passed.');
  await Promise.all(pages.map(p => submit(p, 'activate')));
  await Promise.all(pages.map(p => p.waitForSelector('#gate')));
  await wait(5500);
  const alice = await login(0,0,true);
  await alice.click('#manage');
  await alice.locator('.badge').filter({hasText:'3 of 3'}).waitFor();
  assert.match(await alice.locator('.host-row').nth(1).innerText(), /Member/);
  await alice.setViewportSize({width:375,height:760});
  assert.ok(await alice.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  await alice.setViewportSize({width:1280,height:900});
  await submit(alice,'coverage');
  assert.match(await alice.textContent('#coverage'), /[23] zones/);
  if (process.env.SR_SCREENSHOT) await alice.screenshot({path:'target/dashboard.png',fullPage:true});
  await denied(await login(1,0));
  const recovery = await login(0,0,false,true);
  await denied(recovery);
  assert.equal((await recovery.request.get(origin(0,true)+'/manage.mjs')).status(),404);
  console.log('Real snapshot receipts and both recovery access boundaries passed.');
  const bob = await login(1,1,true);
  await bob.click('#manage');
  await bob.click('[data-tab=storage]');
  await submit(bob, 'save', {quota:'0', interval:'3600'});
  await submit(bob, 'preview');
  assert.match(await drainResult(bob), /published allocations/);
  await submit(bob, 'drain', {confirm:'dan'}, true);
  await submit(bob, 'drain', {confirm:'bob'});
  assert.match(await drainResult(bob), /released/);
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
  await submit(updated,'defaults');
  assert.equal(await updated.inputValue('[name=quota]'),'10737418240');
  console.log('Live invitation and revocation, drain, signed TLS move, distribution, reload and persisted preferences passed.');
  const active = await login(0,0);
  const eve = await open(4);
  await active.click('#manage');
  await active.click('[data-tab=membership]');
  await submit(active, 'invite', {name:'eve'});
  await submit(eve, 'claim', {pin, payload:await transfer(active)});
  await submit(active, 'approve', {pin:await eve.textContent('#device-pin'),payload:await transfer(eve)});
  await submit(eve,'install',{payload:await transfer(active)});
  await submit(active,'send');
  assert.match(await active.textContent('#notice'), /accepted/);
  await Promise.all([active,eve].map(p => submit(p,'activate')));
  await wait(7500);
  const member = await login(4,4,true);
  await member.click('#manage');
  await member.locator('.host-row').nth(4).waitFor();
  assert.match(await member.locator('.host-row').nth(4).innerText(), /Member/);
  await member.click('[data-tab=membership]');
  assert.equal(await member.locator('#do-invite').count(),0);
  assert.equal(await member.evaluate(async () => (await fetch('/api', {
    method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({op:'admin',action:'invite',name:'test'}),
  })).status),400);
  console.log('Existing group approved a fifth host, which published a backup and could not issue invitations.');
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
