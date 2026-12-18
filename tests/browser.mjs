// Run only on the disposable cluster provisioned in tests/container.sh.
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {join} from 'node:path';
import {appendFile,readFile,writeFile} from 'node:fs/promises';
import {chromium} from 'playwright-core';

const mode = process.argv[2];
assert.ok(['source','recovery'].includes(mode));
const source = mode === 'source';
const port = source ? process.env.SPAREROOM_PORT : process.env.SPAREROOM_RECOVERY_PORT;
assert.match(process.env.COMPOSE_PROJECT_NAME, /^srdrill[0-9]+$/);
assert.ok(port);
const origin = 'http://localhost:' + port;
const browser = await chromium.launch({channel:process.env.BROWSER_CHANNEL, headless:true});
const page = await browser.newPage();
page.setDefaultTimeout(15000);
page.on('pageerror', e => console.error(e.message));
const corruptObject=process.env.SPAREROOM_CORRUPT_OBJECT;
const repairedObject=process.env.SPAREROOM_REPAIRED_OBJECT;
assert.ok(!(corruptObject && repairedObject));
const trackedObject=corruptObject ?? repairedObject;
if (trackedObject) assert.match(trackedObject,/^[0-9a-f]{64}$/);
const trackedResponses=[];
page.on('response', r => {
  const request=r.request();
  const data=request.method()==='POST' ? request.postDataJSON() : null;
  if (!r.ok()) console.log('HTTP',r.status(),r.url(),data?.op);
  if (trackedObject && data?.op==='object' && data.kind===1 && data.id===trackedObject) {
    trackedResponses.push([data.attempt,r.status()]);
  }
});
const reads = [];
page.on('request', req => {
  if (req.method() !== 'POST') return;
  const data = req.postDataJSON();
  if (data.op === 'object') reads.push(data);
});
try {
  await page.addInitScript(() => { delete window.showSaveFilePicker; });
  await page.goto(origin);
  assert.equal(await page.locator('input').count(), 0);
  assert.equal((await page.request.post(origin + '/api', {
    headers:{origin}, data:{op:'status'}
  })).status(),403);
  await page.locator('#continue').click();
  await page.locator('#user').waitFor();
  const password = 'disposable browser regression passphrase';
  if (source && await page.locator('#code').isVisible()) {
    const code = execFileSync('docker', ['compose','exec','-T','source','cat','/state/setup'], {encoding:'utf8'}).trim();
    await page.fill('#code', code);
    await page.fill('#confirm', password);
  }
  await page.fill('#user','drill');
  await page.fill('#pass',password);
  await page.click('#submit');
  await page.locator('#workspace').waitFor();
  assert.equal(await page.locator('#backup').isVisible(),source);
  if(source) {
    await page.locator('#versions option').first().waitFor({state:'attached'});
    const before = await page.locator('#versions option').count();
    await page.locator('#job').filter({hasText:'Complete'}).waitFor();
    await page.locator('#backup').click();
    await page.waitForFunction(n => document.querySelectorAll('#versions option').length > n, before);
  }
  await page.locator('.file').filter({hasText:'nested'}).getByRole('button').click();
  const hello = page.locator('.file').filter({hasText:'hello.txt'}).getByRole('button');
  await hello.waitFor();
  assert.equal(reads.filter(r=>r.kind===1).length,0);
  async function download(button,expected) {
    const waiting = page.waitForEvent('download');
    await button.click();
    const file = await waiting;
    assert.deepEqual(await readFile(await file.path()),expected);
    if (process.env.SPAREROOM_RESTORE_DIR) {
      assert.match(file.suggestedFilename(), /^(hello\.txt|big\.bin)$/);
      await file.saveAs(join(process.env.SPAREROOM_RESTORE_DIR,file.suggestedFilename()));
    }
  }
  await download(hello,Buffer.from('A real backup round trip'));
  assert.equal(new Set(reads.filter(r=>r.kind===1).map(r=>r.id)).size,1);
  await page.locator('#crumbs button').first().click();
  const throttle = process.env.SPAREROOM_THROTTLE_READ === '1';
  const target = 1048576;
  if (throttle) {
    const network = await page.context().newCDPSession(page);
    await network.send('Network.enable');
    await network.send('Network.emulateNetworkConditions',{
      offline:false, latency:100, downloadThroughput:target, uploadThroughput:target,
    });
  }
  const transferStart=performance.now();
  await download(page.locator('.file').filter({hasText:'big.bin'}).getByRole('button'),Buffer.alloc(4194305));
  if (throttle) {
    const elapsedSeconds=(performance.now()-transferStart)/1000;
    assert.ok(elapsedSeconds>2.5,'the browser restores under a real bandwidth limit');
    const row={phase:'throttled_browser_download',file_bytes:4194305,
      configured_bytes_per_second:target,elapsed_seconds:elapsedSeconds};
    console.log(JSON.stringify(row));
    if (process.env.SPAREROOM_PROFILE_OUT) {
      await appendFile(process.env.SPAREROOM_PROFILE_OUT,JSON.stringify(row)+'\n');
    }
  }
  const selected=[...new Set(reads.filter(r=>r.kind===1).map(r=>r.id))].sort();
  assert.equal(selected.length,3);
  if (process.env.SPAREROOM_SELECTED_OBJECTS) {
    assert.ok(!source);
    for (const id of selected) assert.match(id,/^[0-9a-f]{64}$/);
    const paths=selected.map(id=>'/storage/chunks/'+id.slice(0,2)+'/'+id);
    await writeFile(process.env.SPAREROOM_SELECTED_OBJECTS,paths.join('\n')+'\n',{flag:'wx'});
  }
  if (trackedObject) {
    assert.ok(!source && selected.includes(trackedObject));
    assert.deepEqual(trackedResponses, corruptObject ? [[0,503],[1,200]] : [[0,200]]);
    console.log(corruptObject
      ? 'The browser retried the rejected ciphertext and verified the full download.'
      : 'After restart, the repaired worker served the selected object on the first attempt.');
  }
  console.log(mode,'verified single and multi-chunk files, metadata-only browsing, retries',reads.filter(r=>r.attempt>0).length);
  if (process.env.SPAREROOM_PRESSURE_READ === '1') {
    assert.ok(!source);
    assert.match(process.env.SPAREROOM_PRESSURE_SHA,/^[a-f0-9]{64}$/);
    const chunkCount=Number(process.env.SPAREROOM_PRESSURE_CHUNKS??17);
    assert.ok(Number.isInteger(chunkCount) && chunkCount>=17 && chunkCount<=65 && (chunkCount-17)%3===0);
    const largeFile=page.locator('.file').filter({hasText:'pressure.bin'}).getByRole('button');
    const beforeLargeFile=reads.length;
    await largeFile.click();
    await page.locator('#result').filter({hasText:'64 MiB download limit'}).waitFor();
    assert.ok(reads.slice(beforeLargeFile).some(entry=>entry.kind===2),
      'The fallback checks the authenticated file manifest');
    assert.ok(!reads.slice(beforeLargeFile).some(entry=>entry.kind===1),
      'An oversized fallback download must not request file chunks');
    await page.evaluate(() => {
      // Headless Chromium has no native picker. Keep the app's real
      // WritableStream path, but hash each write instead of opening a file.
      window.showSaveFilePicker = async () => ({async createWritable() {
        const hasher=await globalThis.hashwasm.createSHA256();
        let total=0, maxWrite=0;
        return new WritableStream({
          write(part) {
            total+=part.length;
            maxWrite=Math.max(maxWrite,part.length);
            hasher.update(part);
          },
          close() { window.pressureResult={total,maxWrite,sha256:hasher.digest('hex')}; },
        });
      }});
    });
    const requested=new Set();
    let interrupted;
    let retried=false;
    await page.route(origin+'/api',async route=>{
      const req=route.request();
      const body=req.method()==='POST' ? req.postDataJSON() : null;
      if (body?.op==='object' && body.kind===1) {
        requested.add(body.id);
        if (interrupted===body.id && body.attempt>0) retried=true;
        if (!interrupted && requested.size===8 && body.attempt===0) {
          interrupted=body.id;
          await route.abort('connectionreset');
          return;
        }
      }
      await route.continue();
    });
    const started=performance.now();
    await largeFile.click();
    await page.waitForFunction(()=>window.pressureResult,{},{timeout:120000});
    const result=await page.evaluate(()=>window.pressureResult);
    assert.equal(result.total,chunkCount*4*1048576);
    assert.equal(result.maxWrite,4*1048576);
    assert.equal(result.sha256,process.env.SPAREROOM_PRESSURE_SHA);
    assert.equal(requested.size,chunkCount);
    assert.ok(interrupted&&retried,'a later replica served the interrupted object');
    const row={phase:'memory_capped_stream',file_bytes:result.total,largest_browser_write:result.maxWrite,
      elapsed_seconds:(performance.now()-started)/1000,interrupted_and_retried:true};
    console.log(JSON.stringify(row));
    if (process.env.SPAREROOM_PROFILE_OUT) {
      await appendFile(process.env.SPAREROOM_PROFILE_OUT,JSON.stringify(row)+'\n');
    }
    await page.unroute(origin+'/api');

    // Hold the second chunk transfer open while signing out. The write
    // sink must abort, not close, before allowing the logout navigation.
    await page.evaluate(() => {
      window.interruptedSave = {writes:0, closed:false, aborted:false};
      window.showSaveFilePicker = async () => ({async createWritable() {
        return new WritableStream({
          write() { window.interruptedSave.writes++; },
          close() { window.interruptedSave.closed=true; },
          abort() { window.interruptedSave.aborted=true; },
        });
      }});
    });
    let chunkReads=0;
    const {promise:sinkAborted,resolve:markAborted,reject:reportFailure}=Promise.withResolvers();
    const {promise:releaseChunk,resolve:unblockChunk}=Promise.withResolvers();
    await page.route(origin+'/api',async route=>{
      const req=route.request();
      const body=req.method()==='POST' ? req.postDataJSON() : null;
      if (body?.op==='object' && body.kind===1 && ++chunkReads===2) {
        await releaseChunk;
        await route.abort().catch(()=>{});
        return;
      }
      if (body?.op==='logout') {
        try {
          await page.waitForFunction(()=>window.interruptedSave.aborted);
          const state=await page.evaluate(()=>window.interruptedSave);
          assert.deepEqual(state,{writes:1,closed:false,aborted:true});
          markAborted();
        } catch(error) {
          reportFailure(error);
        } finally {
          unblockChunk();
        }
      }
      await route.continue();
    });
    let requestedChunks=0;
    const secondChunk=page.waitForRequest(req=>req.method()==='POST' &&
      req.postDataJSON()?.op==='object' && req.postDataJSON()?.kind===1 && ++requestedChunks===2);
    await largeFile.click();
    await secondChunk;
    await page.click('#logout');
    await sinkAborted;
    console.log('Sign-out aborted a partly written download without committing the destination.');
  } else {
    await page.click('#logout');
  }
  await page.locator('#gate').waitFor();
  assert.equal((await page.request.post(origin + '/api', {
    headers:{origin}, data:{op:'status'}
  })).status(),403);
} catch(e) {
  console.error(await page.locator('body').innerText());
  throw e;
} finally {await browser.close();}
