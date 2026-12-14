import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { parseVault, readVault } from '../web/assets/vault.mjs';

test('the exporter publishes a completed private directory readable by the browser parser', t=>{
  const root=mkdtempSync(join(tmpdir(),'sr-vault-test-'));
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  const source=join(root,'source'), stage=join(root,'stage');
  mkdirSync(source);mkdirSync(stage);
  const run=(file,scratch=stage)=>execFileSync('python3',
    ['plugins/vault/export.py',file,source,scratch],{encoding:'utf8'}).trim();
  const version=run('tests/fixtures/bitwarden-synthetic.csv');
  assert.deepEqual(readdirSync(source),[version]);
  assert.deepEqual(readdirSync(stage),[]);
  const folder=join(source,version), file=join(folder,'vault.srvault.json');
  assert.equal(statSync(folder).mode&0o777,0o700);
  assert.equal(statSync(file).mode&0o777,0o600);
  assert.deepEqual(parseVault(readFileSync(file)),[
    {name:'Pilot sample',username:'pilot',password:'not-a-real, password'}
  ]);
  const encrypted=join(root,'encrypted.json');
  writeFileSync(encrypted,'{"encrypted":true,"data":"never-log"}');
  const refused=spawnSync('python3',['plugins/vault/export.py',encrypted,source,stage],{encoding:'utf8'});
  assert.equal(refused.status,1);
  assert.match(refused.stderr,/original recovery secret/);
  assert.ok(!refused.stderr.includes('never-log'));
  const within=join(source,'incomplete');
  mkdirSync(within);
  const unsafe=spawnSync('python3',['plugins/vault/export.py','tests/fixtures/bitwarden-synthetic.csv',source,within]);
  assert.equal(unsafe.status,1);
  assert.deepEqual(readdirSync(within),[]);
});

test('no parsed entries escape a rejected or oversized verified restore',async ()=>{
  const fake=(bytes,reject=false)=>({async restore(ref,output) {
    const writer=output.getWriter();
    try {
      await writer.write(bytes);
      if (reject) throw Error('hash mismatch');
      await writer.close();
    } finally { writer.releaseLock(); }
  }});
  const valid=new TextEncoder().encode(JSON.stringify({format:'spareroom-vault',version:1,
    created:'2026-12-14T00:00:00Z',entries:[{name:'<img>',username:'example',password:'<script>'}]}));
  await assert.rejects(readVault(fake(valid,true),{}),/hash mismatch/);
  await assert.rejects(readVault(fake(new Uint8Array(2097153)),{}),/Invalid vault size/);
  const [entry]=await readVault(fake(valid),{});
  assert.equal(entry.password,'<script>');
  assert.throws(()=>parseVault(new TextEncoder().encode('{"encrypted":true}')),/original vault recovery secret/);
});
