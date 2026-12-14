import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { test } from 'node:test';
import { recoveryProxy } from './recovery-proxy.mjs';

test('TLS fixture preserves host, origin, response bytes and cookie restrictions', {timeout:8000}, async t=>{
  const service=createServer(async (req,res)=>{
    const chunks=[];
    for await (const chunk of req) chunks.push(chunk);
    res.setHeader('set-cookie','__Host-sr-example-read=sample; Path=/; Secure; HttpOnly; SameSite=Strict');
    res.end(JSON.stringify({host:req.headers.host,origin:req.headers.origin,
      body:JSON.parse(Buffer.concat(chunks).toString())}));
  }).listen(0,'127.0.0.1');
  t.after(()=>service.close());
  await once(service,'listening');
  const proxy=await recoveryProxy(service.address().port);
  t.after(()=>proxy.close());
  const data={op:'consent'};
  const request=await proxy.probe({path:'/api',method:'POST',data});
  assert.equal(request.status,200);
  assert.deepEqual(JSON.parse(request.body),{host:new URL(proxy.origin).host,origin:proxy.origin,body:data});
  assert.match(request.headers['set-cookie'][0],/; Secure; HttpOnly; SameSite=Strict$/);
});
