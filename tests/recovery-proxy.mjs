// A synthetic, loopback-only TLS terminator. Not a production proxy.
import { execFileSync } from 'node:child_process';
import { createHash, X509Certificate } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { request as upstream } from 'node:http';
import { createServer, request } from 'node:https';
import { once } from 'node:events';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

export const hostname = 'recovery.spareroom.test';

export async function recoveryProxy(upstreamPort) {
  const root = mkdtempSync(join(tmpdir(), 'sr-https-'));
  let server;
  try {
    const keyPath = join(root, 'key.pem');
    const certPath = join(root, 'cert.pem');
    execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt',
      'ec_paramgen_curve:P-256', '-nodes', '-days', '1', '-subj',
      '/CN=' + hostname, '-addext', 'subjectAltName=DNS:' + hostname,
      '-keyout', keyPath, '-out', certPath], {stdio:'pipe'});
    const key = readFileSync(keyPath);
    const cert = readFileSync(certPath);
    const spki = createHash('sha256').update(new X509Certificate(cert).publicKey
      .export({type:'spki',format:'der'})).digest('base64');
    server = createServer({key,cert}, (incoming, client) => {
      const peer = upstream({hostname:'127.0.0.1',port:upstreamPort,
        path:incoming.url,method:incoming.method,headers:incoming.headers}, reply => {
        client.writeHead(reply.statusCode,reply.headers);
        reply.on('error',()=>client.destroy());
        reply.pipe(client);
      });
      incoming.on('error',()=>peer.destroy());
      client.on('close',()=>peer.destroy());
      peer.on('error',()=>{
        if (!client.headersSent) client.writeHead(502).end();
        else client.destroy();
      });
      incoming.pipe(peer);
    }).listen(0,'127.0.0.1');
    await once(server,'listening');
    const port = server.address().port;
    const authority = hostname + ':' + port;
    const origin = 'https://' + authority;
    const probe = ({path='/',method='GET',host=authority,site=origin,data,extra={}}={}) =>
      new Promise((resolve,reject)=>{
        const headers = {host,origin:site,...extra};
        if (data) headers['content-type']='application/json';
        const req = request({host:'127.0.0.1',port,servername:hostname,ca:cert,
          path,method,headers,timeout:10000}, response=>{
          const chunks=[];
          response.on('data',b=>chunks.push(b));
          response.on('end',()=>resolve({status:response.statusCode,headers:response.headers,
            body:Buffer.concat(chunks)}));
          response.on('error',reject);
        });
        req.on('timeout',()=>req.destroy(new Error('HTTPS test request timed out')));
        req.on('error',reject);
        req.end(data && JSON.stringify(data));
      });
    return {origin,probe,close:()=>{
      server.closeAllConnections();
      return new Promise(resolve=>server.close(resolve));
    }, chromiumArgs:[
      '--no-proxy-server',
      '--ignore-certificate-errors-spki-list='+spki,
      '--host-resolver-rules=MAP '+hostname+' 127.0.0.1',
    ]};
  } catch(error) {
    server?.close();
    throw error;
  } finally {
    rmSync(root,{recursive:true,force:true});
  }
}
