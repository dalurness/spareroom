// The test relay owns no peer credentials; it forwards opaque TCP.
const { Resolver } = require('node:dns').promises;
const net = require('node:net');

const resolver = new Resolver({ timeout: 800, tries: 1 });

function listen(relays, resolve = hostname => resolver.resolve4(hostname), targetPort = 8443) {
  return relays.map(([port, hostname]) => net.createServer(down => {
    let up;
    down.on('error', () => down.destroy());
    down.on('close', () => up?.destroy());
    // Do not use net.connect(hostname)'s blocking getaddrinfo pool. When
    // stopped containers disappear from Docker DNS, their pending lookups
    // can otherwise delay unrelated connections to healthy peers.
    Promise.resolve().then(() => resolve(hostname)).then(([address]) => {
      if (down.destroyed) return;
      up = net.connect(targetPort, address);
      up.on('error', () => down.destroy());
      down.pipe(up).pipe(down);
    }).catch(() => down.destroy());
  }).listen(port));
}

module.exports = { listen };
