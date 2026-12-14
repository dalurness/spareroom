const assert = require('node:assert/strict');
const { once } = require('node:events');
const net = require('node:net');
const { test } = require('node:test');
const { listen } = require('./relay.cjs');

test('an unresolved peer does not delay a healthy TCP route', { timeout: 4000 }, async t => {
  const backend = net.createServer(socket => socket.pipe(socket)).listen(0, '127.0.0.1');
  t.after(() => backend.close());
  await once(backend, 'listening');
  let wakeOffline;
  const started = new Promise(resolve => { wakeOffline = resolve; });
  let failOffline;
  const [offline, online] = listen([[0, 'offline'], [0, 'online']], name => {
    if (name === 'offline') return new Promise((_, reject) => {
      failOffline = reject;
      wakeOffline();
    });
    return Promise.resolve(['127.0.0.1']);
  }, backend.address().port);
  t.after(() => { offline.close(); online.close(); });
  await Promise.all([once(offline, 'listening'), once(online, 'listening')]);

  const waiting = net.connect(offline.address().port, '127.0.0.1');
  t.after(() => waiting.destroy());
  await started;

  const healthy = net.connect(online.address().port, '127.0.0.1');
  t.after(() => healthy.destroy());
  const data = Buffer.from([0, 4, 64, 200, 255]);
  const received = once(healthy, 'data');
  healthy.write(data);
  assert.deepEqual((await received)[0], data);

  const closed = once(waiting, 'close');
  failOffline(new Error('no such peer'));
  await closed;
});
