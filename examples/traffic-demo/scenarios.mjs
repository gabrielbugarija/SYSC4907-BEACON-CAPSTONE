import assert from 'node:assert/strict';
import { once } from 'node:events';
import http from 'node:http';
import net from 'node:net';
import { setTimeout as pause } from 'node:timers/promises';

const host = '127.0.0.1';

export async function exerciseScenarios(appPort) {
  // Allocate our own ephemeral fixtures. Two close before the client starts.
  const listeners = [];
  const destinations = [];
  let sequence = 0;
  function attempt(scenario, serverPort, path = null) {
    const id = ++sequence;
    return {id, scenario, host, clientPort:20000 + id, serverPort, path, startedMs:Date.now()};
  }
  function record(item, outcome, bytes) {
    console.log(JSON.stringify({...item, endedMs:Date.now(), outcome, bytes}));
  }
  async function get(scenario, path) {
    const item = attempt(scenario, appPort, path);
    const req = http.get({host, port:appPort, localAddress:host, localPort:item.clientPort,
      path, agent:false, timeout:5000});
    req.on('timeout', () => req.destroy(new Error('Local request timed out')));
    const [res] = await once(req, 'response');
    let bytes = 0;
    for await (const chunk of res) bytes += chunk.length;
    assert.equal(res.statusCode, 200);
    record(item, 'HTTP 200', bytes);
  }
  async function connectFixture({port, open}) {
    const item = attempt('connection mix', port);
    const socket = net.createConnection({host, port, localAddress:host, localPort:item.clientPort});
    const closed = new Promise(resolve => socket.once('close', resolve));
    try {
      await once(socket, 'connect');
      socket.end();
      assert.ok(open);
      await closed;
      record(item, 'connected', 0);
    } catch (err) {
      assert.equal(err.code, 'ECONNREFUSED');
      assert.ok(!open);
      await closed;
      record(item, 'refused', 0);
    } finally { socket.destroy(); }
  }
  try {
    for (const open of [true, false, true, false]) {
      const server = net.createServer(socket => socket.resume());
      listeners.push(server);
      server.listen(0, host);
      await once(server, 'listening');
      destinations.push({port:server.address().port, open});
    }
    for (const [i, dest] of destinations.entries()) {
      if (!dest.open) await new Promise(resolve => listeners[i].close(resolve));
    }
    const pages = ['/', '/app.js', '/api/search?q=temperature', '/react.js'];
    for (let round = 0; round < 8; round++) {
      const checks = round % 2 ? ['health monitor', 'heartbeat'] : ['heartbeat', 'health monitor'];
      const work = checks.map(label => get(label, '/api/health'));
      work.push(get('browsing', pages[round % pages.length]));
      work.push(connectFixture(destinations[round % destinations.length]));
      if (round % 2 === 0) {
        for (let client = 0; client < 4; client++) work.push(get('request burst', '/api/health'));
      }
      await Promise.all(work);
      await pause(400);
    }
  } finally {
    for (const server of listeners) if (server.listening) server.close();
  }
}
