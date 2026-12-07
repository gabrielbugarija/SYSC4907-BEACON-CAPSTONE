import http from 'node:http';
import { once } from 'node:events';
import { readFile } from 'node:fs/promises';
import { createReadStream } from 'node:fs';
import assert from 'node:assert/strict';
import { dashboardFeed } from './dashboard-feed.mjs';
import { scoreCapture } from '@beacon/flow-monitor';

const files = new Map([
  ['/', ['index.html', 'text/html']],
  ['/app.js', ['app.js', 'text/javascript']],
  ['/react.js', ['node_modules/react/umd/react.production.min.js', 'text/javascript']],
  ['/react-dom.js', ['node_modules/react-dom/umd/react-dom.production.min.js', 'text/javascript']],
]);
const paths = [...files.keys(), '/api/health', '/api/results'];
const webControls = [
  {path:'/api/health'},
  {path:'/api/search?q=Reilly'},
  {path:'/api/search?q=O%27Reilly'},
  {path:'/api/search?q=temperature'},
  {path:'/api/search?q=4%20%3C%205%20%3E%202'},
  {path:'/api/session', status:401, headers:{Authorization:'Basic ' + Buffer.from('demo:incorrect').toString('base64')}},
];
const fileIndex = process.argv.indexOf('--capture-file');
const useStdin = process.argv.includes('--capture-stdin');
if (fileIndex >= 0 && (!process.argv[fileIndex + 1] || useStdin)) {
  throw Error('Specify one PCAP input with --capture-file PATH or --capture-stdin');
}
const scope = process.argv.includes('--horizontal-scan') ? 'horizontal-scan' : 'all';
const live = (fileIndex >= 0 || useStdin) ? dashboardFeed(scope) : null;
const port = Number(process.env.BEACON_DEMO_PORT ?? 43127);
const server = http.createServer(async (req, res) => {
  try {
    if (req.method !== 'GET') { res.writeHead(405).end(); return; }
    const url = new URL(req.url, 'http://localhost');
    if (url.pathname === '/api/capture') {
      res.writeHead(200, {'Content-Type':'application/json','Cache-Control':'no-store'})
        .end(JSON.stringify(live?.state ?? {mode:'saved'}));
      return;
    }
    if (live && url.pathname === '/api/events') {
      live.subscribe(res);
      return;
    }
    if (url.pathname === '/api/search') {
      const query = url.searchParams.get('q') ?? '';
      const matches = ['Reilly', "O'Reilly", 'temperature'].filter(item => item === query);
      res.writeHead(200, {'Content-Type':'application/json'}).end(JSON.stringify(matches));
      return;
    }
    if (url.pathname === '/api/session') {
      // A fixed denial models the response to one rejected demo sign-in.
      res.writeHead(401, {'WWW-Authenticate':'Basic realm="demo"'}).end('Unauthorized');
      return;
    }
    const entry = files.get(req.url);
    if (entry) {
      const body = await readFile(new URL(entry[0], import.meta.url));
      res.writeHead(200, {'Content-Type': entry[1]}).end(body);
    } else if (req.url === '/api/results') {
      let report = [];
      try { report = JSON.parse(await readFile(new URL('runs/latest.json', import.meta.url))); }
      catch (error) { if (error.code !== 'ENOENT') throw error; }
      res.writeHead(200, {'Content-Type':'application/json','Cache-Control':'no-store'}).end(JSON.stringify(report));
    } else if (req.url === '/api/health') {
      res.writeHead(200, {'Content-Type':'application/json'}).end('{"ok":true}');
    } else res.writeHead(404).end();
  } catch (error) { console.error(error); res.writeHead(500).end(); }
});
server.listen(port, '127.0.0.1');
await once(server, 'listening');
if (live) {
  const controller = new AbortController();
  function stop() {
    controller.abort();
    server.close();
    server.closeAllConnections();
  }
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);
  const input = useStdin ? process.stdin : createReadStream(process.argv[fileIndex + 1]);
  (async () => {
    try {
      for await (const event of scoreCapture(input, {signal:controller.signal, scope})) live.accept(event);
      live.finish();
    } catch (err) {
      if (!controller.signal.aborted) { console.error(err); live.finish(err); }
    }
  })();
}

if (process.argv.includes('--scenarios')) {
  try {
    const {exerciseScenarios} = await import('./scenarios.mjs');
    await exerciseScenarios(port);
  } finally { server.close(); }
} else if (process.argv.includes('--exercise')) {
  try {
    const cases = process.argv.includes('--web-controls') ? webControls : paths.map(path => ({path}));
    for (const {path, headers, status = 200} of cases) {
      // A fresh connection makes each HTTP exchange traceable to a captured flow.
      const req = http.get({hostname:'127.0.0.1', port, path, headers, agent:false, timeout:5000});
      req.on('timeout', () => req.destroy(new Error('Request timed out')));
      const [res] = await once(req, 'response');
      const clientPort = res.socket.localPort;
      let bytes = 0;
      for await (const chunk of res) bytes += chunk.length;
      assert.equal(res.statusCode, status);
      assert.ok(bytes > 0);
      console.log(JSON.stringify({path, clientPort, bytes, status:res.statusCode}));
    }
  } finally { server.close(); }
} else console.log('BEACON demo at http://127.0.0.1:' + server.address().port);

