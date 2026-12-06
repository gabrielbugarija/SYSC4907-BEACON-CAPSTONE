import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createWriteStream } from 'node:fs';
import { mkdir, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { createInterface } from 'node:readline';
import { finished } from 'node:stream/promises';
import { setTimeout as pause } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

process.chdir(fileURLToPath(new URL('.', import.meta.url)));
await mkdir('runs', {recursive:true});
const run = (await mkdtemp('runs/live-')).replaceAll('\\', '/');
const lifetime = AbortSignal.timeout(180_000);
const scoped = process.argv.includes('--horizontal-scan');
const host = spawn(process.execPath, ['server.mjs', '--capture-stdin', ...(scoped ? ['--horizontal-scan'] : [])], {
  env:{...process.env, BEACON_DEMO_PORT:'0'}, stdio:['pipe', 'pipe', 'inherit'],
  windowsHide:true, signal:lifetime,
});
const hostExited = once(host, 'close');
let capture;
try {
  const stdout = createInterface({input:host.stdout});
  const [ready] = await once(stdout, 'line', {signal:lifetime});
  const url = new URL('/api/capture', ready.match(/http:\/\/127\.0\.0\.1:\d+/)[0]);
  async function snapshot() {
    const response = await fetch(url, {signal:lifetime});
    assert.equal(response.status, 200);
    const state = await response.json();
    assert.notEqual(state.status, 'failed', state.error);
    return state;
  }
  assert.equal((await snapshot()).status, 'reading');
  const command = ['unshare', '-Urn', 'sh', 'capture.sh', run, '--stream-scenarios'];
  if (process.platform === 'win32') command.unshift('wsl', '-d', 'Ubuntu-24.04', '--');
  capture = spawn(command[0], command.slice(1), {
    stdio:['ignore', 'pipe', 'inherit'], windowsHide:true, signal:lifetime,
  });
  const file = createWriteStream(run + '/http.pcap');
  const saved = finished(file);
  capture.stdout.pipe(file);
  // Keep the input open until the live API has reported all completed connections.
  capture.stdout.pipe(host.stdin, {end:false});
  const [code] = await once(capture, 'close');
  assert.equal(code, 0, 'Fresh capture failed');
  await saved;
  const requests = (await readFile(run + '/requests.jsonl', 'utf8')).trim()
    .split('\n').map(line => JSON.parse(line));
  assert.equal(requests.length, 48);
  let state;
  do {
    state = await snapshot();
    assert.equal(state.status, 'reading');
    assert.equal(state.unscored, 0);
    if (state.scored >= requests.length) break;
    await pause(200, undefined, {signal:lifetime});
  } while (true);
  assert.equal(state.scored, requests.length);
  const bySocket = new Map(state.rows.map(row => [row.sourcePort + '/' + row.destinationPort, row]));
  const report = requests.map(request => {
    const row = bySocket.get(request.clientPort + '/' + request.serverPort);
    assert.ok(row, 'No flow for connection ' + request.id);
    assert.equal(row.source, request.host);
    assert.equal(row.destination, request.host);
    assert.equal(row.termination, request.outcome === 'refused' ? 'reset' : 'closed');
    assert.ok(Number.isFinite(row.score) && row.score >= 0 && row.score <= 1);
    return {...request, ...row};
  });
  assert.equal(state.flagged, report.filter(row => row.flagged).length);
  assert.equal(state.scanContextFlagged, 0, 'All controls use a single loopback destination');
  assert.equal(state.alerted, scoped ? 0 : state.flagged);
  await writeFile(run + '/report.json', JSON.stringify(report, null, 2));
  host.stdin.end();
  while ((await snapshot()).status !== 'finished') await pause(100, undefined, {signal:lifetime});
  console.log(state.scored + ' scored before EOF, ' + state.flagged + ' flow model flags, ' +
    state.alerted + ' alerts in ' + state.scope + ' scope. ' + run);
} finally {
  if (capture && capture.exitCode === null) capture.kill();
  host.stdin.end();
  host.kill();
  await hostExited;
}
