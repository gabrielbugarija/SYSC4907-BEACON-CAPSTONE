import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, renameSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

process.chdir(fileURLToPath(new URL('.', import.meta.url)));
const args = process.argv.slice(2);
if (args.length > 1 || (args.length && !['--attacks', '--thursday', '--scenarios', '--web-controls'].includes(args[0]))) {
  throw Error('Choose one mode: --attacks, --thursday, --scenarios, or --web-controls');
}
mkdirSync('runs', { recursive:true });
const replay = process.argv.includes('--attacks');
const thursday = process.argv.includes('--thursday');
const scenarios = process.argv.includes('--scenarios');
const run = mkdtempSync(thursday ? 'runs/thursday-' : replay ? 'runs/attacks-' : 'runs/capture-').replaceAll('\\', '/');
const windows = process.platform === 'win32';
const python = process.env.BEACON_PYTHON || (windows ? '../../.venv/Scripts/python.exe' : '../../.venv/bin/python');
function execute(command, args, options = {}) {
  const result = spawnSync(command, args, {encoding:'utf8', timeout:thursday ? 1200000 : 180000, maxBuffer:16*1024*1024, ...options});
  if (result.stderr) process.stderr.write(result.stderr);
  if (result.error) throw result.error;
  if (result.status !== 0) throw Error(command + ' failed with exit status ' + result.status);
  return result.stdout;
}
function exportCapture() {
  const exporter = '../../.venv/demo-exporter';
  const env = existsSync(exporter) ? {...process.env, PYTHONPATH: exporter} : process.env;
  if (thursday) return execute(python, ['thursday.py', 'runs/Thursday-WorkingHours.pcap', run], {env});
  const capture = ['unshare', '-Urn', 'sh', 'capture.sh', run];
  if (scenarios) capture.push('--scenarios');
  if (process.argv.includes('--web-controls')) capture.push('--web-controls');
  if (windows) execute('wsl', ['-d', 'Ubuntu-24.04', '--', ...capture]);
  else execute(capture[0], capture.slice(1));
  return execute(python, ['export.py', run, ...(scenarios ? ['--scenarios'] : [])], {env});
}
const exported = replay ? execute(python, ['attack_samples.py']) : exportCapture();
const records = exported.trim().split('\n').map(line => JSON.parse(line));
if (thursday || scenarios) assert.ok(records.length > 0);
else assert.equal(records.length, replay ? 64 : 6);
writeFileSync(join(run, 'flows.jsonl'), exported);
const input = records.map(record => JSON.stringify(record.flow)).join('\n') + '\n';
const output = execute(python, ['-I', '-m', 'beacon'], {input});
const replies = output.trim().split('\n').map(line => JSON.parse(line));
assert.equal(replies.length, records.length);
const report = records.map(({flow, ...request}, i) => {
  const decision = replies[i];
  assert.ok(Number.isFinite(decision.score) && decision.score >= 0 && decision.score <= 1, JSON.stringify(decision));
  assert.equal(typeof decision.flagged, 'boolean');
  return {...request, ...decision};
});
const json = JSON.stringify(report, null, 2);
writeFileSync(join(run, 'report.json'), json);
writeFileSync(join(run, 'latest.tmp'), json);
renameSync(join(run, 'latest.tmp'), scenarios ? 'runs/latest-scenarios.json' : thursday ? 'runs/latest-thursday.json' : replay ? 'runs/latest-attacks.json' : 'runs/latest.json');
if (!thursday) console.table(report);
console.log('Inputs and decisions saved in ' + run);

