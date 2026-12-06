import { createReadStream } from 'node:fs';
import { once } from 'node:events';
import { scoreCapture } from './live.mjs';

const args = process.argv.slice(2);
const paths = args.filter(arg => arg !== '--horizontal-scan');
if (paths.length > 1) throw new Error('Usage: node monitor.mjs [--horizontal-scan] [capture.pcap]');
const scope = args.includes('--horizontal-scan') ? 'horizontal-scan' : 'all';
const capture = paths.length ? createReadStream(paths[0]) : process.stdin;
const controller = new AbortController();
process.once('SIGINT', () => controller.abort());
try {
  for await (const event of scoreCapture(capture, {signal:controller.signal, scope})) {
    if (!process.stdout.write(JSON.stringify(event) + '\n')) await once(process.stdout, 'drain');
  }
} catch (error) {
  if (!controller.signal.aborted) throw error;
}
