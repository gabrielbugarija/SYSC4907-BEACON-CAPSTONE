import { createReadStream } from 'node:fs';
import { once } from 'node:events';
import { scoreCapture } from './live.mjs';

const capture = process.argv[2] ? createReadStream(process.argv[2]) : process.stdin;
const controller = new AbortController();
process.once('SIGINT', () => controller.abort());
try {
  for await (const event of scoreCapture(capture, {signal:controller.signal})) {
    if (!process.stdout.write(JSON.stringify(event) + '\n')) await once(process.stdout, 'drain');
  }
} catch (error) {
  if (!controller.signal.aborted) throw error;
}
