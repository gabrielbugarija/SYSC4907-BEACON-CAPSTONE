// Keep the capture open and confirm a positive decision against an independent Zeek start.
import assert from 'node:assert/strict';
import { createReadStream } from 'node:fs';
import { createInterface } from 'node:readline';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import { scoreCapture } from '@beacon/flow-monitor';

const directory = process.argv[2];
if (!directory) throw new Error('Supply the prepared Hajime 9-1 capture directory');
const expected = new Map();
const labels = createInterface({input:createReadStream(join(directory, 'labels.log')), crlfDelay:Infinity});
for await (const line of labels) {
  const fields = line.split(/\s+/);
  if (fields[6] !== 'tcp' || fields.at(-1) !== 'PartOfAHorizontalPortScan') continue;
  const [seconds, fraction = ''] = fields[0].split('.');
  const stamp = seconds + fraction.padEnd(6, '0');
  expected.set([stamp, ...fields.slice(2, 6)].join('/'), fields[1]);
}
assert.ok(expected.size > 0);
const input = new PassThrough();
const capture = createReadStream(join(directory, 'window.pcap'));
capture.on('error', error => input.destroy(error));
capture.pipe(input, {end:false});
let matched = false;
try {
  const signal = AbortSignal.timeout(240_000);
  for await (const event of scoreCapture(input, {scope:'horizontal-scan', signal})) {
    const uid = expected.get([event.startUs, event.source, event.sourcePort,
      event.destination, event.destinationPort].join('/'));
    if (uid && event.alerted) {
      assert.ok(!input.readableEnded);
      assert.notEqual(event.termination, 'EOF');
      console.log(JSON.stringify({zeekUid:uid, ...event}));
      matched = true;
      break;
    }
  }
} finally {
  capture.destroy();
  input.destroy();
}
assert.ok(matched, 'No confirmed labeled scan alerted on the open stream');
