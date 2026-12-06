import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { pipeline } from 'node:stream/promises';
import { fileURLToPath } from 'node:url';

const local = path => fileURLToPath(new URL(path, import.meta.url));
const checkoutPython = local(process.platform === 'win32'
  ? '../../.venv/Scripts/python.exe' : '../../.venv/bin/python');

function startPython(args, options, controller, env) {
  controller.signal.throwIfAborted();
  const python = options.python ?? process.env.BEACON_PYTHON
    ?? (existsSync(checkoutPython) ? checkoutPython : 'python');
  const child = spawn(python, args, {
    env, signal:controller.signal, windowsHide:true, stdio:['pipe', 'pipe', 'pipe'],
  });
  let diagnostic = '';
  let stopping = false;
  child.stderr.on('data', chunk => { diagnostic = (diagnostic + chunk).slice(-2048); });
  const fail = error => controller.abort(error);
  child.on('error', fail);
  child.stdin.on('error', fail);
  const closed = new Promise(resolve => child.once('close', (code, signal) => {
    if (!stopping && (code !== 0 || !child.stdin.writableEnded)) {
      fail(new Error(`Python worker stopped (${signal ?? code}): ${diagnostic.trim()}`));
    }
    resolve();
  }));
  const lines = createInterface({input:child.stdout, crlfDelay:Infinity});
  function stop() {
    stopping = true;
    if (child.exitCode === null) child.kill();
  }
  return {child, lines, closed, stop};
}

async function* score(records, options, controller) {
  const scanOnly = options.scope === 'horizontal-scan';
  if (options.scope !== undefined && options.scope !== 'all' && !scanOnly) {
    throw new Error('Unknown detection scope: ' + options.scope);
  }
  const {child, lines, closed, stop} = startPython(['-I', '-m', 'beacon'], options, controller, process.env);
  const replies = lines[Symbol.asyncIterator]();
  try {
    for await (const record of records) {
      controller.signal.throwIfAborted();
      const {flow, ...metadata} = record;
      const scanAlert = Number.isFinite(metadata.scanScore) ? metadata.scanContextFlagged : null;
      if (metadata.reason && !flow) {
        yield {...metadata, alerted:scanOnly ? scanAlert : scanAlert || null};
        continue;
      }
      if (!flow || typeof flow !== 'object') throw new Error('Expected a flow record');
      await new Promise((resolve, reject) => child.stdin.write(JSON.stringify(flow) + '\n',
        error => error ? reject(error) : resolve()));
      const reply = await replies.next();
      if (reply.done) throw new Error('Scorer stopped before returning a decision');
      const decision = JSON.parse(reply.value);
      if (decision.error) throw new Error(decision.error);
      if (!Number.isFinite(decision.score) || decision.score < 0 || decision.score > 1
          || typeof decision.flagged !== 'boolean') throw new Error('Invalid BEACON decision');
      yield {...metadata, score:decision.score, flagged:decision.flagged,
        alerted:scanOnly ? scanAlert : decision.flagged || scanAlert === true};
    }
    child.stdin.end();
    await closed;
    controller.signal.throwIfAborted();
  } finally {
    lines.close();
    stop();
    await closed;
  }
}

// A single controller ties source, extractor and scorer lifetimes to the consumer.
async function* session(options, openRecords) {
  const controller = new AbortController();
  const cancel = () => controller.abort(options.signal.reason);
  options.signal?.throwIfAborted();
  options.signal?.addEventListener('abort', cancel, {once:true});
  try {
    yield* score(openRecords(controller), options, controller);
  } catch (error) {
    throw controller.signal.reason ?? error;
  } finally {
    controller.abort();
    options.signal?.removeEventListener('abort', cancel);
  }
}

/** Score completed {flow, ...metadata} records in order with one loaded worker. */
export function scoreFlows(records, options = {}) {
  return session(options, () => records);
}

/** Consume a Readable of passive PCAP bytes; yield decisions or coverage records. */
export function scoreCapture(readable, options = {}) {
  return session(options, async function* (controller) {
    const exporterPath = local('../../.venv/demo-exporter');
    const env = {...process.env};
    if (existsSync(exporterPath)) env.PYTHONPATH = exporterPath;
    const {child, lines, closed, stop} = startPython(['-u', local('./packet_stream.py')],
      options, controller, {...env, ...options.exporterEnv});
    const piped = pipeline(readable, child.stdin, {signal:controller.signal})
      .catch(error => controller.abort(error));
    try {
      for await (const line of lines) yield JSON.parse(line);
      await closed;
      controller.signal.throwIfAborted();
    } finally {
      stop();
      if (!readable.destroyed && !readable.readableEnded) readable.destroy();
      lines.close();
      await Promise.all([piped, closed]);
    }
  });
}
