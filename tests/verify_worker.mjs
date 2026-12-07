import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import { createInterface } from "node:readline";

const { flow, score, flagged } = JSON.parse(readFileSync(0, "utf8"));
const [python, ...modelArgs] = process.argv.slice(2);
const worker = spawn(python, ["-I", "-m", "beacon", ...modelArgs], {
  stdio: ["pipe", "pipe", "inherit"],
});
const closed = once(worker, "close");
const lines = createInterface({ input: worker.stdout })[Symbol.asyncIterator]();

async function request(line) {
  worker.stdin.write(line + "\n");
  const reply = await lines.next();
  assert.equal(reply.done, false);
  return JSON.parse(reply.value);
}

function checkResult(reply) {
  assert.deepEqual(Object.keys(reply).sort(), ["flagged", "score"]);
  assert.equal(typeof reply.score, "number");
  assert.ok(Math.abs(reply.score - score) <= 1e-12);
  assert.equal(reply.flagged, flagged);
}

try {
  checkResult(await request(JSON.stringify(flow)));
  assert.ok((await request("{")).error);
  checkResult(await request(JSON.stringify(flow)));
  assert.ok((await request("[]")).error);
  assert.match((await request("{}")).error, /Missing features/);
  worker.stdin.end();
  assert.equal((await lines.next()).done, true);
  assert.deepEqual(await closed, [0, null]);
} finally {
  worker.kill();
}
