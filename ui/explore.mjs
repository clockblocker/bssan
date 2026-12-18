#!/usr/bin/env node
// JSON Lines in and out. One isolated browser, no server or listening port.
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdir, mkdtemp, readFile, realpath, rename, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { pathToFileURL } from 'node:url';

const [report, output, ...options] = process.argv.slice(2);
const flags = new Map();
for (let i = 0; i < options.length; i += 2) {
  if (!['--viewport', '--restore', '--replay', '--save-state'].includes(options[i]) || !options[i + 1]) {
    console.error('Invalid or incomplete option: ' + options[i]);
    process.exit(2);
  }
  flags.set(options[i], options[i + 1]);
}
const size = flags.get('--viewport') ?? '1280x900';
const [width, height] = String(size).split('x').map(Number);
if (!report || !output ||
    !/^\d+x\d+$/.test(size) || width < 320 || width > 4096 || height < 660 || height > 4096) {
  console.error('Usage: bssan explore REPORT.html [OUTPUT_DIR] [--viewport 728x762] [--restore FILE | --replay JSON] [--save-state FILE]');
  process.exit(2);
}
const url = pathToFileURL(await realpath(report)).href;
await mkdir(output, { recursive: true });
const directory = await mkdtemp(join(resolve(output), 'run-'));
const profile = await mkdtemp(join(tmpdir(), 'bssan-explore-'));
const browser = spawn(
  process.env.BSSAN_CHROME || 'chromium',
  [
    '--headless',
    '--remote-debugging-pipe',
    '--no-first-run',
    '--no-default-browser-check',
    '--user-data-dir=' + profile,
    'about:blank',
  ],
  { stdio: ['ignore', 'ignore', 'inherit', 'pipe', 'pipe'] }
);

// Chrome DevTools Protocol over inherited file descriptors 3/4. The stream
// carries NUL-terminated messages and can split a WebP across many chunks.
let sequence = 0,
  buffer = '',
  sessionId;
const pending = new Map();
let failure;
let lines;
function stop(error) {
  failure = error;
  for (const finish of pending.values()) finish(error);
  pending.clear();
  lines?.close();
}
browser.once('error', stop);
browser.once('exit', () => stop(Error('Chromium exited')));
browser.stdio[3].on('error', stop);
browser.stdio[4].setEncoding('utf8').on('data', (chunk) => {
  buffer += chunk;
  for (let end; (end = buffer.indexOf('\0')) !== -1; ) {
    const message = JSON.parse(buffer.slice(0, end));
    buffer = buffer.slice(end + 1);
    const key = message.id ?? message.method;
    const finish = pending.get(key);
    if (finish) {
      pending.delete(key);
      finish(message.error ? Error(message.error.message) : null, message.result);
    }
  }
});
function response(key) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pending.delete(key);
      reject(Error('Chromium timeout: ' + key));
    }, 15000);
    pending.set(key, (error, result) => {
      clearTimeout(timer);
      if (error) reject(error);
      else resolve(result);
    });
  });
}
function send(method, params = {}) {
  if (failure) throw failure;
  const id = ++sequence;
  const reply = response(id);
  browser.stdio[3].write(JSON.stringify({ id, sessionId, method, params }) + '\0');
  return reply;
}
async function* actions() {
  if (flags.has('--replay')) {
    yield JSON.stringify({ restore: JSON.parse(flags.get('--replay')), export: true });
    return;
  }
  if (flags.has('--restore')) {
    const saved = JSON.parse(await readFile(flags.get('--restore'), 'utf8'));
    yield JSON.stringify({ restore: saved?.state ?? saved });
  }
  lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
  yield* lines;
}

async function saveState(file, state) {
  await mkdir(dirname(file), { recursive: true });
  const tmp = file + '.' + process.pid + '.tmp';
  try {
    await writeFile(tmp, JSON.stringify(state, null, 2) + '\n');
    await rename(tmp, file);
  } finally {
    await rm(tmp, { force: true });
  }
}

async function run() {
  const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
  ({ sessionId } = await send('Target.attachToTarget', { targetId, flatten: true }));
  await send('Page.enable');
  await send('Emulation.setDeviceMetricsOverride', {
    width,
    height,
    deviceScaleFactor: 1,
    mobile: false,
  });
  await Promise.all([response('Page.loadEventFired'), send('Page.navigate', { url })]);
  // Reports generated before the shared view API expose only bssanGraph.
  const api = '(window.bssanView ?? window.bssanGraph)';
  const { result } = await send('Runtime.evaluate', { expression: api + '?.version' });
  if (result.value !== 1) throw Error('Missing report API v1. Regenerate the report with BSSan.');

  let index = 0;
  for await (const line of actions()) {
    if (!line.trim()) continue;
    const step = ++index;
    try {
      const action = JSON.parse(line);
      if (!action || typeof action !== 'object' || Array.isArray(action))
        throw Error('Expected an action object');
      const { capture = true, export: exportView = false, ...command } = action;
      if (typeof capture !== 'boolean') throw Error('Expected boolean capture');
      if (typeof exportView !== 'boolean') throw Error('Expected boolean export');
      // Pass input as data, never as a JavaScript expression.
      const input = JSON.stringify(JSON.stringify(command));
      const reply = await send('Runtime.evaluate', {
        expression: `${api}.step(JSON.parse(${input})).then(state => ({
          state, snapshot: ${exportView} ? ${api}.exportView() : null
        }))`,
        awaitPromise: true,
        returnByValue: true,
      });
      if (reply.exceptionDetails)
        throw Error(reply.exceptionDetails.exception?.description?.split('\n')[0] || 'Report step failed');
      const { state, snapshot } = reply.result.value;
      const observation = { step, action, state };
      const base = join(directory, String(step).padStart(4, '0'));
      if (exportView) {
        observation.json = base + '.json';
        await writeFile(observation.json, JSON.stringify({ ...snapshot, state }) + '\n');
      }
      if (capture) {
        const { data } = await send('Page.captureScreenshot', { format: 'webp', quality: 88 });
        observation.webp = base + '.webp';
        await writeFile(observation.webp, Buffer.from(data, 'base64'));
      }
      if (flags.has('--save-state')) await saveState(flags.get('--save-state'), state);
      console.log(JSON.stringify(observation));
    } catch (error) {
      if (failure) throw failure;
      if (step === 1 && (flags.has('--restore') || flags.has('--replay'))) throw error;
      console.log(JSON.stringify({ step, error: error.message }));
    }
  }
  if (failure) throw failure;
}
try {
  await run();
} catch (error) {
  console.error(
    error.code === 'ENOENT' && !browser.pid ? 'Set BSSAN_CHROME to the Chromium executable path.' : error.message
  );
  process.exitCode = 1;
} finally {
  if (browser.pid && browser.exitCode === null && browser.signalCode === null) {
    const exited = once(browser, 'exit');
    browser.kill();
    await exited;
  }
  await rm(profile, { recursive: true, force: true, maxRetries: 3 });
}
