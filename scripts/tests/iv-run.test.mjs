import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, before, beforeEach, test } from 'node:test';
import { fileURLToPath } from 'node:url';

const SCRIPT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'iv-run.sh').replaceAll('\\', '/');
const PASSPORT = 'bv_test-passport-marker-0123456789';
const BASH = process.env.TEST_BASH || 'bash';

let server;
let url;
let folder;
let requests;
let variables;
let respond;

function run(args, { env = {}, input = '' } = {}) {
  return new Promise((resolve, reject) => {
    const childEnv = { ...process.env, INFRA_VAULT_TOKEN: PASSPORT, INFRA_VAULT_URL: url, INFRA_VAULT_PROJECT_ID: 'project-1', ...env };
    for (const [name, value] of Object.entries(childEnv)) if (value === undefined) delete childEnv[name];
    const child = spawn(BASH, [SCRIPT, ...args], { cwd: folder, env: childEnv });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', d => (stdout += d));
    child.stderr.on('data', d => (stderr += d));
    child.on('error', reject);
    child.on('close', code => resolve({ code, stdout, stderr }));
    child.stdin.on('error', () => {});
    child.stdin.end(input);
  });
}

const childEnvironment = ['--', 'node', '-e', 'console.log(JSON.stringify({ env: process.env, args: process.execArgv }))'];

before(async () => {
  folder = await mkdtemp(path.join(tmpdir(), 'iv-run-'));
  server = createServer((req, res) => {
    requests.push({ url: req.url, headers: req.headers });
    if (respond) return respond(req, res);
    res.setHeader('Content-Type', 'application/json');
    if (req.url.endsWith('/passport-login')) return res.end(JSON.stringify({ accessToken: 'short-lived' }));
    return res.end(JSON.stringify({ etag: 'e1', variables }));
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  url = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  server.close();
  await rm(folder, { recursive: true, force: true });
});

beforeEach(() => {
  requests = [];
  respond = null;
  variables = { DATABASE_URL: 'postgres://db' };
});

test('--token is refused and its value is not repeated', async () => {
  for (const args of [['--token', PASSPORT], [`--token=${PASSPORT}`]]) {
    const result = await run(['export', ...args]);
    assert.equal(result.code, 1);
    assert.match(result.stderr, /--token is no longer accepted/);
    assert.ok(!(result.stdout + result.stderr).includes(PASSPORT));
    assert.equal(requests.length, 0);
  }
});

test('the program gets the secrets but not the passport', async () => {
  const result = await run(['run', ...childEnvironment]);
  assert.equal(result.code, 0, result.stderr);
  assert.equal(requests[0].headers['x-passport-token'], PASSPORT);
  const { env } = JSON.parse(result.stdout);
  assert.equal(env.DATABASE_URL, 'postgres://db');
  assert.ok(!JSON.stringify(env).includes(PASSPORT));
});

test('the passport can come from a file or standard input', async () => {
  const file = path.join(folder, 'passport');
  await writeFile(file, `${PASSPORT}\n`, { mode: 0o600 });
  const fromFile = await run(['export', '--token-file', file.replaceAll('\\', '/')], { env: { INFRA_VAULT_TOKEN: undefined } });
  const fromStdin = await run(['export', '--token-stdin'], { env: { INFRA_VAULT_TOKEN: undefined }, input: PASSPORT });
  assert.equal(fromFile.stdout, 'DATABASE_URL=postgres://db\n', fromFile.stderr);
  assert.equal(fromStdin.stdout, 'DATABASE_URL=postgres://db\n', fromStdin.stderr);
  assert.deepEqual(requests.map(r => r.headers['x-passport-token']), [PASSPORT, PASSPORT]);
});

test('tracing the script does not print the passport', async () => {
  const child = spawn(BASH, ['-x', SCRIPT, 'export'], {
    cwd: folder,
    env: { ...process.env, INFRA_VAULT_TOKEN: PASSPORT, INFRA_VAULT_URL: url, INFRA_VAULT_PROJECT_ID: 'project-1' },
  });
  let output = '';
  child.stdout.on('data', d => (output += d));
  child.stderr.on('data', d => (output += d));
  const code = await new Promise(resolve => child.on('close', resolve));
  assert.equal(code, 0, output);
  assert.ok(!output.includes(PASSPORT));
});

test('--api-login sends the passport once and then the short-lived token', async () => {
  const result = await run(['export', '--api-login']);
  assert.equal(result.code, 0, result.stderr);
  assert.equal(requests[1].headers.authorization, 'Bearer short-lived');
  assert.equal(requests[1].headers['x-passport-token'], undefined);
});

test('variables that change what a program runs are skipped unless allowed', async () => {
  variables = { NODE_OPTIONS: '--no-warnings', LD_PRELOAD: '/tmp/x.so', PATH: '/tmp', OK: '1' };
  const strict = await run(['export']);
  assert.equal(strict.stdout, 'OK=1\n');
  assert.match(strict.stderr, /Skipped NODE_OPTIONS/);
  const allowed = await run(['export', '--allow-env', 'NODE_OPTIONS']);
  assert.equal(allowed.stdout, 'NODE_OPTIONS=--no-warnings\nOK=1\n');
});

test('exported values and names cannot run as shell code', async () => {
  variables = { QUOTED: `it's $(echo unsafe)`, 'X;echo unsafe;': 'v' };
  const result = await run(['export', '--format', 'shell']);
  assert.equal(result.stdout, `export QUOTED='it'\\''s $(echo unsafe)'\n`);
});

test('a passport is not sent over plain HTTP to another machine', async () => {
  const result = await run(['export', '--url', 'http://vault.example.test']);
  assert.equal(result.code, 1);
  assert.match(result.stderr, /Refusing to send a passport/);
});

test('a redirect is not followed', async () => {
  let reached = false;
  respond = (req, res) => {
    if (req.url === '/elsewhere') reached = true;
    res.writeHead(307, { Location: '/elsewhere' }).end();
  };
  const result = await run(['export', '--retry', '0']);
  assert.equal(result.code, 1);
  assert.equal(reached, false);
});

test('an error shows the message and the request id, not the whole answer', async () => {
  respond = (_req, res) => {
    res.writeHead(403, { 'Content-Type': 'application/json', 'X-Request-Id': 'req-12345678' });
    res.end(JSON.stringify({ error: 'Not allowed', detail: 'internal-marker' }));
  };
  const result = await run(['export']);
  assert.equal(result.code, 1);
  assert.match(result.stderr, /failed \(403\): Not allowed \[request req-12345678\]/);
  assert.ok(!result.stderr.includes('internal-marker'));
});

test('--retry sets the number of repeats, including none', async () => {
  respond = (_req, res) => res.writeHead(503).end();
  await run(['export', '--retry', '0']);
  assert.equal(requests.length, 1);
  requests = [];
  await run(['export', '--retry', '1']);
  assert.equal(requests.length, 2);
});

test('the exit code of the program is passed on', async () => {
  const result = await run(['run', '--', 'node', '-e', 'process.exit(7)']);
  assert.equal(result.code, 7);
});
