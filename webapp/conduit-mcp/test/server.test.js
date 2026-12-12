import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { sandbox, fakeSsh, exists } from './helpers.js';
import { applyEdit } from '../files.js';

const MCP = 'm'.repeat(32);
const DASH = 'd'.repeat(32);
const auth = { Authorization: `Bearer ${DASH}` };
let dir, ssh, srv, base, client, hostId;

async function startServer(env) {
  const port = 20000 + Math.floor(Math.random() * 20000);
  const child = spawn('node', [fileURLToPath(new URL('../server.js', import.meta.url))], {
    env: { PATH: process.env.PATH, PORT: String(port), MCP_SECRET: MCP, DASHBOARD_SECRET: DASH,
      CONDUIT_HOSTS_KEY: 'k'.repeat(32), HOSTS_FILE: join(dir, 'hosts.yaml'),
      AUDIT_LOG_FILE: join(dir, 'audit.log'), ...env },
    stdio: ['ignore', 'pipe', 'inherit'],
  });
  await new Promise(r => child.stdout.once('data', r));
  return { child, base: `http://127.0.0.1:${port}` };
}

const call = async (name, args) => (await client.callTool({ name, arguments: args })).content[0].text;

before(async () => {
  dir = sandbox();
  ssh = await fakeSsh(dir);
  ({ child: srv, base } = await startServer({ CONDUIT_APPROVAL: 'dashboard' }));
  const r = await fetch(`${base}/api/hosts`, { method: 'POST', headers: auth,
    body: JSON.stringify({ label: 'test', ...ssh.host }) });
  hostId = (await r.json()).hosts[0].id;
  client = new Client({ name: 'test', version: '1' });
  await client.connect(new StreamableHTTPClientTransport(new URL(`${base}/mcp/${MCP}`)));
});
after(async () => { await client.close(); srv.kill(); await ssh.close(); });

test('edit keeps $ sequences literal', () => {
  assert.equal(applyEdit('a=X', 'X', '$$ $& $1').text, 'a=$$ $& $1');
  assert.throws(() => applyEdit('abc', '', 'z'), /empty/);
});

test('API needs a login, refuses other origins and sends no CORS headers', async () => {
  assert.equal((await fetch(`${base}/api/hosts`)).status, 401);
  const evil = await fetch(`${base}/api/hosts`, { headers: { ...auth, Origin: 'https://evil.example' } });
  assert.equal(evil.status, 403);
  const ok = await fetch(`${base}/api/hosts`, { headers: auth });
  assert.equal(ok.headers.get('access-control-allow-origin'), null);
});

test('login gives a session cookie that works', async () => {
  const bad = await fetch(`${base}/api/login`, { method: 'POST', body: JSON.stringify({ secret: 'no' }) });
  assert.equal(bad.status, 401);
  const good = await fetch(`${base}/api/login`, { method: 'POST', body: JSON.stringify({ secret: DASH }) });
  const cookie = good.headers.get('set-cookie');
  assert.match(cookie, /HttpOnly; SameSite=Strict/);
  const s = await fetch(`${base}/api/session`, { headers: { Cookie: cookie.split(';')[0] } });
  assert.equal(s.status, 200);
});

test('oversized and malformed requests do not crash the server', async () => {
  const big = await fetch(`${base}/api/login`, { method: 'POST', body: 'a'.repeat(100000) }).catch(() => null);
  assert.ok(big === null || big.status === 413);
  await fetch(`${base}/api/session`, { headers: { Cookie: 'conduit_session=%E0%A4%A' } });
  assert.equal((await fetch(`${base}/health`)).status, 200);
});

test('host fields are validated and id/hostKey cannot be set', async () => {
  for (const body of [{ label: 'x', host: '-oProxyCommand=id', user: 'u' }, { label: 'x', host: 'h', user: 'a;id' },
    { label: 'x', host: 'h', user: 'u', port: '22<img>' }]) {
    const r = await fetch(`${base}/api/hosts`, { method: 'POST', headers: auth, body: JSON.stringify(body) });
    assert.equal(r.status, 400);
  }
  const r = await fetch(`${base}/api/hosts/${hostId}`, { method: 'PUT', headers: auth,
    body: JSON.stringify({ id: 'other', hostKey: 'SHA256:mine' }) });
  assert.equal(r.status, 400);
});

test('tools are annotated for the client', async () => {
  const { tools } = await client.listTools();
  const by = Object.fromEntries(tools.map(t => [t.name, t.annotations]));
  assert.equal(by.read_file.readOnlyHint, true);
  assert.equal(by.run_command.destructiveHint, true);
});

test('the agent cannot approve itself in dashboard mode', async () => {
  const args = { host_id: hostId, command: 'touch approved', confirm: true };
  const first = await call('run_command', args);
  assert.match(first, /APPROVAL REQUIRED/);
  assert.equal(exists(dir, 'approved'), false);
  const id = first.match(/request ([0-9a-f-]{36})/)[1];

  const noAuth = await fetch(`${base}/api/approvals/${id}`, { method: 'POST', body: '{"approve":true}' });
  assert.equal(noAuth.status, 401);
  const list = await (await fetch(`${base}/api/approvals`, { headers: auth })).json();
  assert.equal(list.requests[0].args.command, 'touch approved');
  await fetch(`${base}/api/approvals/${id}`, { method: 'POST', headers: auth, body: '{"approve":true}' });

  assert.match(await call('run_command', { ...args, command: 'touch other' }), /APPROVAL REQUIRED/);
  assert.match(await call('run_command', args), /Exit: 0/);
  assert.ok(exists(dir, 'approved'));
  assert.match(await call('run_command', args), /APPROVAL REQUIRED/, 'approval is single use');
});

test('audit log records commands and whether they ran', () => {
  const lines = readFileSync(join(dir, 'audit.log'), 'utf8').trim().split('\n').map(JSON.parse);
  const runs = lines.filter(l => l.tool === 'run_command' && l.command === 'touch approved');
  assert.equal(runs[0].outcome, 'not_run_needs_approval');
  assert.equal(runs[0].ok, false);
  assert.equal(runs[1].exitCode, 0);
});

test('first connection pins the host key', () => {
  assert.match(readFileSync(join(dir, 'hosts.yaml'), 'utf8'), /hostKey: SHA256:/);
});

test('a corrupt hosts file is never overwritten', async () => {
  writeFileSync(join(dir, 'hosts.yaml'), 'hosts: [oops\n');
  const r = await fetch(`${base}/api/hosts`, { method: 'POST', headers: auth,
    body: JSON.stringify({ label: 'new', host: 'h', user: 'u' }) });
  assert.equal(r.status, 400);
  assert.equal(readFileSync(join(dir, 'hosts.yaml'), 'utf8'), 'hosts: [oops\n');
});
