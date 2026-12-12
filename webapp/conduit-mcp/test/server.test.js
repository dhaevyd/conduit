import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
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
let dir, ssh, srv, base, client, hostId, session;

async function startServer(env) {
  const port = 20000 + Math.floor(Math.random() * 20000);
  const child = spawn('node', [fileURLToPath(new URL('../server.js', import.meta.url))], {
    env: { PATH: process.env.PATH, PORT: String(port), MCP_SECRET: MCP, DASHBOARD_SECRET: DASH,
      CONDUIT_HOSTS_KEY: 'k'.repeat(32), HOSTS_FILE: join(dir, 'hosts.yaml'),
      AUDIT_LOG_FILE: join(dir, 'audit.log'), CONDUIT_DB: join(dir, 'conduit.db'),
      CONDUIT_APPROVAL_WAIT_SECONDS: '0', TMUX_TMPDIR: dir, ...env },
    stdio: ['ignore', 'pipe', 'inherit'],
  });
  let log = '';
  await new Promise(r => child.stdout.on('data', d => { log += d; if (log.includes('approval mode')) setTimeout(r, 100); }));
  return { child, base: `http://127.0.0.1:${port}`, setupCode: log.match(/setup code (\w+)/)?.[1] };
}

const call = async (name, args) => (await client.callTool({ name, arguments: args })).content[0].text;

before(async () => {
  dir = sandbox();
  ssh = await fakeSsh(dir);
  let setupCode;
  ({ child: srv, base, setupCode } = await startServer({ CONDUIT_APPROVAL: 'dashboard', CONDUIT_DB: join(dir, 'main.db') }));
  const setup = await fetch(`${base}/api/setup`, { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ code: setupCode, username: 'op', password: 'operator password' }) });
  session = { Cookie: setup.headers.get('set-cookie').split(';')[0] };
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

test('oversized and malformed requests do not crash the server', async () => {
  const big = await fetch(`${base}/api/login`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: 'a'.repeat(100000) }).catch(() => null);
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
  const id = first.match(/Request ([0-9a-f-]{36})/)[1];

  const noAuth = await fetch(`${base}/api/approvals/${id}`, { method: 'POST', body: '{"approve":true}' });
  assert.equal(noAuth.status, 401);
  const list = await (await fetch(`${base}/api/approvals`, { headers: auth })).json();
  assert.equal(list.requests[0].args.command, 'touch approved');
  const byKey = await fetch(`${base}/api/approvals/${id}`, { method: 'POST', headers: auth, body: '{"approve":true}' });
  assert.equal(byKey.status, 401, 'the API key cannot approve');
  await fetch(`${base}/api/approvals/${id}`, { method: 'POST', headers: session, body: '{"approve":true}' });

  assert.match(await call('run_command', { ...args, command: 'touch other' }), /APPROVAL REQUIRED/);
  assert.match(await call('run_command', args), /Exit: 0/);
  assert.ok(exists(dir, 'approved'));
  assert.match(await call('run_command', args), /APPROVAL REQUIRED/, 'approval is single use');
});

test('read-only commands run without approval', async () => {
  assert.match(await call('run_command', { host_id: hostId, command: 'echo hello | cat' }), /hello\s+Exit: 0/);
  assert.match(await call('run_script', { host_id: hostId, script: 'uname\nwhoami' }), /Exit: 0/);
  assert.match(await call('run_command', { host_id: hostId, command: 'echo x > written' }), /APPROVAL REQUIRED/);
  assert.equal(exists(dir, 'written'), false);
});

test('shell sessions: reads run, and nothing is auto-run while a program holds the input', async () => {
  const session_id = (await call('shell_open', { host_id: hostId })).match(/ID: (\S+)/)[1];
  assert.match(await call('shell_run', { session_id, command: 'echo from-shell' }), /from-shell[\s\S]*Exit: 0/);
  assert.match(await call('shell_run', { session_id, command: 'sleep 3', timeout_ms: 1000 }), /timed out/);
  assert.match(await call('shell_run', { session_id, command: 'echo next' }), /APPROVAL REQUIRED/);
  await call('shell_close', { session_id });
});

test('a waiting call runs as soon as the operator approves it', async () => {
  const other = await startServer({ CONDUIT_APPROVAL: 'dashboard', CONDUIT_DB: join(dir, 'main.db'), CONDUIT_APPROVAL_WAIT_SECONDS: '20' });
  const c = new Client({ name: 'test', version: '1' });
  await c.connect(new StreamableHTTPClientTransport(new URL(`${other.base}/mcp/${MCP}`)));
  try {
    const pending = c.callTool({ name: 'run_command', arguments: { host_id: hostId, command: 'touch waited' } });
    let request;
    for (let i = 0; i < 40 && !request; i++) {
      await new Promise(r => setTimeout(r, 100));
      request = (await (await fetch(`${other.base}/api/approvals`, { headers: session })).json()).requests[0];
    }
    assert.equal(exists(dir, 'waited'), false);
    await fetch(`${other.base}/api/approvals/${request.id}`, { method: 'POST', headers: session, body: '{"approve":true}' });
    assert.match((await pending).content[0].text, /Exit: 0/);
    assert.ok(exists(dir, 'waited'));
  } finally { await c.close(); other.child.kill(); }
});

test('terminal tabs can be listed and read; typing needs approval', async () => {
  const env = { ...process.env, TMUX_TMPDIR: dir, TMUX: '' };
  execFileSync('tmux', ['new-session', '-d', '-s', 'tab-1', '-c', dir, 'sh'], { env });
  try {
    execFileSync('tmux', ['send-keys', '-t', '=tab-1:', 'echo on-screen-$((40+2))', 'Enter'], { env });
    await fetch(`${base}/api/active-tab`, { method: 'POST', headers: session, body: JSON.stringify({ slot: 1, tabs: [{ slot: 1, label: 'Citadel' }] }) });
    assert.match(await call('list_terminal_tabs', {}), /1 \*  open as "Citadel"/);
    assert.match(await call('read_terminal_tab', {}), /on-screen-42/);
    assert.match(await call('send_terminal_tab', { tab: 1, text: 'touch typed', enter: true }), /APPROVAL REQUIRED/);
    const { requests } = await (await fetch(`${base}/api/approvals`, { headers: session })).json();
    const request = requests.find(r => r.tool === 'send_terminal_tab');
    await fetch(`${base}/api/approvals/${request.id}`, { method: 'POST', headers: session, body: '{"approve":true}' });
    assert.match(await call('send_terminal_tab', { tab: 1, text: 'touch typed', enter: true }), /touch typed/);
    for (let i = 0; i < 20 && !exists(dir, 'typed'); i++) await new Promise(r => setTimeout(r, 100));
    assert.ok(exists(dir, 'typed') || /touch typed/.test(await call('read_terminal_tab', { tab: 1 })));
  } finally { execFileSync('tmux', ['kill-server'], { env }); }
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

// A second server with no approval variable, so the Settings page controls it.
test('accounts: setup code, login, settings and users', async () => {
  const s = await startServer({ CONDUIT_DB: join(dir, 'accounts.db'), HOSTS_FILE: join(dir, 'accounts-hosts.yaml') });
  const send = (path, body, cookie, method = 'POST') => fetch(`${s.base}/api/${path}`, {
    method, headers: { 'Content-Type': 'application/json', ...(cookie && { Cookie: cookie }) },
    body: body && JSON.stringify(body),
  });
  const cookieOf = (r) => r.headers.get('set-cookie').split(';')[0];
  const password = 'correct horse battery';
  try {
    assert.match(s.setupCode, /^[0-9a-f]{12}$/);
    assert.equal((await send('setup', { code: 'nope', username: 'dami', password })).status, 401);
    assert.equal((await send('setup', { code: s.setupCode, username: 'dami', password: 'short' })).status, 400);
    const made = await send('setup', { code: s.setupCode, username: 'dami', password });
    assert.match(made.headers.get('set-cookie'), /HttpOnly; SameSite=Strict/);
    assert.equal((await send('setup', { code: s.setupCode, username: 'eve', password })).status, 409);

    assert.equal((await send('login', { username: 'dami', password: 'wrong password' })).status, 401);
    const cookie = cookieOf(await send('login', { username: 'DAMI', password }));
    assert.equal((await send('session', undefined, cookie, 'GET')).status, 200);
    assert.equal((await send('hosts', undefined, cookie, 'GET')).status, 200);

    // the API secret cannot manage accounts
    assert.equal((await fetch(`${s.base}/api/account`, { headers: auth })).status, 401);

    assert.equal((await send('account/approval', { mode: 'off', password: 'wrong password' }, cookie)).status, 403);
    assert.equal((await send('account/approval', { mode: 'dashboard', password }, cookie)).status, 200);
    const info = await (await send('account', undefined, cookie, 'GET')).json();
    assert.deepEqual(info.approval, { mode: 'dashboard', locked: false });

    assert.equal((await send('account/users', { username: 'two', newPassword: password, password }, cookie)).status, 200);
    const users = (await (await send('account', undefined, cookie, 'GET')).json()).users;
    const two = cookieOf(await send('login', { username: 'two', password }));
    const del = (name) => send(`account/users/${users.find(u => u.username === name).id}`, { password }, cookie, 'DELETE');
    assert.equal((await del('dami')).status, 400);
    assert.equal((await del('two')).status, 200);
    assert.equal((await send('session', undefined, two, 'GET')).status, 401, 'removed user is signed out');

    assert.equal((await send('account/password', { current: password, next: 'another long one' }, cookie)).status, 200);
    assert.equal((await send('session', undefined, cookie, 'GET')).status, 401, 'old session is gone');
    assert.doesNotMatch(readFileSync(join(dir, 'accounts.db')).toString('latin1'), /correct horse|another long/);
  } finally { s.child.kill(); }
});

test('sessions survive a restart', async () => {
  const env = { CONDUIT_DB: join(dir, 'restart.db') };
  let s = await startServer(env);
  const made = await fetch(`${s.base}/api/setup`, { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ code: s.setupCode, username: 'dami', password: 'correct horse battery' }) });
  const Cookie = made.headers.get('set-cookie').split(';')[0];
  s.child.kill();
  s = await startServer(env);
  assert.equal((await fetch(`${s.base}/api/session`, { headers: { Cookie } })).status, 200);
  assert.equal(s.setupCode, undefined, 'no setup code once an account exists');
  s.child.kill();
});

test('repeated wrong passwords are throttled', async () => {
  const s = await startServer({ CONDUIT_DB: join(dir, 'throttle.db') });
  const codes = [];
  for (let i = 0; i < 12; i += 1) {
    codes.push((await fetch(`${s.base}/api/login`, { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'x', password: 'guess' }) })).status);
  }
  s.child.kill();
  assert.deepEqual([codes[9], codes[10]], [401, 429]);
});
