import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { sandbox, fakeSsh, exists } from './helpers.js';

const MCP = 'm'.repeat(32);
const DASH = 'd'.repeat(32);
const auth = { Authorization: `Bearer ${DASH}` };
let dir, ssh, child, base, hostId, answer, prompts = [];

async function connect(capabilities) {
  const client = new Client({ name: 'test', version: '1' }, { capabilities, versionNegotiation: { mode: 'auto' } });
  if (capabilities.elicitation) {
    client.setRequestHandler('elicitation/create', async (r) => { prompts.push(r.params.message); return answer; });
  }
  await client.connect(new StreamableHTTPClientTransport(new URL(`${base}/mcp/${MCP}`)));
  return client;
}
const run = async (client, file, extra = {}) => (await client.callTool({ name: 'run_command',
  arguments: { host_id: hostId, command: `touch ${join(dir, file)}`, ...extra } })).content[0].text;

before(async () => {
  dir = sandbox();
  ssh = await fakeSsh(dir);
  const port = 20000 + Math.floor(Math.random() * 20000);
  child = spawn('node', [fileURLToPath(new URL('../server.js', import.meta.url))], {
    env: { PATH: process.env.PATH, PORT: String(port), MCP_SECRET: MCP, DASHBOARD_SECRET: DASH,
      CONDUIT_HOSTS_KEY: 'k'.repeat(32), HOSTS_FILE: join(dir, 'hosts.yaml'), AUDIT_LOG_FILE: join(dir, 'audit.log'),
      CONDUIT_DB: join(dir, 'conduit.db'), CONDUIT_APPROVAL_WAIT_SECONDS: '0', CONDUIT_APPROVAL: 'chat', TMUX_TMPDIR: dir },
    stdio: ['ignore', 'pipe', 'inherit'],
  });
  base = `http://127.0.0.1:${port}`;
  let log = '';
  await new Promise((r) => child.stdout.on('data', (d) => { log += d; if (log.includes('approval mode')) setTimeout(r, 100); }));
  const r = await fetch(`${base}/api/hosts`, { method: 'POST', headers: auth, body: JSON.stringify({ label: 'test', ...ssh.host }) });
  hostId = (await r.json()).hosts[0].id;
});
after(async () => { child.kill(); await ssh.close(); });

test('chat mode runs a change only after the person approves it', async () => {
  const client = await connect({ elicitation: { form: {} } });
  assert.equal(client.getNegotiatedProtocolVersion(), '2026-07-28');

  for (const [n, reply] of [
    { action: 'decline' }, { action: 'cancel' }, { action: 'accept', content: {} },
    { action: 'accept', content: { approve: false } },
  ].entries()) {
    answer = reply;
    assert.match(await run(client, `no${n}`, { confirm: true }), /NOT APPROVED/);
    assert.ok(!exists(dir, `no${n}`), `ran after ${JSON.stringify(reply)}`);
  }

  answer = { action: 'accept', content: { approve: true } };
  assert.match(await run(client, 'yes'), /Exit: 0/);
  assert.ok(exists(dir, 'yes'));
  assert.match(prompts.at(-1), /touch .*yes.* on host test/);

  const before = prompts.length;
  await client.callTool({ name: 'run_command', arguments: { host_id: hostId, command: 'ls /' } });
  assert.equal(prompts.length, before, 'reading must not prompt');
  await client.close();
});

test('a made-up, reused or swapped approval does not run anything', async () => {
  const post = async (file, extra = {}) => {
    const r = await fetch(`${base}/mcp/${MCP}`, { method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream',
        'MCP-Protocol-Version': '2026-07-28', 'Mcp-Method': 'tools/call', 'Mcp-Name': 'run_command' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: {
        name: 'run_command', arguments: { host_id: hostId, command: `touch ${join(dir, file)}` }, ...extra,
        _meta: { 'io.modelcontextprotocol/protocolVersion': '2026-07-28',
          'io.modelcontextprotocol/clientInfo': { name: 'raw', version: '1' },
          'io.modelcontextprotocol/clientCapabilities': { elicitation: { form: {} } } } } }) });
    const body = await r.text();
    return JSON.parse(body.startsWith('{') ? body : body.match(/^data: (.*)$/m)[1]).result;
  };
  const yes = { approve: { action: 'accept', content: { approve: true } } };

  const forged = await post('forged', { inputResponses: yes, requestState: 'made-up' });
  assert.equal(forged.resultType, 'input_required');

  const asked = await post('asked');
  const swapped = await post('swapped', { inputResponses: yes, requestState: asked.requestState });
  assert.equal(swapped.resultType, 'input_required');

  await post('asked', { inputResponses: yes, requestState: asked.requestState });
  assert.ok(exists(dir, 'asked'));
  const again = await post('asked', { inputResponses: yes, requestState: asked.requestState });
  assert.equal(again.resultType, 'input_required', 'an answer is used once');
  for (const file of ['forged', 'swapped']) assert.ok(!exists(dir, file));
});

test('a client that cannot show a prompt goes to the Approvals screen', async () => {
  const client = await connect({});
  assert.match(await run(client, 'fallback'), /APPROVAL REQUIRED/);
  assert.ok(!exists(dir, 'fallback'));
  const { enabled, requests } = await (await fetch(`${base}/api/approvals`, { headers: auth })).json();
  assert.ok(enabled && requests.some((r) => r.args.command.includes('fallback')));
  await client.close();
});
