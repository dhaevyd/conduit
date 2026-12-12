import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { sandbox, fakeSsh, exists, run } from './helpers.js';
import { sshExec, sshScript, openTunnel } from '../ssh.js';
import { findFiles } from '../search.js';
import { dockerLogs, dockerExec, dockerCompose } from '../docker.js';
import { k8sGet } from '../k8s.js';
import { serviceAction } from '../services.js';
import { shellOpen, shellRun, shellClose } from '../shell.js';
import { startBackgroundJob, jobStatus, stopJob } from '../jobs.js';

let dir, ssh, h;
before(async () => { dir = sandbox(); ssh = await fakeSsh(dir); h = ssh.host; });
after(() => ssh.close());
const pause = (ms) => new Promise(r => setTimeout(r, ms));

test('find_files: a path of -delete is a path, not an action', async () => {
  mkdirSync(join(dir, 'project'));
  writeFileSync(join(dir, 'project', 'code.txt'), 'precious');
  await findFiles(h, '-delete', 'x');
  assert.ok(exists(dir, 'project/code.txt'));
});

test('arguments cannot break out of the command', async () => {
  const bad = 'x; touch pwned; $(touch pwned)';
  await assert.rejects(dockerLogs(h, bad), /Invalid container name/);
  await assert.rejects(k8sGet(h, '-oyaml'), /Invalid resource/);
  await assert.rejects(serviceAction(h, '--force', 'stop'), /Invalid service/);
  await assert.rejects(dockerCompose(h, '.', 'rm -f'), /not allowed/);
  await dockerCompose(h, '.', 'ps ; touch pwned');
  const r = await dockerExec(h, 'web', 'echo $(touch pwned)');
  assert.match(r.stdout, /arg=echo \$\(touch pwned\)/);
  assert.equal(exists(dir, 'pwned'), false);
});

test('run_script runs multi-line scripts containing quotes', async () => {
  const r = await sshScript(h, "#!/bin/sh\necho 'it'\\''s'\necho done\n");
  assert.equal(r.stdout, "it's\ndone\n");
});

test('a timeout while connecting never sends the command', async () => {
  const slow = await fakeSsh(dir, { delayAuthMs: 400 });
  const r = await sshExec(slow.host, 'touch late', 50);
  assert.deepEqual([r.error, r.sent], ['timeout', false]);
  await pause(900);
  assert.equal(exists(dir, 'late'), false);
  await slow.close();
});

test('output is capped', async () => {
  const r = await sshExec(h, 'head -c 3000000 /dev/zero | tr "\\0" a');
  assert.ok(r.stdout.length < 1100000);
  assert.match(r.stdout, /output truncated/);
});

test('host key is checked against the pin', async () => {
  await assert.rejects(sshExec({ ...h, hostKey: 'SHA256:wrong' }, 'touch mitm'), /HOST KEY MISMATCH/);
  assert.equal(exists(dir, 'mitm'), false);
});

test('tunnel accepts connections and closes', async () => {
  const echo = net.createServer(s => s.pipe(s));
  await new Promise(r => echo.listen(0, '127.0.0.1', r));
  const t = await openTunnel(h, echo.address().port);
  for (const word of ['one', 'two']) {
    const got = await new Promise((res, rej) => {
      const c = net.connect(t.localPort, '127.0.0.1', () => c.write(word));
      c.once('data', d => { c.destroy(); res(String(d)); });
      c.on('error', rej);
    });
    assert.equal(got, word);
  }
  t.close();
  echo.close();
});

test('shell_run waits for the command and reports its exit code', async () => {
  const id = await shellOpen(h);
  await pause(500);
  assert.equal((await shellRun(id, 'true')).exitCode, 0);
  const r = await shellRun(id, 'sleep 1; echo slow-done; false');
  assert.equal(r.exitCode, 1);
  assert.match(r.output, /slow-done/);
  assert.doesNotMatch(r.output, /__CONDUIT/);
  shellClose(id);
});

test('background job with cwd returns at once and can be stopped with its children', async () => {
  mkdirSync(join(dir, 'work'));
  const t = Date.now();
  const job = await startBackgroundJob(h, 'sleep 30 & echo $! > child; wait', { cwd: join(dir, 'work') });
  assert.ok(Date.now() - t < 5000);
  await pause(300);
  assert.equal((await jobStatus(h, job.id)).state, 'running');
  await stopJob(h, job.id);
  await pause(300);
  const state = run(dir, 'sh', '-c', 'ps -o stat= -p "$(cat work/child)" || true').trim();
  assert.ok(state === '' || state.startsWith('Z'), `child still running: ${state}`);
});
