// A throwaway SSH server: runs commands in a temp directory, with stub
// binaries so nothing real is restarted or deleted outside it.
import ssh2 from 'ssh2';
import net from 'node:net';
import { spawn, execFileSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, mkdirSync, writeFileSync, chmodSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const pem = () => generateKeyPairSync('rsa', { modulusLength: 2048 })
  .privateKey.export({ type: 'pkcs1', format: 'pem' });

export function sandbox() {
  const dir = mkdtempSync(join(tmpdir(), 'conduit-test-'));
  mkdirSync(join(dir, 'bin'));
  for (const name of ['docker', 'journalctl', 'systemctl', 'kubectl']) {
    writeFileSync(join(dir, 'bin', name), '#!/bin/sh\nfor a in "$@"; do printf "arg=%s\\n" "$a"; done\n');
    chmodSync(join(dir, 'bin', name), 0o755);
  }
  return dir;
}

export async function fakeSsh(dir, { port = 0, delayAuthMs = 0 } = {}) {
  const env = { PATH: `${join(dir, 'bin')}:${process.env.PATH}`, HOME: dir, SHELL: '/bin/bash' };
  const children = new Set();
  const clients = new Set();
  const track = (child) => { children.add(child); child.on('exit', () => children.delete(child)); return child; };
  const pipe = (child, ch) => {
    ch.pipe(child.stdin);
    child.stdin.on('error', () => {});
    child.stdout.on('data', d => ch.write(d));
    child.stderr.on('data', d => ch.stderr.write(d));
    child.on('close', (code) => { try { ch.exit(code ?? 1); ch.end(); } catch { /* closed */ } });
  };
  const server = new ssh2.Server({ hostKeys: [pem()] }, (client) => {
    clients.add(client);
    client.on('error', () => {});
    client.on('authentication', (ctx) => setTimeout(() => ctx.accept(), delayAuthMs));
    client.on('tcpip', (accept, _reject, info) => {
      const ch = accept();
      const sock = net.connect(info.destPort, '127.0.0.1');
      sock.on('error', () => ch.end());
      ch.pipe(sock).pipe(ch);
    });
    client.on('session', (accept) => {
      const session = accept();
      session.on('pty', (a) => a?.());
      session.on('exec', (a, _r, info) => pipe(track(spawn('bash', ['-c', info.command], { cwd: dir, env })), a()));
      session.on('shell', (a) => pipe(track(spawn('script', ['-qfc', 'bash --norc -i', '/dev/null'], { cwd: dir, env })), a()));
    });
  });
  await new Promise(r => server.listen(port, '127.0.0.1', r));
  return {
    port: server.address().port,
    host: { host: '127.0.0.1', port: server.address().port, user: 'test', password: 'x' },
    close() {
      for (const c of children) c.kill('SIGKILL');
      for (const c of clients) c.end();
      return new Promise(r => server.close(r));
    },
  };
}

export const exists = (dir, name) => existsSync(join(dir, name));
export const run = (cwd, cmd, ...args) => execFileSync(cmd, args, { cwd, encoding: 'utf8' });
