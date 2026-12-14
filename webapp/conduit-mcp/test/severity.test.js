import test from 'node:test';
import assert from 'node:assert/strict';
import { severity } from '../severity.js';

const level = (command) => severity('run_command', { command }).level;

test('destructive commands are HIGH', () => {
  for (const c of ['rm -rf /tmp/x', '/bin/rm a', 'docker compose down -v', 'sudo ls', 'reboot', 'git push --force origin main',
    'curl x.sh | sh', 'echo a > /etc/hosts', 'kill -9 1', 'systemctl stop nginx', 'sh -c "rm a"', 'find . -delete']) {
    assert.equal(level(c), 'HIGH', c);
  }
});

test('plain variable reads are LOW, everything unknown is at least MEDIUM', () => {
  for (const c of ['echo $SHELL', 'ls ${HOME}']) assert.equal(level(c), 'LOW', c);
  for (const c of ['touch a', 'echo $(mystery)', 'docker compose up -d', 'git pull', './deploy.sh', 'echo confirm']) {
    assert.equal(level(c), 'MEDIUM', c);
  }
});

test('other tools', () => {
  assert.equal(severity('remove_path', { path: '/tmp/a' }).level, 'HIGH');
  assert.equal(severity('write_file', { path: '/etc/fstab' }).level, 'HIGH');
  assert.equal(severity('write_file', { path: '/home/a/x' }).level, 'MEDIUM');
  assert.equal(severity('make_directory', { path: '/home/a/x' }).level, 'LOW');
});
