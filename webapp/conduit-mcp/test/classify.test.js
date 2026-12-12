import test from 'node:test';
import assert from 'node:assert/strict';
import { isReadOnly, isReadOnlyScript } from '../classify.js';

const READS = [
  'ls -la /etc', 'cat /var/log/syslog | grep -i error | tail -n 20', 'df -h && free -m; uptime',
  'docker ps -a', 'docker compose -f /srv/app/compose.yaml logs --tail 50', 'docker inspect web',
  'docker stats --no-stream', 'systemctl status nginx', 'systemctl --failed', 'journalctl -u nginx -n 50 --no-pager',
  'git -C /srv/app log --oneline -5', 'git branch -a', 'kubectl get pods -A', 'ip -br a', 'ss -tlnp',
  'find /var/log -name "*.log" -size +10M', 'du -sh /var/* 2>/dev/null | sort -h', 'ls /nope 2>&1',
  'cd /srv && ls', 'git --no-pager -C /srv log', "grep 'a$b' file", "sed -n '10,20p' /etc/hosts", 'ls *.log', 'ps aux --sort=-%cpu | head',
];
const CHANGES = [
  'rm -rf /', 'ls; rm x', 'ls && reboot', 'ls | sh', 'ls\nrm x', 'cat a > b', 'echo x >> ~/.bashrc', 'ls 2>err.log',
  'echo $(rm x)', 'echo `rm x`', 'echo "$(rm x)"', 'cat <(rm x)', 'ls & rm x', 'ls |& tee x', 'ls >/dev/null.sh',
  'FOO=1 ls', 'env rm x', 'sudo ls', 'xargs rm', 'bash -c ls', '/bin/ls', './ls', 'l* ', 'eval ls',
  'find . -delete', 'find . -exec rm {} ;', 'find . -{delete,print}', 'find . *', 'find . -\\delete', "find . '-delete'",
  'sort -o /etc/passwd x', 'sort -uo x y', 'sort --out=x y', 'uniq a b', 'journalctl --vacuum-size=1M', 'journalctl --rot',
  'dmesg -C', 'ss -K dst 1.2.3.4', 'date 010100002020', 'date -s now', 'hostname evil', 'sed -i s/a/b/ f', "sed -n '1e rm x' f",
  'awk BEGIN{system("rm")}', 'curl http://x', 'git commit -m x', 'git branch -D main', 'git -c core.pager=rm log',
  'git diff --output=x', 'docker rm -f web', 'docker exec web ls', 'docker compose down', 'docker system prune',
  'systemctl restart nginx', 'service nginx stop', 'kubectl delete pod x', 'kubectl cluster-info dump',
  'ip link set eth0 down', 'ip -batch f', 'crontab -r', 'mount /dev/sda1 /mnt', 'python3 -c 1', 'tee x', 'ls #\nrm x',
  'ls ;# ; rm x', 'printf -v PATH x', 'constructor', '__proto__', 'git constructor', '', '   ', 'ls "unterminated',
  'ls \x03', 'ls; !!', 'echo "!!"', 'ls\rrm x',
];

test('read-only commands are recognised', () => {
  for (const c of READS) assert.equal(isReadOnly(c), true, `should be read-only: ${JSON.stringify(c)}`);
});
test('anything that could change something is not', () => {
  for (const c of CHANGES) assert.equal(isReadOnly(c), false, `must need approval: ${JSON.stringify(c)}`);
});
test('scripts', () => {
  assert.equal(isReadOnlyScript('#!/bin/bash\ndf -h\nuptime\n'), true);
  assert.equal(isReadOnlyScript('#!/usr/bin/python3\nls\n'), false);
  assert.equal(isReadOnlyScript('df -h\nrm -rf /tmp/x'), false);
});
