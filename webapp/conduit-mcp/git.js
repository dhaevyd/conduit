import { randomUUID } from 'node:crypto';
import { sshExec } from './ssh.js';
import { sftpWrite, sftpDelete } from './ssh.js';
import { shQuote } from './util.js';

const git = (cwd, args) => `git -C ${shQuote(cwd)} ${args}`;

export const gitStatus = (h, cwd) =>
  sshExec(h, git(cwd, '-c color.ui=false status --porcelain=v1 -b'));

export const gitDiff = (h, cwd, { staged = false, path } = {}) =>
  sshExec(h, git(cwd, `-c color.ui=false diff ${staged ? '--cached' : ''} ${path ? '-- ' + shQuote(path) : ''}`));

export const gitAdd = (h, cwd, paths) => {
  const args = paths && paths.length ? paths.map(shQuote).join(' ') : '-A';
  return sshExec(h, git(cwd, `add ${args}`));
};

// Commit message goes through a temp file (git commit -F), never inline on
// the command line — avoids any quoting edge case with newlines, quotes, or
// a message that happens to start with '-'.
export async function gitCommit(h, cwd, message, { allowEmpty = false } = {}) {
  const tmp = `/tmp/conduit-${randomUUID()}.msg`;
  await sftpWrite(h, tmp, message);
  try {
    return await sshExec(h, git(cwd, `commit ${allowEmpty ? '--allow-empty' : ''} -F ${shQuote(tmp)}`));
  } finally {
    try { await sftpDelete(h, tmp); } catch { /* best-effort cleanup */ }
  }
}

export async function gitBranch(h, cwd, action, name) {
  switch (action) {
    case 'list':     return sshExec(h, git(cwd, '-c color.ui=false branch -a -v'));
    case 'create':   return sshExec(h, git(cwd, `checkout -b ${shQuote(name)}`));
    case 'checkout': return sshExec(h, git(cwd, `checkout ${shQuote(name)}`));
    case 'delete':   return sshExec(h, git(cwd, `branch -d ${shQuote(name)}`));
    default: throw new Error(`Unknown branch action "${action}" (expected list|create|checkout|delete)`);
  }
}

export const gitPull = (h, cwd, remote = 'origin', branch) =>
  sshExec(h, git(cwd, `pull ${shQuote(remote)} ${branch ? shQuote(branch) : ''}`), 60000);

export const gitPush = (h, cwd, remote = 'origin', branch, setUpstream = false) =>
  sshExec(h, git(cwd, `push ${setUpstream ? '-u' : ''} ${shQuote(remote)} ${branch ? shQuote(branch) : ''}`), 60000);
