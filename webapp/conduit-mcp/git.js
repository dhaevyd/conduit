import { randomUUID } from 'node:crypto';
import { sshExec, sftpWrite, sftpDelete } from './ssh.js';
import { shQuote, operand } from './util.js';

// core.fsmonitor in a repo's own config runs a program on `git status`.
const git = (cwd, args) => `git -c core.fsmonitor=false -C ${shQuote(cwd)} ${args}`;

export const gitStatus = (h, cwd) =>
  sshExec(h, git(cwd, '-c color.ui=false status --porcelain=v1 -b'));

export const gitLog = (h, cwd, limit = 30) =>
  sshExec(h, `git -C ${shQuote(cwd)} --no-pager log -n ${Math.trunc(limit)} --date=iso --pretty=format:'%h  %ad  %an  %s'`);

export const gitDiff = (h, cwd, { staged = false, path } = {}) =>
  sshExec(h, git(cwd, `-c color.ui=false diff --no-ext-diff --no-textconv ${staged ? '--cached' : ''} ${path ? '-- ' + shQuote(path) : ''}`));

export const gitAdd = (h, cwd, paths) =>
  sshExec(h, git(cwd, paths?.length ? `add -- ${paths.map(shQuote).join(' ')}` : 'add -A'));

// The message goes through a temp file (git commit -F), never the command line.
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
    case 'create':   return sshExec(h, git(cwd, `checkout -b ${operand(name, 'branch name')}`));
    case 'checkout': return sshExec(h, git(cwd, `checkout ${operand(name, 'branch name')}`));
    case 'delete':   return sshExec(h, git(cwd, `branch -d ${operand(name, 'branch name')}`));
    default: throw new Error(`Unknown branch action "${action}" (expected list|create|checkout|delete)`);
  }
}

export const gitPull = async (h, cwd, remote = 'origin', branch) =>
  sshExec(h, git(cwd, `pull ${operand(remote, 'remote')} ${branch ? operand(branch, 'branch') : ''}`), 60000);

export const gitPush = async (h, cwd, remote = 'origin', branch, setUpstream = false) =>
  sshExec(h, git(cwd, `push ${setUpstream ? '-u' : ''} ${operand(remote, 'remote')} ${branch ? operand(branch, 'branch') : ''}`), 60000);
