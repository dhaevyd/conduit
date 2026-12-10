import { randomUUID } from 'node:crypto';
import { sshExec, sftpRead, sftpWrite, sftpAppend } from './ssh.js';
import { shQuote } from './util.js';

// ── edit_file: exact find/replace against the current file content ─────────
// Mirrors the "old_string/new_string must be unique unless replace_all" rule
// used by this codebase's own editing tools — the safest default for an
// agent editing code it can't visually diff on a terminal.
export async function editFile(h, path, find, replace, replaceAll = false) {
  const buf = await sftpRead(h, path);
  const text = buf.toString('utf8');
  const count = text.split(find).length - 1;
  if (count === 0) throw new Error(`"find" text not found in ${path}`);
  if (count > 1 && !replaceAll) {
    throw new Error(`"find" text occurs ${count} times in ${path}; pass replace_all:true or make "find" more specific`);
  }
  const next = replaceAll ? text.split(find).join(replace) : text.replace(find, replace);
  await sftpWrite(h, path, next);
  return { replacements: replaceAll ? count : 1 };
}

// ── append_file ──────────────────────────────────────────────────────────
export async function appendFile(h, path, content) {
  await sftpAppend(h, path, content);
}

// ── patch_file: apply a unified diff with the `patch` utility ──────────────
export async function patchFile(h, cwd, patch, strip = 1) {
  const tmp = `/tmp/conduit-${randomUUID()}.patch`;
  await sftpWrite(h, tmp, patch.endsWith('\n') ? patch : patch + '\n');
  const cmd = `cd ${shQuote(cwd)} && patch -p${parseInt(strip, 10) || 0} < ${shQuote(tmp)}; rc=$?; rm -f ${shQuote(tmp)}; exit $rc`;
  return sshExec(h, cmd);
}

// ── read_file_range: line-ranged read so big files aren't dumped whole ────
export async function readFileRange(h, path, startLine = 1, endLine) {
  const buf = await sftpRead(h, path);
  const lines = buf.toString('utf8').split('\n');
  const start = Math.max(1, parseInt(startLine, 10) || 1);
  const end = endLine ? Math.min(lines.length, parseInt(endLine, 10)) : lines.length;
  return {
    text: lines.slice(start - 1, end).join('\n'),
    totalLines: lines.length,
    startLine: start,
    endLine: end,
  };
}

// ── basic path operations (shell out; paths are single-quoted) ────────────
export const makeDirectory = (h, path, recursive = true) =>
  sshExec(h, `mkdir ${recursive ? '-p' : ''} -- ${shQuote(path)}`);

export const movePath = (h, from, to) =>
  sshExec(h, `mv -- ${shQuote(from)} ${shQuote(to)}`);

export const copyPath = (h, from, to, recursive = true) =>
  sshExec(h, `cp ${recursive ? '-r' : ''} -- ${shQuote(from)} ${shQuote(to)}`);

export async function pathExists(h, path) {
  const r = await sshExec(h, `test -e ${shQuote(path)} && echo yes || echo no`);
  return r.stdout.trim() === 'yes';
}

export const removePath = (h, path, recursive = false) =>
  sshExec(h, `rm ${recursive ? '-rf' : '-f'} -- ${shQuote(path)}`);
