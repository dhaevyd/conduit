import { randomUUID } from 'node:crypto';
import { sshExec, sftpRead, sftpReadLines, sftpWrite, sftpAppend } from './ssh.js';
import { shQuote, clampInt } from './util.js';

// Exact find/replace; "find" must be unique unless replaceAll.
export function applyEdit(text, find, replace, replaceAll = false) {
  if (!find) throw new Error('"find" must not be empty');
  const parts = text.split(find);
  const count = parts.length - 1;
  if (count === 0) throw new Error('"find" text not found');
  if (count > 1 && !replaceAll) {
    throw new Error(`"find" text occurs ${count} times; pass replace_all:true or make "find" more specific`);
  }
  // join(), never String.replace(): that would expand $$, $& and friends.
  return { text: parts.join(replace), replacements: count };
}

export async function editFile(h, path, find, replace, replaceAll = false) {
  const buf = await sftpRead(h, path);
  let original;
  try { original = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(buf); }
  catch { throw new Error(`${path} is not valid UTF-8; editing it would corrupt it`); }
  const { text, replacements } = applyEdit(original, find, replace, replaceAll);
  await sftpWrite(h, path, text);
  return { replacements };
}

export async function appendFile(h, path, content) {
  await sftpAppend(h, path, content);
}

export async function patchFile(h, cwd, patch, strip = 1) {
  const tmp = `/tmp/conduit-${randomUUID()}.patch`;
  await sftpWrite(h, tmp, patch.endsWith('\n') ? patch : patch + '\n');
  const cmd = `cd -- ${shQuote(cwd)} && patch -p${clampInt(strip, 1, 0, 32)} < ${shQuote(tmp)}; rc=$?; rm -f ${shQuote(tmp)}; exit $rc`;
  return sshExec(h, cmd);
}

export const readFileRange = (h, path, startLine, endLine) =>
  sftpReadLines(h, path, clampInt(startLine, 1, 1, Number.MAX_SAFE_INTEGER),
    endLine ? clampInt(endLine, 1, 1, Number.MAX_SAFE_INTEGER) : Infinity);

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
