import { sshExec } from './ssh.js';
import { shQuote, clampInt } from './util.js';

export const grepFiles = (h, pattern, path, { recursive = true, ignoreCase = false, maxResults } = {}) => {
  const flags = ['-n', '-I', recursive && '-r', ignoreCase && '-i'].filter(Boolean).join(' ');
  const max = clampInt(maxResults, 200, 1, 2000);
  return sshExec(h, `grep ${flags} --exclude-dir=.git -- ${shQuote(pattern)} ${shQuote(path)} 2>&1 | head -n ${max}`);
};

export const findFiles = (h, path, namePattern, { maxResults } = {}) => {
  const max = clampInt(maxResults, 200, 1, 2000);
  // find has no "--": a start point beginning with "-", "(" or "!" would be
  // parsed as an expression (e.g. -delete), so anchor it to the directory.
  const start = /^[-(!),]/.test(path) ? `./${path}` : path;
  return sshExec(h, `find ${shQuote(start)} -iname ${shQuote(namePattern)} 2>&1 | head -n ${max}`);
};
