import { sshExec } from './ssh.js';
import { shQuote } from './util.js';

// ── grep_files: content search ──────────────────────────────────────────
export const grepFiles = (h, pattern, path, { recursive = true, ignoreCase = false, maxResults = 200 } = {}) => {
  const flags = shJoinFlags(['-n', '-I', recursive && '-r', ignoreCase && '-i']);
  const max = Math.max(1, Math.min(2000, parseInt(maxResults, 10) || 200));
  return sshExec(h, `grep ${flags} --exclude-dir=.git -- ${shQuote(pattern)} ${shQuote(path)} 2>&1 | head -n ${max}`);
};

// ── find_files: name search ──────────────────────────────────────────────
export const findFiles = (h, path, namePattern, { maxResults = 200 } = {}) => {
  const max = Math.max(1, Math.min(2000, parseInt(maxResults, 10) || 200));
  return sshExec(h, `find ${shQuote(path)} -iname ${shQuote(namePattern)} 2>&1 | head -n ${max}`);
};

function shJoinFlags(flags) {
  return flags.filter(Boolean).join(' ');
}
