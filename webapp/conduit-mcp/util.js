// Single-quote shell escaping: a remote POSIX shell treats the result as one
// literal argument, with no variable/command/glob expansion.
export function shQuote(s) {
  return `'${String(s).replace(/'/g, `'\\''`)}'`;
}

// Quoting does not stop a value being read as an option, so refuse those.
export function operand(value, what) {
  const s = String(value);
  if (!s || s.startsWith('-')) throw new Error(`Invalid ${what}: ${JSON.stringify(s)}`);
  return shQuote(s);
}

export function signalName(signal = 'TERM') {
  const s = String(signal).toUpperCase().replace(/^SIG/, '');
  if (!/^(TERM|KILL|INT|HUP|QUIT|USR1|USR2|STOP|CONT|[1-9][0-9]?)$/.test(s)) {
    throw new Error(`Invalid signal: ${JSON.stringify(String(signal))}`);
  }
  return s;
}

export function clampInt(value, fallback, min, max) {
  const n = Math.trunc(Number(value));
  return Number.isFinite(n) && value !== undefined && value !== null ? Math.max(min, Math.min(max, n)) : fallback;
}
