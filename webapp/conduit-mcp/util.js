// Shared helpers used across the tool modules.

// Single-quote shell escaping: wraps a value so a remote POSIX shell treats
// it as one literal argument, with no variable/command/glob expansion.
// Preferred over double-quoting (used elsewhere in this codebase) because
// double quotes still let the *outer* shell expand `$(...)`, `` ` ``, and
// `$VAR` before the value ever reaches its destination (e.g. a `docker exec`
// payload) — single-quoting avoids that class of injection entirely.
export function shQuote(s) {
  return `'${String(s).replace(/'/g, `'\\''`)}'`;
}

// Joins already-quoted/plain shell tokens with spaces, skipping nullish ones.
export function shJoin(parts) {
  return parts.filter(p => p !== null && p !== undefined && p !== '').join(' ');
}
