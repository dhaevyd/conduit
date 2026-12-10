import { appendFileSync, readFileSync, existsSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';

const AUDIT_FILE = process.env.AUDIT_LOG_FILE || './config/audit.log';

function ensureDir() {
  const dir = dirname(AUDIT_FILE);
  if (dir && dir !== '.' && !existsSync(dir)) mkdirSync(dir, { recursive: true });
}

// One JSON line per call: when, which tool, which host, a short arg summary
// (never full file/patch/script bodies — those can be large or sensitive),
// and whether it succeeded. Best-effort: a logging failure never blocks the
// tool call itself.
export function auditLog(entry) {
  try {
    ensureDir();
    const line = JSON.stringify({ ts: new Date().toISOString(), ...entry });
    appendFileSync(AUDIT_FILE, line + '\n', 'utf8');
  } catch (e) {
    console.error('[conduit-mcp] audit log write failed:', e.message);
  }
}

export function readAuditLog(lines = 100) {
  try {
    if (!existsSync(AUDIT_FILE)) return [];
    const content = readFileSync(AUDIT_FILE, 'utf8').trim();
    if (!content) return [];
    return content.split('\n').slice(-lines);
  } catch {
    return [];
  }
}

// Wraps a tool handler so every call is recorded regardless of outcome.
// `summarize(args)` should return a small plain object — ids, paths, flags —
// never raw file contents, patches, scripts or secrets.
export function audited(toolName, summarize, handler) {
  return async (args) => {
    const base = { tool: toolName, ...summarize(args) };
    try {
      const result = await handler(args);
      auditLog({ ...base, ok: !result?.isError });
      return result;
    } catch (e) {
      auditLog({ ...base, ok: false, error: e.message });
      throw e;
    }
  };
}
