import { appendFileSync, openSync, readSync, closeSync, fstatSync, existsSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { wasGated } from './approval.js';

const AUDIT_FILE = process.env.AUDIT_LOG_FILE || './config/audit.log';
const TAIL_BYTES = 1024 * 1024;

function ensureDir() {
  const dir = dirname(AUDIT_FILE);
  if (dir && dir !== '.' && !existsSync(dir)) mkdirSync(dir, { recursive: true });
}

// One JSON line per call. Best-effort: a logging failure never blocks a tool.
export function auditLog(entry) {
  try {
    ensureDir();
    const line = JSON.stringify({ ts: new Date().toISOString(), ...entry });
    appendFileSync(AUDIT_FILE, line + '\n', { encoding: 'utf8', mode: 0o600 });
  } catch (e) {
    console.error('[conduit-mcp] audit log write failed:', e.message);
  }
}

export function readAuditLog(lines = 100) {
  if (!existsSync(AUDIT_FILE)) return [];
  const fd = openSync(AUDIT_FILE, 'r');
  try {
    const { size } = fstatSync(fd);
    const buf = Buffer.alloc(Math.min(size, TAIL_BYTES));
    readSync(fd, buf, 0, buf.length, size - buf.length);
    const all = buf.toString('utf8').split('\n').filter(Boolean);
    if (size > buf.length) all.shift(); // first line is probably cut off
    return all.slice(-Math.max(1, Math.min(1000, Math.trunc(lines) || 100)));
  } finally {
    closeSync(fd);
  }
}

const exitCodes = new WeakMap();
export function noteExit(result, code) { exitCodes.set(result, code); return result; }

// Records every call with what actually happened: ran, failed, or held back.
export function audited(toolName, summarize, handler) {
  return async (args, extra) => {
    const base = { tool: toolName, ...summarize(args) };
    try {
      const result = await handler(args, toolName, extra);
      if (wasGated(result)) auditLog({ ...base, ok: false, outcome: 'not_run_needs_approval' });
      else {
        const exitCode = exitCodes.get(result);
        auditLog({ ...base, ok: !result?.isError && !exitCode, ...(exitCode === undefined ? {} : { exitCode }) });
      }
      return result;
    } catch (e) {
      auditLog({ ...base, ok: false, error: e.message });
      throw e;
    }
  };
}
