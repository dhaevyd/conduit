import { randomUUID } from 'node:crypto';
import { connect } from './ssh.js';

// Persistent interactive shell sessions, so a long build or a multi-step
// sequence of commands can share working directory / environment / shell
// state across calls instead of each tool call starting a brand new
// connection (what sshExec does). This is a best-effort emulation of a real
// REPL over a PTY, not a structured protocol — output is whatever the
// terminal would show, command echo included.
const sessions = new Map();
const MARKER_PREFIX = '__CONDUIT_RC_';

export async function shellOpen(h) {
  const conn = await connect(h);
  return new Promise((resolve, reject) => {
    conn.shell({ term: 'xterm-256color', cols: 220, rows: 50 }, (err, stream) => {
      if (err) { conn.end(); return reject(err); }
      const id = randomUUID();
      const session = { id, hostId: h.id, conn, stream, output: '', closed: false, openedAt: new Date().toISOString() };
      stream.on('data', (d) => { session.output += d.toString('utf8'); });
      stream.stderr?.on('data', (d) => { session.output += d.toString('utf8'); });
      stream.on('close', () => { session.closed = true; });
      conn.on('error', () => { session.closed = true; });
      sessions.set(id, session);
      resolve(id);
    });
  });
}

function getSession(id) {
  const s = sessions.get(id);
  if (!s) throw new Error(`Shell session ${id} not found`);
  if (s.closed) throw new Error(`Shell session ${id} is closed`);
  return s;
}

export async function shellRun(id, command, timeoutMs = 30000) {
  const session = getSession(id);
  const marker = MARKER_PREFIX + randomUUID().replace(/-/g, '');
  const startLen = session.output.length;

  session.stream.write(command.endsWith('\n') ? command : command + '\n');
  session.stream.write(`echo ${marker}$?\n`);

  const deadline = Date.now() + Math.max(1000, timeoutMs);
  while (Date.now() < deadline) {
    const idx = session.output.indexOf(marker, startLen);
    if (idx !== -1) {
      const tail = session.output.slice(idx + marker.length);
      const m = tail.match(/^(\d+)/);
      return {
        output: session.output.slice(startLen, idx),
        exitCode: m ? parseInt(m[1], 10) : null,
      };
    }
    if (session.closed) throw new Error(`Shell session ${id} closed while waiting for output`);
    await new Promise((r) => setTimeout(r, 100));
  }
  return { output: session.output.slice(startLen), exitCode: null, timedOut: true };
}

export function shellClose(id) {
  const session = sessions.get(id);
  if (!session) throw new Error(`Shell session ${id} not found`);
  try { session.stream.end(); } catch { /* already gone */ }
  try { session.conn.end(); } catch { /* already gone */ }
  session.closed = true;
  sessions.delete(id);
}

export function listShells() {
  return [...sessions.values()].map(({ id, hostId, closed, openedAt }) => ({ id, hostId, closed, openedAt }));
}
