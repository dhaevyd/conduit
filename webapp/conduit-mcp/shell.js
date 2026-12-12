import { randomUUID } from 'node:crypto';
import { connect } from './ssh.js';

// Persistent interactive shell sessions over a PTY. Output is whatever the
// terminal would show, command echo included.
const sessions = new Map();
const MAX_BUFFER = 1024 * 1024;

export async function shellOpen(h) {
  const conn = await connect(h);
  return new Promise((resolve, reject) => {
    conn.shell({ term: 'xterm-256color', cols: 220, rows: 50 }, (err, stream) => {
      if (err) { conn.end(); return reject(err); }
      const id = randomUUID();
      const session = { id, hostId: h.id, conn, stream, output: '', closed: false, queue: Promise.resolve(), openedAt: new Date().toISOString() };
      const collect = (d) => {
        session.output += d.toString('utf8');
        if (session.output.length > MAX_BUFFER) session.output = session.output.slice(-MAX_BUFFER);
      };
      stream.on('data', collect);
      stream.stderr?.on('data', collect);
      stream.on('close', () => { session.closed = true; });
      conn.on('error', () => { session.closed = true; });
      sessions.set(id, session);
      // A pager would swallow the next command as keystrokes.
      stream.write('export PAGER=cat GIT_PAGER=cat SYSTEMD_PAGER=cat\n');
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

async function run(session, command, timeoutMs) {
  const tag = randomUUID().replace(/-/g, '');
  // The marker is split in the line we type, so the terminal's echo of that
  // line can never match; only printf's output contains it whole.
  const done = new RegExp(`__CONDUIT_RC_${tag}:(\\d+)`);
  session.output = '';
  session.stream.write(command.endsWith('\n') ? command : command + '\n');
  session.stream.write(`printf '%s%s:%d\\n' __CONDUIT_RC_ ${tag} "$?"\n`);

  const clean = (s) => s.split('\n').filter(l => !l.includes(tag)).join('\n');
  const deadline = Date.now() + Math.max(1000, timeoutMs);
  while (Date.now() < deadline) {
    const m = session.output.match(done);
    if (m) session.busy = false;
    if (m) return { output: clean(session.output.slice(0, m.index)), exitCode: Number(m[1]) };
    if (session.closed) throw new Error(`Shell session ${session.id} closed while waiting for output`);
    await new Promise((r) => setTimeout(r, 50));
  }
  // Something is still running and will receive whatever is typed next.
  session.busy = true;
  return { output: clean(session.output), exitCode: null, timedOut: true };
}

// False while a program may be reading the session's input (a REPL, a prompt).
export const shellAtPrompt = (id) => sessions.has(id) && !sessions.get(id).busy;

// Types into the session as-is, for answering prompts or sending Ctrl-C.
export function shellSend(id, data) {
  const session = getSession(id);
  session.busy = true;
  session.stream.write(data);
}

export function shellRead(id, lines = 200) {
  return getSession(id).output.split('\n').slice(-lines).join('\n');
}

// Calls on one session run one at a time, so their output cannot interleave.
export function shellRun(id, command, timeoutMs = 30000) {
  const session = getSession(id);
  const result = session.queue.then(() => run(session, command, timeoutMs));
  session.queue = result.catch(() => {});
  return result;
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
