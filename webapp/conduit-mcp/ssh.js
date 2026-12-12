import { Client } from 'ssh2';
import { readFileSync } from 'node:fs';
import { createHash, randomUUID } from 'node:crypto';
import { createServer } from 'node:net';
import { pinHostKey } from './hosts.js';
import { shQuote, clampInt } from './util.js';

const MAX_OUTPUT = clampInt(process.env.CONDUIT_MAX_OUTPUT_BYTES, 1024 * 1024, 1024, 64 * 1024 * 1024);
const MAX_FILE = clampInt(process.env.CONDUIT_MAX_FILE_BYTES, 10 * 1024 * 1024, 1024, 256 * 1024 * 1024);

function getAuth(h) {
  if (h.keyPath) return { privateKey: readFileSync(h.keyPath) };
  return { password: h.password || '' };
}

export const fingerprint = (key) =>
  'SHA256:' + createHash('sha256').update(key).digest('base64').replace(/=+$/, '');

// Trust on first use: the first key seen for a saved host is pinned, and any
// other key is refused before credentials are sent.
export function connect(h) {
  return new Promise((resolve, reject) => {
    const conn = new Client();
    let seen;
    let mismatch = false;
    conn.on('ready', () => {
      try {
        if (!h.hostKey && h.id) pinHostKey(h.id, seen);
        resolve(conn);
      } catch (e) { conn.end(); reject(e); }
    });
    conn.on('error', (e) => reject(mismatch
      ? new Error(`HOST KEY MISMATCH for ${h.host}: expected ${h.hostKey}, got ${seen}. ` +
                  'Possible impersonation. If the server was rebuilt, use "Forget host key" in the web UI.')
      : e));
    conn.connect({
      host: h.host,
      port: h.port || 22,
      username: h.user,
      ...getAuth(h),
      readyTimeout: 10000,
      hostVerifier: (key) => {
        seen = fingerprint(key);
        mismatch = Boolean(h.hostKey) && h.hostKey !== seen;
        return !mismatch;
      },
    });
  });
}

function cappedBuffer(max) {
  const chunks = [];
  let size = 0;
  let cut = false;
  return {
    push(d) {
      const room = max - size;
      if (d.length > room) cut = true;
      if (room > 0) { chunks.push(d.subarray(0, room)); size += Math.min(room, d.length); }
    },
    toString() {
      return Buffer.concat(chunks).toString('utf8') + (cut ? `\n[output truncated at ${max} bytes]` : '');
    },
  };
}

export function sshExec(h, command, timeoutMs = 30000) {
  return new Promise((resolve, reject) => {
    const stdout = cappedBuffer(MAX_OUTPUT);
    const stderr = cappedBuffer(MAX_OUTPUT);
    let conn;
    let stream;
    let sent = false;
    let done = false;

    const finish = (settle, value, closeDelayMs = 0) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      if (conn) setTimeout(() => conn.end(), closeDelayMs);
      settle(value);
    };

    const timer = setTimeout(() => {
      try { stream?.signal('KILL'); } catch { /* server may not support it */ }
      finish(resolve, { stdout: String(stdout), stderr: String(stderr), exitCode: -1, error: 'timeout', sent }, 200);
    }, clampInt(timeoutMs, 30000, 1, 60 * 60 * 1000));

    connect(h).then((c) => {
      // Timed out while connecting: the command must never be sent.
      if (done) return c.end();
      conn = c;
      sent = true;
      conn.exec(command, (err, s) => {
        if (err) return finish(reject, err);
        stream = s;
        s.on('data', d => stdout.push(d));
        s.stderr.on('data', d => stderr.push(d));
        s.on('close', (code) => finish(resolve, { stdout: String(stdout), stderr: String(stderr), exitCode: code ?? -1 }));
      });
    }).catch(e => finish(reject, e));
  });
}

export function sshScript(h, script, timeoutMs = 60000) {
  const name = `/tmp/conduit-${randomUUID()}.sh`;
  // The umask applies only to writing the script, not to what the script creates.
  const cmd = `(umask 077; printf '%s' ${shQuote(script)} > ${name}) && chmod u+x ${name} && ${name}; rc=$?; rm -f ${name}; exit $rc`;
  return sshExec(h, cmd, timeoutMs);
}

export async function sftpOp(h, fn) {
  const conn = await connect(h);
  try {
    const sftp = await new Promise((res, rej) => conn.sftp((err, s) => (err ? rej(err) : res(s))));
    return await fn(sftp);
  } finally {
    conn.end();
  }
}

export function sftpRead(h, path, maxBytes = MAX_FILE) {
  return sftpOp(h, sftp => new Promise((res, rej) => {
    const chunks = [];
    let size = 0;
    const s = sftp.createReadStream(path);
    s.on('data', d => {
      size += d.length;
      if (size > maxBytes) {
        s.destroy();
        return rej(new Error(`${path} is larger than ${maxBytes} bytes; use read_file_range`));
      }
      chunks.push(d);
    });
    s.on('end', () => res(Buffer.concat(chunks)));
    s.on('error', rej);
  }));
}

// Streams a file and keeps only the wanted lines, so big files stay readable.
export function sftpReadLines(h, path, startLine, endLine) {
  return sftpOp(h, sftp => new Promise((res, rej) => {
    const kept = [];
    let keptBytes = 0;
    let line = 1;
    const wanted = () => line >= startLine && line <= endLine;
    const keep = (buf) => {
      if (!wanted()) return true;
      keptBytes += buf.length;
      kept.push(buf);
      return keptBytes <= MAX_FILE;
    };
    const s = sftp.createReadStream(path);
    s.on('data', d => {
      let from = 0;
      let nl;
      while ((nl = d.indexOf(10, from)) !== -1) {
        if (!keep(d.subarray(from, nl + 1))) break;
        line += 1;
        from = nl + 1;
      }
      if (nl === -1) keep(d.subarray(from));
      if (keptBytes > MAX_FILE) { s.destroy(); rej(new Error(`Requested range is larger than ${MAX_FILE} bytes`)); }
    });
    s.on('end', () => res({
      text: Buffer.concat(kept).toString('utf8').replace(/\n$/, ''),
      totalLines: line,
      startLine,
      endLine: Math.min(endLine, line),
    }));
    s.on('error', rej);
  }));
}

function sftpPut(h, path, content, options) {
  return sftpOp(h, sftp => new Promise((res, rej) => {
    const s = sftp.createWriteStream(path, options);
    s.on('close', res);
    s.on('error', rej);
    s.end(typeof content === 'string' ? Buffer.from(content) : content);
  }));
}

export const sftpWrite = (h, path, content) => sftpPut(h, path, content);
export const sftpAppend = (h, path, content) => sftpPut(h, path, content, { flags: 'a' });

export function sftpList(h, path) {
  return sftpOp(h, sftp => new Promise((res, rej) => {
    sftp.readdir(path, (err, list) => {
      if (err) return rej(err);
      res(list.map(f => ({
        name: f.filename,
        size: f.attrs.size,
        type: f.longname[0] === 'd' ? 'directory' : 'file',
        permissions: f.longname.slice(0, 10),
        mtime: new Date(f.attrs.mtime * 1000).toISOString(),
      })));
    });
  }));
}

export function sftpDelete(h, path) {
  return sftpOp(h, sftp => new Promise((res, rej) => {
    sftp.unlink(path, err => err ? rej(err) : res());
  }));
}

// A real local forward: listen on the Conduit side and open one SSH channel
// per incoming connection.
export async function openTunnel(h, remotePort, localPort = 0) {
  const conn = await connect(h);
  const sockets = new Set();
  const server = createServer((socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
    socket.on('error', () => socket.destroy());
    conn.forwardOut('127.0.0.1', socket.remotePort || 0, 'localhost', remotePort, (err, channel) => {
      if (err) return socket.destroy();
      channel.on('error', () => socket.destroy());
      channel.on('close', () => socket.destroy());
      socket.on('close', () => channel.end());
      socket.pipe(channel).pipe(socket);
    });
  });
  const close = () => {
    server.close();
    for (const s of sockets) s.destroy();
    conn.end();
  };
  conn.on('close', close);
  conn.on('error', close);
  try {
    await new Promise((res, rej) => {
      server.once('error', rej);
      server.listen(localPort, process.env.CONDUIT_TUNNEL_BIND || '127.0.0.1', res);
    });
  } catch (e) { conn.end(); throw e; }
  return { close, localPort: server.address().port };
}
