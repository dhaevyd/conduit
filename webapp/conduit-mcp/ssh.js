import { Client } from 'ssh2';
import { readFileSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { createServer } from 'node:net';

function getAuth(h) {
  if (h.keyPath) {
    return { privateKey: readFileSync(h.keyPath) };
  }
  return { password: h.password || '' };
}

export function connect(h) {
  return new Promise((resolve, reject) => {
    const conn = new Client();
    conn.on('ready', () => resolve(conn));
    conn.on('error', reject);
    conn.connect({
      host: h.host,
      port: h.port || 22,
      username: h.user,
      ...getAuth(h),
      readyTimeout: 10000,
    });
  });
}

export function sshExec(h, command, timeoutMs = 30000) {
  return new Promise(async (resolve, reject) => {
    let conn;
    const timer = setTimeout(() => {
      conn?.end();
      resolve({ stdout: '', stderr: '', exitCode: -1, error: 'timeout' });
    }, timeoutMs);

    try {
      conn = await connect(h);
      conn.exec(command, (err, stream) => {
        if (err) { clearTimeout(timer); conn.end(); return reject(err); }
        let stdout = '', stderr = '';
        stream.on('data', d => { stdout += d; });
        stream.stderr.on('data', d => { stderr += d; });
        stream.on('close', (code) => {
          clearTimeout(timer);
          conn.end();
          resolve({ stdout, stderr, exitCode: code ?? 0 });
        });
      });
    } catch (e) {
      clearTimeout(timer);
      reject(e);
    }
  });
}

export async function sshScript(h, script, timeoutMs = 60000) {
  const name = `/tmp/conduit-${randomUUID()}.sh`;
  const escaped = script.replace(/'/g, "'\\''");
  const cmd = `printf '%s' '${escaped}' > ${name} && chmod +x ${name} && ${name}; rc=$?; rm -f ${name}; exit $rc`;
  return sshExec(h, cmd, timeoutMs);
}

export function sftpOp(h, fn) {
  return new Promise(async (resolve, reject) => {
    let conn;
    try {
      conn = await connect(h);
      conn.sftp((err, sftp) => {
        if (err) { conn.end(); return reject(err); }
        fn(sftp).then(r => { conn.end(); resolve(r); })
                 .catch(e => { conn.end(); reject(e); });
      });
    } catch (e) {
      reject(e);
    }
  });
}

export function sftpRead(h, path) {
  return sftpOp(h, sftp => new Promise((res, rej) => {
    const chunks = [];
    const s = sftp.createReadStream(path);
    s.on('data', d => chunks.push(d));
    s.on('end', () => res(Buffer.concat(chunks)));
    s.on('error', rej);
  }));
}

export function sftpWrite(h, path, content) {
  return sftpOp(h, sftp => new Promise((res, rej) => {
    const s = sftp.createWriteStream(path);
    s.on('close', res);
    s.on('error', rej);
    s.end(typeof content === 'string' ? Buffer.from(content) : content);
  }));
}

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

// Appends to a remote file instead of truncating it (createWriteStream's
// default flag is 'w'). Used by append_file so growing a log/config doesn't
// require reading the whole thing back first.
export function sftpAppend(h, path, content) {
  return sftpOp(h, sftp => new Promise((res, rej) => {
    const s = sftp.createWriteStream(path, { flags: 'a' });
    s.on('close', res);
    s.on('error', rej);
    s.end(typeof content === 'string' ? Buffer.from(content) : content);
  }));
}

export function openTunnel(h, remotePort, localPort = 0) {
  return new Promise(async (resolve, reject) => {
    let conn;
    try {
      conn = await connect(h);
    } catch (e) { return reject(e); }

    // Find a free local port if not specified
    const server = createServer();
    server.listen(localPort, '127.0.0.1', () => {
      const assignedPort = server.address().port;
      server.close();

      conn.forwardOut('127.0.0.1', assignedPort, 'localhost', remotePort, (err, stream) => {
        if (err) { conn.end(); return reject(err); }
        resolve({ conn, stream, localPort: assignedPort });
      });
    });
    server.on('error', reject);
  });
}
