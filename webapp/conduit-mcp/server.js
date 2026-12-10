import http from 'node:http';
import crypto from 'node:crypto';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { z } from 'zod';
import { loadHosts, addHost, updateHost, deleteHost } from './hosts.js';
import { sshExec, sshScript, sftpRead, sftpWrite, sftpList, sftpDelete, openTunnel } from './ssh.js';
import { registerTunnel, closeTunnel, listTunnels } from './tunnels.js';
import { dockerPs, dockerLogs, dockerExec, dockerRestart, dockerCompose } from './docker.js';

const PORT   = Number(process.env.PORT || 8932);
const SECRET = process.env.MCP_SECRET || '';
const DASHBOARD_SECRET = process.env.DASHBOARD_SECRET || '';

if (!SECRET || SECRET.length < 16) {
  console.error('[conduit-mcp] MCP_SECRET must be set and at least 16 characters.');
  process.exit(1);
}

if (!DASHBOARD_SECRET || DASHBOARD_SECRET.length < 16) {
  console.error('[conduit-mcp] DASHBOARD_SECRET must be set and at least 16 characters.');
  process.exit(1);
}

// ── helpers ──────────────────────────────────────────────────────────────────
function text(s) { return { content: [{ type: 'text', text: String(s) }] }; }
function err(s)  { return { content: [{ type: 'text', text: `ERROR: ${s}` }], isError: true }; }

// Timing-safe comparison of two strings of possibly-different length.
function secretsMatch(a, b) {
  const bufA = Buffer.from(String(a ?? ''));
  const bufB = Buffer.from(String(b ?? ''));
  if (bufA.length !== bufB.length) {
    // Still do a constant-time compare against a same-length buffer so the
    // response time doesn't leak the correct secret's length.
    crypto.timingSafeEqual(bufA, bufA);
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

// The REST API manages host credentials (passwords / key paths), so it needs
// its own gate — a separate secret from MCP_SECRET, not shared with the
// agent endpoint. Accept it via:
//   Authorization: Bearer <secret>   (preferred)
//   X-Conduit-Secret: <secret>       (fallback for simple clients)
function isAuthorized(req) {
  const auth = req.headers['authorization'] || '';
  const bearer = auth.startsWith('Bearer ') ? auth.slice(7) : '';
  const headerSecret = req.headers['x-conduit-secret'] || '';
  return secretsMatch(bearer, DASHBOARD_SECRET) || secretsMatch(headerSecret, DASHBOARD_SECRET);
}

function getHost(id) {
  const hosts = loadHosts();
  const host = hosts.find(h => h.id === id);
  if (!host) throw new Error(`Host "${id}" not found`);
  return host;
}

function fmtExec({ stdout, stderr, exitCode, error }) {
  if (error === 'timeout') return 'ERROR: command timed out';
  let out = '';
  if (stdout) out += stdout;
  if (stderr) out += stderr ? `\nSTDERR:\n${stderr}` : '';
  out += `\nExit: ${exitCode}`;
  return out.trim();
}

// ── MCP server ────────────────────────────────────────────────────────────────
// Stateless HTTP/SSE: a fresh McpServer + transport per request, so any number
// of agents can connect without session bookkeeping. The secret lives in the
// endpoint path, not in the transport.
function makeServer() {
  const server = new McpServer({ name: 'conduit', version: '1.0.0' });

  // list_servers
  server.tool('list_servers', 'List all SSH hosts in the Conduit inventory', {}, async () => {
    const hosts = loadHosts();
    if (!hosts.length) return text('No hosts configured. Add hosts via the Conduit web UI.');
    const rows = hosts.map(h => `${h.id}  ${h.label.padEnd(20)}  ${h.user}@${h.host}:${h.port}`);
    return text(['ID                                    Label                 Address', ...rows].join('\n'));
  });

  // run_command
  server.tool('run_command', 'Run a shell command on a remote host via SSH',
    { host_id: z.string(), command: z.string(), timeout_ms: z.number().optional() },
    async ({ host_id, command, timeout_ms }) => {
      try { return text(fmtExec(await sshExec(getHost(host_id), command, timeout_ms))); }
      catch (e) { return err(e.message); }
    }
  );

  // run_script
  server.tool('run_script', 'Run a multi-line shell script on a remote host',
    { host_id: z.string(), script: z.string(), timeout_ms: z.number().optional() },
    async ({ host_id, script, timeout_ms }) => {
      try { return text(fmtExec(await sshScript(getHost(host_id), script, timeout_ms))); }
      catch (e) { return err(e.message); }
    }
  );

  // get_server_info
  server.tool('get_server_info', 'Get OS, uptime, CPU count, memory, and disk usage for a host',
    { host_id: z.string() },
    async ({ host_id }) => {
      try {
        const r = await sshExec(getHost(host_id), 'uname -a; uptime; nproc; free -h; df -h /');
        return text(fmtExec(r));
      } catch (e) { return err(e.message); }
    }
  );

  // read_file
  server.tool('read_file', 'Read the contents of a remote file',
    { host_id: z.string(), path: z.string() },
    async ({ host_id, path }) => {
      try {
        const buf = await sftpRead(getHost(host_id), path);
        const str = buf.toString('utf8');
        // If it looks like text, return as text; otherwise base64
        if (/[\x00-\x08\x0e-\x1f\x7f]/.test(str)) {
          return text(`[binary] base64:\n${buf.toString('base64')}`);
        }
        return text(str);
      } catch (e) { return err(e.message); }
    }
  );

  // write_file
  server.tool('write_file', 'Write content to a remote file (overwrites)',
    { host_id: z.string(), path: z.string(), content: z.string() },
    async ({ host_id, path, content }) => {
      try { await sftpWrite(getHost(host_id), path, content); return text(`Written: ${path}`); }
      catch (e) { return err(e.message); }
    }
  );

  // list_directory
  server.tool('list_directory', 'List files and directories at a remote path',
    { host_id: z.string(), path: z.string() },
    async ({ host_id, path }) => {
      try {
        const entries = await sftpList(getHost(host_id), path);
        const rows = entries.map(f =>
          `${f.permissions}  ${String(f.size).padStart(10)}  ${f.mtime.slice(0,10)}  ${f.name}`
        );
        return text(rows.join('\n') || '(empty directory)');
      } catch (e) { return err(e.message); }
    }
  );

  // delete_file
  server.tool('delete_file', 'Delete a file on a remote host',
    { host_id: z.string(), path: z.string() },
    async ({ host_id, path }) => {
      try { await sftpDelete(getHost(host_id), path); return text(`Deleted: ${path}`); }
      catch (e) { return err(e.message); }
    }
  );

  // upload_file
  server.tool('upload_file', 'Upload base64-encoded content to a remote path',
    { host_id: z.string(), remote_path: z.string(), content_base64: z.string() },
    async ({ host_id, remote_path, content_base64 }) => {
      try {
        await sftpWrite(getHost(host_id), remote_path, Buffer.from(content_base64, 'base64'));
        return text(`Uploaded to: ${remote_path}`);
      } catch (e) { return err(e.message); }
    }
  );

  // download_file
  server.tool('download_file', 'Download a remote file as base64',
    { host_id: z.string(), remote_path: z.string() },
    async ({ host_id, remote_path }) => {
      try {
        const buf = await sftpRead(getHost(host_id), remote_path);
        return text(buf.toString('base64'));
      } catch (e) { return err(e.message); }
    }
  );

  // list_processes
  server.tool('list_processes', 'List top processes by CPU on a remote host',
    { host_id: z.string() },
    async ({ host_id }) => {
      try {
        const r = await sshExec(getHost(host_id), 'ps aux --sort=-%cpu | head -21');
        return text(fmtExec(r));
      } catch (e) { return err(e.message); }
    }
  );

  // kill_process
  server.tool('kill_process', 'Send a signal to a process on a remote host',
    { host_id: z.string(), pid: z.number(), signal: z.string().optional() },
    async ({ host_id, pid, signal = 'TERM' }) => {
      try {
        const r = await sshExec(getHost(host_id), `kill -${signal} ${pid}`);
        return text(fmtExec(r));
      } catch (e) { return err(e.message); }
    }
  );

  // get_logs
  server.tool('get_logs', 'Get logs from a systemd service or a log file path',
    { host_id: z.string(), service: z.string().optional(), path: z.string().optional(), lines: z.number().optional() },
    async ({ host_id, service, path, lines = 100 }) => {
      try {
        let cmd;
        if (service) cmd = `journalctl -u ${service} -n ${lines} --no-pager 2>&1`;
        else if (path) cmd = `tail -n ${lines} ${path} 2>&1`;
        else return err('Provide either service or path');
        return text(fmtExec(await sshExec(getHost(host_id), cmd)));
      } catch (e) { return err(e.message); }
    }
  );

  // check_port
  server.tool('check_port', 'Check if a port is open/listening on a remote host',
    { host_id: z.string(), port: z.number() },
    async ({ host_id, port }) => {
      try {
        const r = await sshExec(getHost(host_id), `ss -tlnp | grep :${port} || echo "Port ${port}: not listening"`);
        return text(fmtExec(r));
      } catch (e) { return err(e.message); }
    }
  );

  // docker_ps
  server.tool('docker_ps', 'List running Docker containers on a remote host',
    { host_id: z.string() },
    async ({ host_id }) => {
      try { return text(fmtExec(await dockerPs(getHost(host_id)))); }
      catch (e) { return err(e.message); }
    }
  );

  // docker_logs
  server.tool('docker_logs', 'Get recent logs from a Docker container',
    { host_id: z.string(), container: z.string(), lines: z.number().optional() },
    async ({ host_id, container, lines }) => {
      try { return text(fmtExec(await dockerLogs(getHost(host_id), container, lines))); }
      catch (e) { return err(e.message); }
    }
  );

  // docker_exec
  server.tool('docker_exec', 'Run a command inside a Docker container on a remote host',
    { host_id: z.string(), container: z.string(), command: z.string() },
    async ({ host_id, container, command }) => {
      try { return text(fmtExec(await dockerExec(getHost(host_id), container, command))); }
      catch (e) { return err(e.message); }
    }
  );

  // docker_restart
  server.tool('docker_restart', 'Restart a Docker container on a remote host',
    { host_id: z.string(), container: z.string() },
    async ({ host_id, container }) => {
      try { return text(fmtExec(await dockerRestart(getHost(host_id), container))); }
      catch (e) { return err(e.message); }
    }
  );

  // docker_compose
  server.tool('docker_compose', 'Run a docker compose action (up -d / down / pull / ps / logs) on a remote host',
    { host_id: z.string(), path: z.string(), action: z.string() },
    async ({ host_id, path, action }) => {
      try { return text(fmtExec(await dockerCompose(getHost(host_id), path, action))); }
      catch (e) { return err(e.message); }
    }
  );

  // open_tunnel
  server.tool('open_tunnel', 'Open an SSH port-forward tunnel to a remote host port',
    { host_id: z.string(), remote_port: z.number(), local_port: z.number().optional() },
    async ({ host_id, remote_port, local_port }) => {
      try {
        const { conn, stream, localPort } = await openTunnel(getHost(host_id), remote_port, local_port);
        const id = registerTunnel({ hostId: host_id, remotePort: remote_port, localPort, conn, stream });
        return text(`Tunnel open: 127.0.0.1:${localPort} → ${host_id}:${remote_port}\nTunnel ID: ${id}`);
      } catch (e) { return err(e.message); }
    }
  );

  // close_tunnel
  server.tool('close_tunnel', 'Close an open SSH tunnel by ID',
    { tunnel_id: z.string() },
    async ({ tunnel_id }) => {
      try { closeTunnel(tunnel_id); return text(`Tunnel ${tunnel_id} closed.`); }
      catch (e) { return err(e.message); }
    }
  );

  // list_tunnels
  server.tool('list_tunnels', 'List all currently open SSH tunnels', {}, async () => {
    const ts = listTunnels();
    if (!ts.length) return text('No active tunnels.');
    return text(ts.map(t =>
      `${t.id}  127.0.0.1:${t.localPort} → ${t.hostId}:${t.remotePort}`
    ).join('\n'));
  });

  // open_terminal (placeholder — returns URL for the user to open)
  server.tool('open_terminal', 'Get the URL to open a terminal session in the Conduit web UI',
    { host_id: z.string() },
    async ({ host_id }) => {
      const host = getHost(host_id);
      const ui = process.env.CONDUIT_UI_URL || 'http://localhost:3000';
      return text(`Open the Conduit terminal at: ${ui}\nHost: ${host.label} (${host.user}@${host.host}:${host.port})`);
    }
  );

  return server;
}

// ── HTTP server ───────────────────────────────────────────────────────────────
const httpServer = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://localhost`);
  const parts = url.pathname.split('/').filter(Boolean);

  // CORS for browser UI
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,DELETE,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Conduit-Secret');
  if (req.method === 'OPTIONS') { res.writeHead(204).end(); return; }

  if (url.pathname === '/health') {
    res.writeHead(200, { 'Content-Type': 'text/plain' }).end('ok');
    return;
  }

  // REST: /api/hosts — holds SSH credentials, so it requires the same
  // secret as the MCP endpoint (Authorization: Bearer <secret> or
  // X-Conduit-Secret: <secret>). Previously unauthenticated.
  if (parts[0] === 'api' && parts[1] === 'hosts') {
    if (!isAuthorized(req)) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Unauthorized' }));
      return;
    }
    const id = parts[2];
    let body = '';
    for await (const chunk of req) body += chunk;
    const json = (data, status = 200) => {
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(data));
    };
    try {
      if (req.method === 'GET' && !id)   return json({ hosts: loadHosts() });
      if (req.method === 'POST' && !id)  return json({ hosts: addHost(JSON.parse(body)) });
      if (req.method === 'PUT' && id)    return json({ hosts: updateHost(id, JSON.parse(body)) });
      if (req.method === 'DELETE' && id) return json({ hosts: deleteHost(id) });
      res.writeHead(404).end();
    } catch (e) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: e.message }));
    }
    return;
  }

  // MCP: /mcp/<secret>
  if (parts[0] === 'mcp' && secretsMatch(parts[1], SECRET)) {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const raw = Buffer.concat(chunks).toString('utf8');

    let parsedBody;
    if (raw.trim()) {
      try { parsedBody = JSON.parse(raw); }
      catch { parsedBody = raw; }
    }

    const mcpServer = makeServer();
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    res.on('close', () => { transport.close(); mcpServer.close(); });

    try {
      await mcpServer.connect(transport);
      await transport.handleRequest(req, res, parsedBody);
    } catch (e) {
      console.error('[conduit-mcp] MCP request failed:', e.message);
      if (!res.headersSent) {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', error: { code: -32603, message: 'Internal error' }, id: null }));
      }
    }
    return;
  }

  res.writeHead(404).end('not found');
});

httpServer.listen(PORT, '0.0.0.0', () => {
  console.log(`[conduit-mcp] listening on :${PORT}`);
  console.log(`[conduit-mcp] MCP endpoint: /mcp/<secret>`);
  console.log(`[conduit-mcp] REST: /api/hosts`);
});
