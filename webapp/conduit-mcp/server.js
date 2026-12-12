import http from 'node:http';
import crypto from 'node:crypto';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { z } from 'zod';
import { loadHosts, addHost, updateHost, deleteHost } from './hosts.js';
import { sshExec, sshScript, sftpRead, sftpWrite, sftpList, sftpDelete, openTunnel } from './ssh.js';
import { registerTunnel, closeTunnel, listTunnels } from './tunnels.js';
import { dockerPs, dockerLogs, dockerExec, dockerRestart, dockerCompose } from './docker.js';
import {
  editFile, appendFile, patchFile, readFileRange,
  makeDirectory, movePath, copyPath, pathExists, removePath,
} from './files.js';
import { grepFiles, findFiles } from './search.js';
import { gitStatus, gitDiff, gitAdd, gitCommit, gitBranch, gitPull, gitPush } from './git.js';
import { serviceStatus, serviceAction } from './services.js';
import { k8sGet, k8sDescribe, k8sLogs, k8sRolloutRestart } from './k8s.js';
import { startBackgroundJob, jobStatus, jobOutput, stopJob, listJobs } from './jobs.js';
import { shellOpen, shellRun, shellClose, listShells } from './shell.js';
import { audited, readAuditLog, auditLog, noteExit } from './audit.js';
import { mutating, readOnly, gate, listApprovals, decideApproval, AUTO_APPROVE, DASHBOARD_APPROVAL } from './approval.js';
import { shQuote, operand, signalName, clampInt } from './util.js';
import { pingHost } from './ping.js';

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
// Browser sessions: the web UI logs in once with the dashboard key and gets an
// HttpOnly session cookie, so the key is never stored in the page or browser.
// Sessions live in memory (a restart logs everyone out) and expire after 12h.
const SESSION_COOKIE = 'conduit_session';
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const sessions = new Map(); // token -> expiresAt

function parseCookies(req) {
  const out = {};
  for (const part of (req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

function sessionValid(req) {
  const token = parseCookies(req)[SESSION_COOKIE];
  if (!token) return false;
  const exp = sessions.get(token);
  if (!exp || exp < Date.now()) { sessions.delete(token); return false; }
  return true;
}

function sessionCookie(req, token, maxAgeSec) {
  const secure = req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : '';
  return `${SESSION_COOKIE}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAgeSec}${secure}`;
}

// Login throttle: at most 10 attempts per client per minute.
const loginAttempts = new Map(); // ip -> { count, windowStart }
function loginAllowed(ip) {
  const now = Date.now();
  for (const [k, v] of loginAttempts) if (now - v.windowStart > 60_000) loginAttempts.delete(k);
  const rec = loginAttempts.get(ip) || { count: 0, windowStart: now };
  rec.count += 1;
  loginAttempts.set(ip, rec);
  return rec.count <= 10;
}

// Browsers send Origin on cross-site requests and WebSocket upgrades. Only our
// own pages (or an explicitly listed origin) may use a session.
const ALLOWED_ORIGINS = new Set((process.env.CONDUIT_ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean));
function originAllowed(req) {
  const origin = req.headers.origin;
  if (!origin || ALLOWED_ORIGINS.has(origin)) return true;
  try { return new URL(origin).host === req.headers.host; } catch { return false; }
}

async function readBody(req, limit) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > limit) throw Object.assign(new Error('Request body too large'), { status: 413 });
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

const MAX_MCP_BODY = clampInt(process.env.CONDUIT_MAX_BODY_BYTES, 16 * 1024 * 1024, 1024, 256 * 1024 * 1024);
const MAX_API_BODY = 64 * 1024;

function isAuthorized(req) {
  if (sessionValid(req)) return true;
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

function fmtExec({ stdout, stderr, exitCode, error, sent }) {
  if (error === 'timeout') {
    const state = sent ? 'it was sent to the host and may still be running there' : 'it was never sent';
    return `ERROR: command timed out; ${state}\n${stdout}${stderr ? `\nSTDERR:\n${stderr}` : ''}`.trim();
  }
  let out = '';
  if (stdout) out += stdout;
  if (stderr) out += stderr ? `\nSTDERR:\n${stderr}` : '';
  out += `\nExit: ${exitCode}`;
  return out.trim();
}

const execText = (r) => noteExit(text(fmtExec(r)), r.exitCode);

// Picks the identifying fields out of a tool's args for the audit log line.
// File contents and patches are never logged.
function summarize(args) {
  const keys = ['host_id', 'path', 'remote_path', 'cwd', 'container', 'service',
                'pid', 'tunnel_id', 'id', 'job_id', 'session_id', 'resource',
                'name', 'action', 'branch', 'remote', 'pid', 'signal', 'from', 'to', 'container', 'resource'];
  const out = {};
  for (const k of keys) if (args && args[k] !== undefined) out[k] = args[k];
  // What was executed is the point of an audit trail. Turn off with
  // CONDUIT_AUDIT_COMMANDS=false if commands may carry secrets.
  if (process.env.CONDUIT_AUDIT_COMMANDS !== 'false') {
    for (const k of ['command', 'script']) {
      if (args?.[k] !== undefined) out[k] = String(args[k]).slice(0, 2000);
    }
  }
  return out;
}

// Registers a tool with audit logging always on, and — for mutating tools —
// the confirm-before-acting gate from approval.js. `def` is the output of
// approval.js's `readOnly(schema, handler)` or `mutating(schema, describe, handler)`.
function regTool(server, name, description, def) {
  server.tool(name, description, def.schema, def.annotations, audited(name, summarize, def.handler));
}

// ── MCP server ────────────────────────────────────────────────────────────────
// Stateless HTTP/SSE: a fresh McpServer + transport per request, so any number
// of agents can connect without session bookkeeping. The secret lives in the
// endpoint path, not in the transport.
function makeServer() {
  const server = new McpServer({ name: 'conduit', version: '1.2.0' });

  // ── inventory / info (read-only) ──────────────────────────────────────────
  regTool(server, 'list_servers', 'List all SSH hosts in the Conduit inventory', readOnly(
    {}, async () => {
      const hosts = loadHosts();
      if (!hosts.length) return text('No hosts configured. Add hosts via the Conduit web UI.');
      const rows = hosts.map(h => `${h.id}  ${String(h.label ?? '').padEnd(20)}  ${h.user}@${h.host}:${h.port}`);
      return text(['ID                                    Label                 Address', ...rows].join('\n'));
    }
  ));

  regTool(server, 'get_server_info', 'Get OS, uptime, CPU count, memory, and disk usage for a host', readOnly(
    { host_id: z.string() },
    async ({ host_id }) => {
      try {
        const r = await sshExec(getHost(host_id), 'uname -a; uptime; nproc; free -h; df -h /');
        return execText(r);
      } catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'list_processes', 'List top processes by CPU on a remote host', readOnly(
    { host_id: z.string() },
    async ({ host_id }) => {
      try {
        const r = await sshExec(getHost(host_id), 'ps aux --sort=-%cpu | head -21');
        return execText(r);
      } catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'get_logs', 'Get logs from a systemd service or a log file path', readOnly(
    { host_id: z.string(), service: z.string().optional(), path: z.string().optional(), lines: z.number().optional() },
    async ({ host_id, service, path, lines }) => {
      try {
        const n = clampInt(lines, 100, 1, 5000);
        let cmd;
        if (service) cmd = `journalctl -u ${operand(service, 'service')} -n ${n} --no-pager 2>&1`;
        else if (path) cmd = `tail -n ${n} -- ${shQuote(path)} 2>&1`;
        else return err('Provide either service or path');
        return execText(await sshExec(getHost(host_id), cmd));
      } catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'check_port', 'Check if a port is open/listening on a remote host', readOnly(
    { host_id: z.string(), port: z.number().int().min(1).max(65535) },
    async ({ host_id, port }) => {
      try {
        const r = await sshExec(getHost(host_id), `ss -tlnp | grep :${port} || echo "Port ${port}: not listening"`);
        return execText(r);
      } catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'open_terminal', 'Get the URL to open a terminal session in the Conduit web UI', readOnly(
    { host_id: z.string() },
    async ({ host_id }) => {
      const host = getHost(host_id);
      const ui = process.env.CONDUIT_UI_URL || 'http://localhost:3000';
      return text(`Open the Conduit terminal at: ${ui}\nHost: ${host.label} (${host.user}@${host.host}:${host.port})`);
    }
  ));

  // ── raw command execution (mutating — can do anything) ───────────────────
  regTool(server, 'run_command', 'Run a shell command on a remote host via SSH', mutating(
    { host_id: z.string(), command: z.string(), timeout_ms: z.number().optional() },
    ({ host_id, command }) => `run \`${command}\` on host ${host_id}`,
    async ({ host_id, command, timeout_ms }) => {
      try { return execText(await sshExec(getHost(host_id), command, timeout_ms)); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'run_script', 'Run a multi-line shell script on a remote host', mutating(
    { host_id: z.string(), script: z.string(), timeout_ms: z.number().optional() },
    ({ host_id }) => `run a multi-line script on host ${host_id}`,
    async ({ host_id, script, timeout_ms }) => {
      try { return execText(await sshScript(getHost(host_id), script, timeout_ms)); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'kill_process', 'Send a signal to a process on a remote host', mutating(
    { host_id: z.string(), pid: z.number().int().positive(), signal: z.string().optional() },
    ({ host_id, pid, signal = 'TERM' }) => `send SIG${signal} to pid ${pid} on host ${host_id}`,
    async ({ host_id, pid, signal = 'TERM' }) => {
      try {
        const r = await sshExec(getHost(host_id), `kill -s ${signalName(signal)} ${pid}`);
        return execText(r);
      } catch (e) { return err(e.message); }
    }
  ));

  // ── files (read-only) ─────────────────────────────────────────────────────
  regTool(server, 'read_file', 'Read the contents of a remote file', readOnly(
    { host_id: z.string(), path: z.string() },
    async ({ host_id, path }) => {
      try {
        const buf = await sftpRead(getHost(host_id), path);
        const str = buf.toString('utf8');
        if (/[\x00-\x08\x0e-\x1f\x7f]/.test(str)) return text(`[binary] base64:\n${buf.toString('base64')}`);
        return text(str);
      } catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'read_file_range', 'Read a line range from a remote file, so large files can be read in pieces', readOnly(
    { host_id: z.string(), path: z.string(), start_line: z.number().optional(), end_line: z.number().optional() },
    async ({ host_id, path, start_line, end_line }) => {
      try {
        const r = await readFileRange(getHost(host_id), path, start_line, end_line);
        return text(`[lines ${r.startLine}-${r.endLine} of ${r.totalLines}]\n${r.text}`);
      } catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'list_directory', 'List files and directories at a remote path', readOnly(
    { host_id: z.string(), path: z.string() },
    async ({ host_id, path }) => {
      try {
        const entries = await sftpList(getHost(host_id), path);
        const rows = entries.map(f => `${f.permissions}  ${String(f.size).padStart(10)}  ${f.mtime.slice(0,10)}  ${f.name}`);
        return text(rows.join('\n') || '(empty directory)');
      } catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'download_file', 'Download a remote file as base64', readOnly(
    { host_id: z.string(), remote_path: z.string() },
    async ({ host_id, remote_path }) => {
      try {
        const buf = await sftpRead(getHost(host_id), remote_path);
        return text(buf.toString('base64'));
      } catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'path_exists', 'Check whether a file or directory exists on a remote host', readOnly(
    { host_id: z.string(), path: z.string() },
    async ({ host_id, path }) => {
      try { return text(await pathExists(getHost(host_id), path) ? 'exists' : 'does not exist'); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'grep_files', 'Search file contents for a pattern on a remote host (grep)', readOnly(
    { host_id: z.string(), pattern: z.string(), path: z.string(), recursive: z.boolean().optional(),
      ignore_case: z.boolean().optional(), max_results: z.number().optional() },
    async ({ host_id, pattern, path, recursive, ignore_case, max_results }) => {
      try {
        const r = await grepFiles(getHost(host_id), pattern, path, { recursive, ignoreCase: ignore_case, maxResults: max_results });
        return execText(r);
      } catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'find_files', 'Search for files by name pattern on a remote host (find -iname)', readOnly(
    { host_id: z.string(), path: z.string(), name_pattern: z.string(), max_results: z.number().optional() },
    async ({ host_id, path, name_pattern, max_results }) => {
      try {
        const r = await findFiles(getHost(host_id), path, name_pattern, { maxResults: max_results });
        return execText(r);
      } catch (e) { return err(e.message); }
    }
  ));

  // ── files (mutating) ──────────────────────────────────────────────────────
  regTool(server, 'write_file', 'Write content to a remote file (overwrites)', mutating(
    { host_id: z.string(), path: z.string(), content: z.string() },
    ({ host_id, path }) => `overwrite ${path} on host ${host_id}`,
    async ({ host_id, path, content }) => {
      try { await sftpWrite(getHost(host_id), path, content); return text(`Written: ${path}`); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'edit_file', 'Find-and-replace a piece of text in a remote file (fails if the text is missing, or ambiguous unless replace_all)', mutating(
    { host_id: z.string(), path: z.string(), find: z.string(), replace: z.string(), replace_all: z.boolean().optional() },
    ({ host_id, path }) => `edit ${path} on host ${host_id}`,
    async ({ host_id, path, find, replace, replace_all }) => {
      try {
        const r = await editFile(getHost(host_id), path, find, replace, replace_all);
        return text(`Edited ${path} (${r.replacements} replacement${r.replacements === 1 ? '' : 's'})`);
      } catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'append_file', 'Append content to the end of a remote file', mutating(
    { host_id: z.string(), path: z.string(), content: z.string() },
    ({ host_id, path }) => `append to ${path} on host ${host_id}`,
    async ({ host_id, path, content }) => {
      try { await appendFile(getHost(host_id), path, content); return text(`Appended to: ${path}`); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'patch_file', 'Apply a unified diff to files under a remote directory (via `patch`)', mutating(
    { host_id: z.string(), cwd: z.string(), patch: z.string(), strip: z.number().optional() },
    ({ host_id, cwd }) => `apply a patch under ${cwd} on host ${host_id}`,
    async ({ host_id, cwd, patch, strip }) => {
      try { return execText(await patchFile(getHost(host_id), cwd, patch, strip)); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'delete_file', 'Delete a file on a remote host', mutating(
    { host_id: z.string(), path: z.string() },
    ({ host_id, path }) => `delete ${path} on host ${host_id}`,
    async ({ host_id, path }) => {
      try { await sftpDelete(getHost(host_id), path); return text(`Deleted: ${path}`); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'upload_file', 'Upload base64-encoded content to a remote path', mutating(
    { host_id: z.string(), remote_path: z.string(), content_base64: z.string() },
    ({ host_id, remote_path }) => `upload a file to ${remote_path} on host ${host_id}`,
    async ({ host_id, remote_path, content_base64 }) => {
      try {
        await sftpWrite(getHost(host_id), remote_path, Buffer.from(content_base64, 'base64'));
        return text(`Uploaded to: ${remote_path}`);
      } catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'make_directory', 'Create a directory on a remote host (mkdir -p by default)', mutating(
    { host_id: z.string(), path: z.string(), recursive: z.boolean().optional() },
    ({ host_id, path }) => `create directory ${path} on host ${host_id}`,
    async ({ host_id, path, recursive }) => {
      try { return execText(await makeDirectory(getHost(host_id), path, recursive ?? true)); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'move_path', 'Move or rename a file/directory on a remote host', mutating(
    { host_id: z.string(), from: z.string(), to: z.string() },
    ({ host_id, from, to }) => `move ${from} → ${to} on host ${host_id}`,
    async ({ host_id, from, to }) => {
      try { return execText(await movePath(getHost(host_id), from, to)); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'copy_path', 'Copy a file/directory on a remote host', mutating(
    { host_id: z.string(), from: z.string(), to: z.string(), recursive: z.boolean().optional() },
    ({ host_id, from, to }) => `copy ${from} → ${to} on host ${host_id}`,
    async ({ host_id, from, to, recursive }) => {
      try { return execText(await copyPath(getHost(host_id), from, to, recursive ?? true)); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'remove_path', 'Delete a file or directory on a remote host (rm -rf when recursive)', mutating(
    { host_id: z.string(), path: z.string(), recursive: z.boolean().optional() },
    ({ host_id, path, recursive }) => `${recursive ? 'recursively delete' : 'delete'} ${path} on host ${host_id}`,
    async ({ host_id, path, recursive }) => {
      try { return execText(await removePath(getHost(host_id), path, recursive ?? false)); }
      catch (e) { return err(e.message); }
    }
  ));

  // ── git (read-only) ────────────────────────────────────────────────────────
  regTool(server, 'git_status', 'Show git status (porcelain) for a remote working tree', readOnly(
    { host_id: z.string(), cwd: z.string() },
    async ({ host_id, cwd }) => {
      try { return execText(await gitStatus(getHost(host_id), cwd)); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'git_diff', 'Show git diff for a remote working tree (optionally staged, optionally scoped to one path)', readOnly(
    { host_id: z.string(), cwd: z.string(), staged: z.boolean().optional(), path: z.string().optional() },
    async ({ host_id, cwd, staged, path }) => {
      try { return execText(await gitDiff(getHost(host_id), cwd, { staged, path })); }
      catch (e) { return err(e.message); }
    }
  ));

  // git_branch covers both a harmless listing and state-changing actions
  // (create/checkout/delete) in one tool; only the latter require confirm.
  server.tool('git_branch', 'List, create, checkout, or delete a branch in a remote working tree',
    { host_id: z.string(), cwd: z.string(), action: z.enum(['list', 'create', 'checkout', 'delete']),
      name: z.string().optional(), confirm: z.boolean().optional() },
    { readOnlyHint: false, destructiveHint: true, openWorldHint: true },
    audited('git_branch', summarize, async (args) => {
      const { host_id, cwd, action, name } = args;
      const held = action !== 'list' && gate('git_branch', args, `${action} branch ${name ?? ''} in ${cwd} on host ${host_id}`);
      if (held) return held;
      try { return execText(await gitBranch(getHost(host_id), cwd, action, name)); }
      catch (e) { return err(e.message); }
    })
  );

  // ── git (mutating) ─────────────────────────────────────────────────────────
  regTool(server, 'git_add', 'Stage files (or all changes) in a remote git working tree', mutating(
    { host_id: z.string(), cwd: z.string(), paths: z.array(z.string()).optional() },
    ({ host_id, cwd, paths }) => `stage ${paths?.length ? paths.join(', ') : 'all changes'} in ${cwd} on host ${host_id}`,
    async ({ host_id, cwd, paths }) => {
      try { return execText(await gitAdd(getHost(host_id), cwd, paths)); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'git_commit', 'Commit staged changes in a remote git working tree', mutating(
    { host_id: z.string(), cwd: z.string(), message: z.string(), allow_empty: z.boolean().optional() },
    ({ host_id, cwd }) => `commit staged changes in ${cwd} on host ${host_id}`,
    async ({ host_id, cwd, message, allow_empty }) => {
      try { return execText(await gitCommit(getHost(host_id), cwd, message, { allowEmpty: allow_empty })); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'git_pull', 'Pull from a remote in a remote git working tree', mutating(
    { host_id: z.string(), cwd: z.string(), remote: z.string().optional(), branch: z.string().optional() },
    ({ host_id, cwd, remote = 'origin', branch }) => `pull ${remote}${branch ? '/' + branch : ''} into ${cwd} on host ${host_id}`,
    async ({ host_id, cwd, remote, branch }) => {
      try { return execText(await gitPull(getHost(host_id), cwd, remote, branch)); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'git_push', 'Push to a remote from a remote git working tree', mutating(
    { host_id: z.string(), cwd: z.string(), remote: z.string().optional(), branch: z.string().optional(), set_upstream: z.boolean().optional() },
    ({ host_id, cwd, remote = 'origin', branch }) => `push ${cwd} to ${remote}${branch ? '/' + branch : ''} on host ${host_id}`,
    async ({ host_id, cwd, remote, branch, set_upstream }) => {
      try { return execText(await gitPush(getHost(host_id), cwd, remote, branch, set_upstream)); }
      catch (e) { return err(e.message); }
    }
  ));

  // ── services (systemd) ──────────────────────────────────────────────────────
  regTool(server, 'service_status', 'Show systemd status for a service on a remote host', readOnly(
    { host_id: z.string(), service: z.string() },
    async ({ host_id, service }) => {
      try { return execText(await serviceStatus(getHost(host_id), service)); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'service_action', 'Start, stop, restart, reload, enable, or disable a systemd service', mutating(
    { host_id: z.string(), service: z.string(), action: z.enum(['start', 'stop', 'restart', 'reload', 'enable', 'disable']) },
    ({ host_id, service, action }) => `${action} service ${service} on host ${host_id}`,
    async ({ host_id, service, action }) => {
      try { return execText(await serviceAction(getHost(host_id), service, action)); }
      catch (e) { return err(e.message); }
    }
  ));

  // ── docker ───────────────────────────────────────────────────────────────
  regTool(server, 'docker_ps', 'List running Docker containers on a remote host', readOnly(
    { host_id: z.string() },
    async ({ host_id }) => {
      try { return execText(await dockerPs(getHost(host_id))); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'docker_logs', 'Get recent logs from a Docker container', readOnly(
    { host_id: z.string(), container: z.string(), lines: z.number().optional() },
    async ({ host_id, container, lines }) => {
      try { return execText(await dockerLogs(getHost(host_id), container, lines)); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'docker_exec', 'Run a command inside a Docker container on a remote host', mutating(
    { host_id: z.string(), container: z.string(), command: z.string() },
    ({ host_id, container, command }) => `run \`${command}\` inside container ${container} on host ${host_id}`,
    async ({ host_id, container, command }) => {
      try { return execText(await dockerExec(getHost(host_id), container, command)); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'docker_restart', 'Restart a Docker container on a remote host', mutating(
    { host_id: z.string(), container: z.string() },
    ({ host_id, container }) => `restart container ${container} on host ${host_id}`,
    async ({ host_id, container }) => {
      try { return execText(await dockerRestart(getHost(host_id), container)); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'docker_compose', 'Run a docker compose action (up -d / down / pull / ps / logs) on a remote host', mutating(
    { host_id: z.string(), path: z.string(), action: z.string() },
    ({ host_id, path, action }) => `run \`docker compose ${action}\` in ${path} on host ${host_id}`,
    async ({ host_id, path, action }) => {
      try { return execText(await dockerCompose(getHost(host_id), path, action)); }
      catch (e) { return err(e.message); }
    }
  ));

  // ── kubernetes ──────────────────────────────────────────────────────────────
  regTool(server, 'k8s_get', 'kubectl get <resource> on a remote host (cluster access via the SSH host)', readOnly(
    { host_id: z.string(), resource: z.string(), namespace: z.string().optional(), name: z.string().optional() },
    async ({ host_id, resource, namespace, name }) => {
      try { return execText(await k8sGet(getHost(host_id), resource, { namespace, name })); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'k8s_describe', 'kubectl describe <resource> <name> on a remote host', readOnly(
    { host_id: z.string(), resource: z.string(), name: z.string(), namespace: z.string().optional() },
    async ({ host_id, resource, name, namespace }) => {
      try { return execText(await k8sDescribe(getHost(host_id), resource, name, { namespace })); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'k8s_logs', 'kubectl logs for a pod on a remote host', readOnly(
    { host_id: z.string(), pod: z.string(), namespace: z.string().optional(), container: z.string().optional(),
      lines: z.number().optional(), previous: z.boolean().optional() },
    async ({ host_id, pod, namespace, container, lines, previous }) => {
      try { return execText(await k8sLogs(getHost(host_id), pod, { namespace, container, lines, previous })); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'k8s_rollout_restart', 'kubectl rollout restart <resource>/<name> on a remote host', mutating(
    { host_id: z.string(), resource: z.string(), name: z.string(), namespace: z.string().optional() },
    ({ host_id, resource, name, namespace }) => `rollout restart ${resource}/${name}${namespace ? ' in namespace ' + namespace : ''} on host ${host_id}`,
    async ({ host_id, resource, name, namespace }) => {
      try { return execText(await k8sRolloutRestart(getHost(host_id), resource, name, { namespace })); }
      catch (e) { return err(e.message); }
    }
  ));

  // ── background jobs ──────────────────────────────────────────────────────────
  regTool(server, 'start_background_job', 'Start a long-running command on a remote host and return immediately; check back with job_status/job_output', mutating(
    { host_id: z.string(), command: z.string(), cwd: z.string().optional() },
    ({ host_id, command }) => `start background job \`${command}\` on host ${host_id}`,
    async ({ host_id, command, cwd }) => {
      try {
        const host = getHost(host_id);
        const { id, pid, logPath } = await startBackgroundJob(host, command, { cwd });
        return text(`Job started.\nJob ID: ${id}\nPID: ${pid}\nLog: ${logPath}`);
      } catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'job_status', 'Check whether a background job is still running', readOnly(
    { host_id: z.string(), job_id: z.string() },
    async ({ host_id, job_id }) => {
      try {
        const s = await jobStatus(getHost(host_id), job_id);
        return text(`Job ${s.id}: ${s.state} (pid ${s.pid}, started ${s.startedAt})`);
      } catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'job_output', 'Tail the output log of a background job', readOnly(
    { host_id: z.string(), job_id: z.string(), lines: z.number().optional() },
    async ({ host_id, job_id, lines }) => {
      try { return execText(await jobOutput(getHost(host_id), job_id, lines)); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'stop_job', 'Send a signal to stop a background job', mutating(
    { host_id: z.string(), job_id: z.string(), signal: z.string().optional() },
    ({ job_id, signal = 'TERM' }) => `send SIG${signal} to job ${job_id}`,
    async ({ host_id, job_id, signal }) => {
      try { return execText(await stopJob(getHost(host_id), job_id, signal)); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'list_jobs', 'List background jobs this server knows about', readOnly(
    {}, async () => {
      const js = listJobs();
      if (!js.length) return text('No background jobs.');
      return text(js.map(j => `${j.id}  pid=${j.pid}  host=${j.hostId}  ${j.command}`).join('\n'));
    }
  ));

  // ── persistent shell sessions ───────────────────────────────────────────────
  regTool(server, 'shell_open', 'Open a persistent interactive shell session on a remote host (keeps working directory/env across shell_run calls)', mutating(
    { host_id: z.string() },
    ({ host_id }) => `open a persistent shell session on host ${host_id}`,
    async ({ host_id }) => {
      try { return text(`Shell session opened. Session ID: ${await shellOpen(getHost(host_id))}`); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'shell_run', 'Run a command in a previously opened persistent shell session', mutating(
    { session_id: z.string(), command: z.string(), timeout_ms: z.number().optional() },
    ({ session_id, command }) => `run \`${command}\` in shell session ${session_id}`,
    async ({ session_id, command, timeout_ms }) => {
      try {
        const r = await shellRun(session_id, command, timeout_ms);
        return noteExit(text(`${r.output}${r.timedOut ? '\n[timed out waiting for completion]' : `\nExit: ${r.exitCode}`}`), r.exitCode ?? -1);
      } catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'shell_close', 'Close a persistent shell session', readOnly(
    { session_id: z.string() },
    async ({ session_id }) => {
      try { shellClose(session_id); return text(`Shell session ${session_id} closed.`); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'list_shells', 'List open persistent shell sessions', readOnly(
    {}, async () => {
      const ss = listShells();
      if (!ss.length) return text('No open shell sessions.');
      return text(ss.map(s => `${s.id}  host=${s.hostId}  opened=${s.openedAt}  closed=${s.closed}`).join('\n'));
    }
  ));

  // ── tunnels ──────────────────────────────────────────────────────────────────
  regTool(server, 'open_tunnel', 'Open an SSH port-forward tunnel to a remote host port', mutating(
    { host_id: z.string(), remote_port: z.number().int().min(1).max(65535), local_port: z.number().int().min(0).max(65535).optional() },
    ({ host_id, remote_port }) => `open a tunnel to ${host_id}:${remote_port}`,
    async ({ host_id, remote_port, local_port }) => {
      try {
        const { close, localPort } = await openTunnel(getHost(host_id), remote_port, local_port);
        const id = registerTunnel({ hostId: host_id, remotePort: remote_port, localPort, close });
        return text(`Tunnel open: 127.0.0.1:${localPort} (on the Conduit server) → ${host_id}:${remote_port}\nTunnel ID: ${id}`);
      } catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'close_tunnel', 'Close an open SSH tunnel by ID', mutating(
    { tunnel_id: z.string() },
    ({ tunnel_id }) => `close tunnel ${tunnel_id}`,
    async ({ tunnel_id }) => {
      try { closeTunnel(tunnel_id); return text(`Tunnel ${tunnel_id} closed.`); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, 'list_tunnels', 'List all currently open SSH tunnels', readOnly(
    {}, async () => {
      const ts = listTunnels();
      if (!ts.length) return text('No active tunnels.');
      return text(ts.map(t => `${t.id}  127.0.0.1:${t.localPort} → ${t.hostId}:${t.remotePort}`).join('\n'));
    }
  ));

  // ── audit log ────────────────────────────────────────────────────────────────
  regTool(server, 'get_audit_log', 'Show recent Conduit tool-call audit log entries', readOnly(
    { lines: z.number().optional() },
    async ({ lines }) => {
      const entries = readAuditLog(lines ?? 100);
      if (!entries.length) return text('No audit log entries yet.');
      return text(entries.join('\n'));
    }
  ));

  return server;
}

// ── HTTP server ───────────────────────────────────────────────────────────────
async function handle(req, res) {
  const url = new URL(req.url, `http://localhost`);
  const parts = url.pathname.split('/').filter(Boolean);
  const json = (data, status = 200, extraHeaders = {}) => {
    res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...extraHeaders });
    res.end(JSON.stringify(data));
  };

  if (url.pathname === '/health') {
    res.writeHead(200, { 'Content-Type': 'text/plain' }).end('ok');
    return;
  }

  // No CORS headers are sent: the UI is same-origin, and other sites get nothing.
  if (parts[0] === 'api' && !originAllowed(req)) return json({ error: 'Cross-origin request refused' }, 403);

  // Browser session endpoints used by the web UI.
  if (parts[0] === 'api' && (parts[1] === 'login' || parts[1] === 'logout' || parts[1] === 'session')) {
    if (parts[1] === 'session' && req.method === 'GET') {
      // 200 when logged in, 401 otherwise. nginx uses this to guard /ttyd.
      return isAuthorized(req) ? json({ authenticated: true }) : json({ authenticated: false }, 401);
    }
    if (parts[1] === 'logout' && req.method === 'POST') {
      const token = parseCookies(req)[SESSION_COOKIE];
      if (token) sessions.delete(token);
      return json({ ok: true }, 200, { 'Set-Cookie': sessionCookie(req, '', 0) });
    }
    if (parts[1] === 'login' && req.method === 'POST') {
      // X-Real-IP is trusted only from the local nginx; anyone else could forge it.
      const peer = req.socket.remoteAddress || 'unknown';
      const local = peer === '127.0.0.1' || peer === '::1' || peer === '::ffff:127.0.0.1';
      const ip = (local && req.headers['x-real-ip']) || peer;
      if (!loginAllowed(ip)) return json({ error: 'Too many attempts. Wait a minute.' }, 429);
      const raw = await readBody(req, 4096);
      let given = '';
      try { given = JSON.parse(raw).secret || ''; } catch { /* handled below */ }
      if (!secretsMatch(given, DASHBOARD_SECRET)) return json({ error: 'Wrong key' }, 401);
      const now = Date.now();
      for (const [t, exp] of sessions) if (exp < now) sessions.delete(t);
      const token = crypto.randomBytes(32).toString('hex');
      sessions.set(token, now + SESSION_TTL_MS);
      return json({ ok: true }, 200, {
        'Set-Cookie': sessionCookie(req, token, Math.floor(SESSION_TTL_MS / 1000)),
      });
    }
    res.writeHead(405).end();
    return;
  }

  // Dashboard approvals. Dashboard credentials only: never the MCP secret.
  if (parts[0] === 'api' && parts[1] === 'approvals') {
    if (!isAuthorized(req)) return json({ error: 'Unauthorized' }, 401);
    if (req.method === 'GET' && !parts[2]) return json({ enabled: DASHBOARD_APPROVAL, requests: listApprovals() });
    if (req.method === 'POST' && parts[2]) {
      try {
        const { approve } = JSON.parse(await readBody(req, 4096));
        decideApproval(parts[2], approve === true);
        auditLog({ tool: 'dashboard_approval', id: parts[2], approved: approve === true, ok: true });
        return json({ ok: true });
      } catch (e) { return json({ error: e.message }, e.status || 400); }
    }
    res.writeHead(404).end();
    return;
  }

  // REST: /api/hosts holds SSH credentials, so it needs dashboard credentials.
  if (parts[0] === 'api' && parts[1] === 'hosts') {
    if (!isAuthorized(req)) return json({ error: 'Unauthorized' }, 401);
    const id = parts[2];
    try {
      // The dashboard never needs the raw secret back once it's stored —
      // only whether one is set, so it can render "configured" / "not set".
      // keyPath is a filesystem location, not the key material, so it's left
      // intact for the UI to show and for the frontend's `ssh -i` builder.
      const redactHost = (h) => {
        const { password, ...rest } = h;
        return { ...rest, hasPassword: Boolean(h.password) };
      };
      const redactAll = (hosts) => hosts.map(redactHost);

      // GET /api/hosts/<id>/password — reveals a saved password so the
      // dashboard can type it into the SSH prompt on "Open terminal".
      // Hardening: dashboard secret required (checked above); never cached;
      // only for password hosts (not key-based ones); every reveal is written
      // to the audit log with the host id, never the password itself.
      if (req.method === 'GET' && id && parts[3] === 'password') {
        const host = loadHosts().find(h => h.id === id);
        if (!host) return json({ error: 'Host not found' }, 404);
        if (host.keyPath || !host.password) return json({ password: null });
        auditLog({ tool: 'dashboard_reveal_password', host: host.id, label: host.label, ok: true });
        res.setHeader('Cache-Control', 'no-store');
        return json({ password: host.password });
      }

      // GET /api/hosts/<id>/ping — plain TCP connect check, no credentials
      // used. Lets the dashboard show a reachable/unreachable dot without
      // spending an SSH handshake (and its auth attempt/lockout risk) just
      // to render a status indicator.
      if (req.method === 'GET' && id && parts[3] === 'ping') {
        const host = loadHosts().find(h => h.id === id);
        if (!host) return json({ error: 'Host not found' }, 404);
        return json(await pingHost(host.host, host.port));
      }

      if (req.method === 'GET' && !id)   return json({ hosts: redactAll(loadHosts()) });
      if (req.method === 'POST' && !id)  return json({ hosts: redactAll(addHost(JSON.parse(await readBody(req, MAX_API_BODY)))) });
      if (req.method === 'PUT' && id)    return json({ hosts: redactAll(updateHost(id, JSON.parse(await readBody(req, MAX_API_BODY)))) });
      if (req.method === 'DELETE' && id) return json({ hosts: redactAll(deleteHost(id)) });
      res.writeHead(404).end();
    } catch (e) {
      json({ error: e.message }, e.status || 400);
    }
    return;
  }

  // MCP: /mcp/<secret>
  if (parts[0] === 'mcp' && secretsMatch(parts[1], SECRET)) {
    const raw = await readBody(req, MAX_MCP_BODY);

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
}

const httpServer = http.createServer((req, res) => {
  handle(req, res).catch((e) => {
    console.error('[conduit-mcp] request failed:', e.message);
    if (!res.headersSent) res.writeHead(e.status || 500, { 'Content-Type': 'application/json', Connection: 'close' });
    res.end(JSON.stringify({ error: e.status ? e.message : 'Internal error' }));
  });
});

httpServer.listen(PORT, '0.0.0.0', () => {
  console.log(`[conduit-mcp] listening on :${PORT}`);
  console.log(`[conduit-mcp] MCP endpoint: /mcp/<secret>`);
  console.log(`[conduit-mcp] REST: /api/hosts`);
  console.log(`[conduit-mcp] approval: ${AUTO_APPROVE ? 'OFF (CONDUIT_AUTO_APPROVE)' : DASHBOARD_APPROVAL ? 'human, in the web UI' : 'confirm:true'}`);
});
