import http from 'node:http';
import crypto from 'node:crypto';
import { McpServer, createMcpHandler } from '@modelcontextprotocol/server';
import { toNodeHandler } from '@modelcontextprotocol/node';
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
import { gitStatus, gitDiff, gitLog, gitAdd, gitCommit, gitBranch, gitPull, gitPush } from './git.js';
import { serviceStatus, serviceAction, serviceList } from './services.js';
import { k8sGet, k8sDescribe, k8sLogs, k8sRolloutRestart } from './k8s.js';
import { startBackgroundJob, jobStatus, jobOutput, stopJob, listJobs } from './jobs.js';
import { shellOpen, shellRun, shellClose, listShells, shellAtPrompt, shellSend, shellRead } from './shell.js';
import { audited, readAuditLog, auditLog, noteExit } from './audit.js';
import { mutating, readOnly, gate, listApprovals, decideApproval, approvalMode } from './approval.js';
import { shQuote, operand, signalName, clampInt } from './util.js';
import { pingHost } from './ping.js';
import { isReadOnly, isReadOnlyScript } from './classify.js';
import { listTerminals, readTerminal, sendTerminal, setActiveTab, terminalAccess, KEYS } from './terminal.js';
import { handleAuth, currentUser, announceSetup } from './auth-routes.js';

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

// The REST API manages host credentials, so every call needs either a logged-in
// web session (accounts live in SQLite, see auth.js) or, for scripts and auth
// proxies, DASHBOARD_SECRET in a header:
//   Authorization: Bearer <secret>   or   X-Conduit-Secret: <secret>
// It is deliberately a different secret from MCP_SECRET.
function isAuthorized(req) {
  if (currentUser(req)) return true;
  const header = req.headers['authorization'] || '';
  const bearer = header.startsWith('Bearer ') ? header.slice(7) : '';
  return secretsMatch(bearer, DASHBOARD_SECRET) || secretsMatch(req.headers['x-conduit-secret'] || '', DASHBOARD_SECRET);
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
                'name', 'action', 'branch', 'remote', 'signal', 'from', 'to', 'tab', 'key'];
  const out = {};
  for (const k of keys) if (args && args[k] !== undefined) out[k] = args[k];
  // What was executed is the point of an audit trail. Turn off with
  // CONDUIT_AUDIT_COMMANDS=false if commands may carry secrets.
  if (process.env.CONDUIT_AUDIT_COMMANDS !== 'false') {
    for (const k of ['command', 'script', 'text']) {
      if (args?.[k] !== undefined) out[k] = String(args[k]).slice(0, 2000);
    }
  }
  return out;
}

// Registers a tool with audit logging always on, and — for mutating tools —
// the confirm-before-acting gate from approval.js. `def` is the output of
// approval.js's `readOnly(schema, handler)` or `mutating(schema, describe, handler)`.
function regTool(server, ctx, name, description, def) {
  server.registerTool(name, { description, inputSchema: def.schema, annotations: def.annotations },
    audited(name, summarize, (args, tool, mcp) => def.handler(args, tool, callContext(ctx, mcp))));
}

// What the approval gate needs to know about one call.
const callContext = (ctx, mcp) => ({ name: ctx.name, mcp, get gone() { return ctx.gone; } });

// Approval messages name the host; its id means nothing to the person deciding.
function nameHosts(message) {
  try { return loadHosts().reduce((m, h) => m.replaceAll(h.id, h.label || h.host), message); }
  catch { return message; }
}

// ── MCP server ────────────────────────────────────────────────────────────────
// Stateless HTTP/SSE: a fresh McpServer + transport per request, so any number
// of agents can connect without session bookkeeping. The secret lives in the
// endpoint path, not in the transport.
const INSTRUCTIONS = `Conduit gives you a shell and file access on the operator's SSH hosts (list_servers for ids).
Commands that only read run immediately. Anything that changes state waits for the operator to approve it, in a
prompt in the chat or in the Conduit web UI; if a call returns APPROVAL REQUIRED, tell the operator and then repeat the identical call.
For auto-run, keep to plain read commands: no redirects to files, no $() or variables, no sudo, no xargs or awk.
The terminal tools read and type into the tabs the operator has open in the web UI.`;

function makeServer(ctx) {
  const server = new McpServer({ name: 'conduit', version: '1.3.0' }, { instructions: INSTRUCTIONS });

  // ── inventory / info (read-only) ──────────────────────────────────────────
  regTool(server, ctx, 'list_servers', 'List all SSH hosts in the Conduit inventory', readOnly(
    {}, async () => {
      const hosts = loadHosts();
      if (!hosts.length) return text('No hosts configured. Add hosts via the Conduit web UI.');
      const rows = hosts.map(h => `${h.id}  ${String(h.label ?? '').padEnd(20)}  ${h.user}@${h.host}:${h.port}`);
      return text(['ID                                    Label                 Address', ...rows].join('\n'));
    }
  ));

  regTool(server, ctx, 'get_server_info', 'Get OS, uptime, CPU count, memory, and disk usage for a host', readOnly(
    { host_id: z.string() },
    async ({ host_id }) => {
      try {
        const r = await sshExec(getHost(host_id), 'uname -a; uptime; nproc; free -h; df -h /');
        return execText(r);
      } catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'list_processes', 'List top processes by CPU on a remote host', readOnly(
    { host_id: z.string() },
    async ({ host_id }) => {
      try {
        const r = await sshExec(getHost(host_id), 'ps aux --sort=-%cpu | head -21');
        return execText(r);
      } catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'get_logs', 'Get logs from a systemd service or a log file path', readOnly(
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

  regTool(server, ctx, 'check_port', 'Check if a port is open/listening on a remote host', readOnly(
    { host_id: z.string(), port: z.number().int().min(1).max(65535) },
    async ({ host_id, port }) => {
      try {
        const r = await sshExec(getHost(host_id), `ss -tlnp | grep :${port} || echo "Port ${port}: not listening"`);
        return execText(r);
      } catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'open_terminal', 'Get the URL to open a terminal session in the Conduit web UI', readOnly(
    { host_id: z.string() },
    async ({ host_id }) => {
      const host = getHost(host_id);
      const ui = process.env.CONDUIT_UI_URL || 'http://localhost:3000';
      return text(`Open the Conduit terminal at: ${ui}\nHost: ${host.label} (${host.user}@${host.host}:${host.port})`);
    }
  ));

  // ── raw command execution (mutating — can do anything) ───────────────────
  regTool(server, ctx, 'run_command', 'Run a shell command on a remote host via SSH. Read-only commands run at once; others need approval', mutating(
    { host_id: z.string(), command: z.string(), timeout_ms: z.number().optional() },
    ({ host_id, command }) => `run \`${command}\` on host ${host_id}`,
    async ({ host_id, command, timeout_ms }) => {
      try { return execText(await sshExec(getHost(host_id), command, timeout_ms)); }
      catch (e) { return err(e.message); }
    },
    ({ command }) => isReadOnly(command)
  ));

  regTool(server, ctx, 'run_script', 'Run a multi-line shell script on a remote host', mutating(
    { host_id: z.string(), script: z.string(), timeout_ms: z.number().optional() },
    ({ host_id }) => `run a multi-line script on host ${host_id}`,
    async ({ host_id, script, timeout_ms }) => {
      try { return execText(await sshScript(getHost(host_id), script, timeout_ms)); }
      catch (e) { return err(e.message); }
    },
    ({ script }) => isReadOnlyScript(script)
  ));

  regTool(server, ctx, 'kill_process', 'Send a signal to a process on a remote host', mutating(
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
  regTool(server, ctx, 'read_file', 'Read the contents of a remote file', readOnly(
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

  regTool(server, ctx, 'read_file_range', 'Read a line range from a remote file, so large files can be read in pieces', readOnly(
    { host_id: z.string(), path: z.string(), start_line: z.number().optional(), end_line: z.number().optional() },
    async ({ host_id, path, start_line, end_line }) => {
      try {
        const r = await readFileRange(getHost(host_id), path, start_line, end_line);
        return text(`[lines ${r.startLine}-${r.endLine} of ${r.totalLines}]\n${r.text}`);
      } catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'list_directory', 'List files and directories at a remote path', readOnly(
    { host_id: z.string(), path: z.string() },
    async ({ host_id, path }) => {
      try {
        const entries = await sftpList(getHost(host_id), path);
        const rows = entries.map(f => `${f.permissions}  ${String(f.size).padStart(10)}  ${f.mtime.slice(0,10)}  ${f.name}`);
        return text(rows.join('\n') || '(empty directory)');
      } catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'download_file', 'Download a remote file as base64', readOnly(
    { host_id: z.string(), remote_path: z.string() },
    async ({ host_id, remote_path }) => {
      try {
        const buf = await sftpRead(getHost(host_id), remote_path);
        return text(buf.toString('base64'));
      } catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'path_exists', 'Check whether a file or directory exists on a remote host', readOnly(
    { host_id: z.string(), path: z.string() },
    async ({ host_id, path }) => {
      try { return text(await pathExists(getHost(host_id), path) ? 'exists' : 'does not exist'); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'grep_files', 'Search file contents for a pattern on a remote host (grep)', readOnly(
    { host_id: z.string(), pattern: z.string(), path: z.string(), recursive: z.boolean().optional(),
      ignore_case: z.boolean().optional(), max_results: z.number().optional() },
    async ({ host_id, pattern, path, recursive, ignore_case, max_results }) => {
      try {
        const r = await grepFiles(getHost(host_id), pattern, path, { recursive, ignoreCase: ignore_case, maxResults: max_results });
        return execText(r);
      } catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'find_files', 'Search for files by name pattern on a remote host (find -iname)', readOnly(
    { host_id: z.string(), path: z.string(), name_pattern: z.string(), max_results: z.number().optional() },
    async ({ host_id, path, name_pattern, max_results }) => {
      try {
        const r = await findFiles(getHost(host_id), path, name_pattern, { maxResults: max_results });
        return execText(r);
      } catch (e) { return err(e.message); }
    }
  ));

  // ── files (mutating) ──────────────────────────────────────────────────────
  regTool(server, ctx, 'write_file', 'Write content to a remote file (overwrites)', mutating(
    { host_id: z.string(), path: z.string(), content: z.string() },
    ({ host_id, path }) => `overwrite ${path} on host ${host_id}`,
    async ({ host_id, path, content }) => {
      try { await sftpWrite(getHost(host_id), path, content); return text(`Written: ${path}`); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'edit_file', 'Find-and-replace a piece of text in a remote file (fails if the text is missing, or ambiguous unless replace_all)', mutating(
    { host_id: z.string(), path: z.string(), find: z.string(), replace: z.string(), replace_all: z.boolean().optional() },
    ({ host_id, path }) => `edit ${path} on host ${host_id}`,
    async ({ host_id, path, find, replace, replace_all }) => {
      try {
        const r = await editFile(getHost(host_id), path, find, replace, replace_all);
        return text(`Edited ${path} (${r.replacements} replacement${r.replacements === 1 ? '' : 's'})`);
      } catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'append_file', 'Append content to the end of a remote file', mutating(
    { host_id: z.string(), path: z.string(), content: z.string() },
    ({ host_id, path }) => `append to ${path} on host ${host_id}`,
    async ({ host_id, path, content }) => {
      try { await appendFile(getHost(host_id), path, content); return text(`Appended to: ${path}`); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'patch_file', 'Apply a unified diff to files under a remote directory (via `patch`)', mutating(
    { host_id: z.string(), cwd: z.string(), patch: z.string(), strip: z.number().optional() },
    ({ host_id, cwd }) => `apply a patch under ${cwd} on host ${host_id}`,
    async ({ host_id, cwd, patch, strip }) => {
      try { return execText(await patchFile(getHost(host_id), cwd, patch, strip)); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'delete_file', 'Delete a file on a remote host', mutating(
    { host_id: z.string(), path: z.string() },
    ({ host_id, path }) => `delete ${path} on host ${host_id}`,
    async ({ host_id, path }) => {
      try { await sftpDelete(getHost(host_id), path); return text(`Deleted: ${path}`); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'upload_file', 'Upload base64-encoded content to a remote path', mutating(
    { host_id: z.string(), remote_path: z.string(), content_base64: z.string() },
    ({ host_id, remote_path }) => `upload a file to ${remote_path} on host ${host_id}`,
    async ({ host_id, remote_path, content_base64 }) => {
      try {
        await sftpWrite(getHost(host_id), remote_path, Buffer.from(content_base64, 'base64'));
        return text(`Uploaded to: ${remote_path}`);
      } catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'make_directory', 'Create a directory on a remote host (mkdir -p by default)', mutating(
    { host_id: z.string(), path: z.string(), recursive: z.boolean().optional() },
    ({ host_id, path }) => `create directory ${path} on host ${host_id}`,
    async ({ host_id, path, recursive }) => {
      try { return execText(await makeDirectory(getHost(host_id), path, recursive ?? true)); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'move_path', 'Move or rename a file/directory on a remote host', mutating(
    { host_id: z.string(), from: z.string(), to: z.string() },
    ({ host_id, from, to }) => `move ${from} → ${to} on host ${host_id}`,
    async ({ host_id, from, to }) => {
      try { return execText(await movePath(getHost(host_id), from, to)); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'copy_path', 'Copy a file/directory on a remote host', mutating(
    { host_id: z.string(), from: z.string(), to: z.string(), recursive: z.boolean().optional() },
    ({ host_id, from, to }) => `copy ${from} → ${to} on host ${host_id}`,
    async ({ host_id, from, to, recursive }) => {
      try { return execText(await copyPath(getHost(host_id), from, to, recursive ?? true)); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'remove_path', 'Delete a file or directory on a remote host (rm -rf when recursive)', mutating(
    { host_id: z.string(), path: z.string(), recursive: z.boolean().optional() },
    ({ host_id, path, recursive }) => `${recursive ? 'recursively delete' : 'delete'} ${path} on host ${host_id}`,
    async ({ host_id, path, recursive }) => {
      try { return execText(await removePath(getHost(host_id), path, recursive ?? false)); }
      catch (e) { return err(e.message); }
    }
  ));

  // ── git (read-only) ────────────────────────────────────────────────────────
  regTool(server, ctx, 'git_status', 'Show git status (porcelain) for a remote working tree', readOnly(
    { host_id: z.string(), cwd: z.string() },
    async ({ host_id, cwd }) => {
      try { return execText(await gitStatus(getHost(host_id), cwd)); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'git_diff', 'Show git diff for a remote working tree (optionally staged, optionally scoped to one path)', readOnly(
    { host_id: z.string(), cwd: z.string(), staged: z.boolean().optional(), path: z.string().optional() },
    async ({ host_id, cwd, staged, path }) => {
      try { return execText(await gitDiff(getHost(host_id), cwd, { staged, path })); }
      catch (e) { return err(e.message); }
    }
  ));

  // git_branch covers both a harmless listing and state-changing actions
  // (create/checkout/delete) in one tool; only the latter require confirm.
  server.registerTool('git_branch', {
    description: 'List, create, checkout, or delete a branch in a remote working tree',
    inputSchema: { host_id: z.string(), cwd: z.string(), action: z.enum(['list', 'create', 'checkout', 'delete']),
      name: z.string().optional(), confirm: z.boolean().optional() },
    annotations: { readOnlyHint: false, destructiveHint: true, openWorldHint: true },
  },
    audited('git_branch', summarize, async (args, _tool, mcp) => {
      const { host_id, cwd, action, name } = args;
      const held = action !== 'list' && await gate('git_branch', args, `${action} branch ${name ?? ''} in ${cwd} on host ${host_id}`, callContext(ctx, mcp));
      if (held) return held;
      try { return execText(await gitBranch(getHost(host_id), cwd, action, name)); }
      catch (e) { return err(e.message); }
    })
  );

  // ── git (mutating) ─────────────────────────────────────────────────────────
  regTool(server, ctx, 'git_add', 'Stage files (or all changes) in a remote git working tree', mutating(
    { host_id: z.string(), cwd: z.string(), paths: z.array(z.string()).optional() },
    ({ host_id, cwd, paths }) => `stage ${paths?.length ? paths.join(', ') : 'all changes'} in ${cwd} on host ${host_id}`,
    async ({ host_id, cwd, paths }) => {
      try { return execText(await gitAdd(getHost(host_id), cwd, paths)); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'git_commit', 'Commit staged changes in a remote git working tree', mutating(
    { host_id: z.string(), cwd: z.string(), message: z.string(), allow_empty: z.boolean().optional() },
    ({ host_id, cwd }) => `commit staged changes in ${cwd} on host ${host_id}`,
    async ({ host_id, cwd, message, allow_empty }) => {
      try { return execText(await gitCommit(getHost(host_id), cwd, message, { allowEmpty: allow_empty })); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'git_pull', 'Pull from a remote in a remote git working tree', mutating(
    { host_id: z.string(), cwd: z.string(), remote: z.string().optional(), branch: z.string().optional() },
    ({ host_id, cwd, remote = 'origin', branch }) => `pull ${remote}${branch ? '/' + branch : ''} into ${cwd} on host ${host_id}`,
    async ({ host_id, cwd, remote, branch }) => {
      try { return execText(await gitPull(getHost(host_id), cwd, remote, branch)); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'git_push', 'Push to a remote from a remote git working tree', mutating(
    { host_id: z.string(), cwd: z.string(), remote: z.string().optional(), branch: z.string().optional(), set_upstream: z.boolean().optional() },
    ({ host_id, cwd, remote = 'origin', branch }) => `push ${cwd} to ${remote}${branch ? '/' + branch : ''} on host ${host_id}`,
    async ({ host_id, cwd, remote, branch, set_upstream }) => {
      try { return execText(await gitPush(getHost(host_id), cwd, remote, branch, set_upstream)); }
      catch (e) { return err(e.message); }
    }
  ));

  // ── services (systemd) ──────────────────────────────────────────────────────
  regTool(server, ctx, 'service_status', 'Show systemd status for a service on a remote host', readOnly(
    { host_id: z.string(), service: z.string() },
    async ({ host_id, service }) => {
      try { return execText(await serviceStatus(getHost(host_id), service)); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'service_action', 'Start, stop, restart, reload, enable, or disable a systemd service', mutating(
    { host_id: z.string(), service: z.string(), action: z.enum(['start', 'stop', 'restart', 'reload', 'enable', 'disable']) },
    ({ host_id, service, action }) => `${action} service ${service} on host ${host_id}`,
    async ({ host_id, service, action }) => {
      try { return execText(await serviceAction(getHost(host_id), service, action)); }
      catch (e) { return err(e.message); }
    }
  ));

  // ── docker ───────────────────────────────────────────────────────────────
  regTool(server, ctx, 'docker_ps', 'List running Docker containers on a remote host', readOnly(
    { host_id: z.string() },
    async ({ host_id }) => {
      try { return execText(await dockerPs(getHost(host_id))); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'docker_logs', 'Get recent logs from a Docker container', readOnly(
    { host_id: z.string(), container: z.string(), lines: z.number().optional() },
    async ({ host_id, container, lines }) => {
      try { return execText(await dockerLogs(getHost(host_id), container, lines)); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'docker_exec', 'Run a command inside a Docker container on a remote host', mutating(
    { host_id: z.string(), container: z.string(), command: z.string() },
    ({ host_id, container, command }) => `run \`${command}\` inside container ${container} on host ${host_id}`,
    async ({ host_id, container, command }) => {
      try { return execText(await dockerExec(getHost(host_id), container, command)); }
      catch (e) { return err(e.message); }
    },
    ({ command }) => isReadOnly(command)
  ));

  regTool(server, ctx, 'docker_restart', 'Restart a Docker container on a remote host', mutating(
    { host_id: z.string(), container: z.string() },
    ({ host_id, container }) => `restart container ${container} on host ${host_id}`,
    async ({ host_id, container }) => {
      try { return execText(await dockerRestart(getHost(host_id), container)); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'docker_compose', 'Run a docker compose action (up -d / down / pull / ps / logs) on a remote host', mutating(
    { host_id: z.string(), path: z.string(), action: z.string() },
    ({ host_id, path, action }) => `run \`docker compose ${action}\` in ${path} on host ${host_id}`,
    async ({ host_id, path, action }) => {
      try { return execText(await dockerCompose(getHost(host_id), path, action)); }
      catch (e) { return err(e.message); }
    },
    ({ action }) => /^(ps|logs)( --?[a-z-]+(=\w+)?| \d+)*$/.test(action.trim())
  ));

  // ── kubernetes ──────────────────────────────────────────────────────────────
  regTool(server, ctx, 'k8s_get', 'kubectl get <resource> on a remote host (cluster access via the SSH host)', readOnly(
    { host_id: z.string(), resource: z.string(), namespace: z.string().optional(), name: z.string().optional() },
    async ({ host_id, resource, namespace, name }) => {
      try { return execText(await k8sGet(getHost(host_id), resource, { namespace, name })); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'k8s_describe', 'kubectl describe <resource> <name> on a remote host', readOnly(
    { host_id: z.string(), resource: z.string(), name: z.string(), namespace: z.string().optional() },
    async ({ host_id, resource, name, namespace }) => {
      try { return execText(await k8sDescribe(getHost(host_id), resource, name, { namespace })); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'k8s_logs', 'kubectl logs for a pod on a remote host', readOnly(
    { host_id: z.string(), pod: z.string(), namespace: z.string().optional(), container: z.string().optional(),
      lines: z.number().optional(), previous: z.boolean().optional() },
    async ({ host_id, pod, namespace, container, lines, previous }) => {
      try { return execText(await k8sLogs(getHost(host_id), pod, { namespace, container, lines, previous })); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'k8s_rollout_restart', 'kubectl rollout restart <resource>/<name> on a remote host', mutating(
    { host_id: z.string(), resource: z.string(), name: z.string(), namespace: z.string().optional() },
    ({ host_id, resource, name, namespace }) => `rollout restart ${resource}/${name}${namespace ? ' in namespace ' + namespace : ''} on host ${host_id}`,
    async ({ host_id, resource, name, namespace }) => {
      try { return execText(await k8sRolloutRestart(getHost(host_id), resource, name, { namespace })); }
      catch (e) { return err(e.message); }
    }
  ));

  // ── background jobs ──────────────────────────────────────────────────────────
  regTool(server, ctx, 'start_background_job', 'Start a long-running command on a remote host and return immediately; check back with job_status/job_output', mutating(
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

  regTool(server, ctx, 'job_status', 'Check whether a background job is still running', readOnly(
    { host_id: z.string(), job_id: z.string() },
    async ({ host_id, job_id }) => {
      try {
        const s = await jobStatus(getHost(host_id), job_id);
        return text(`Job ${s.id}: ${s.state} (pid ${s.pid}, started ${s.startedAt})`);
      } catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'job_output', 'Tail the output log of a background job', readOnly(
    { host_id: z.string(), job_id: z.string(), lines: z.number().optional() },
    async ({ host_id, job_id, lines }) => {
      try { return execText(await jobOutput(getHost(host_id), job_id, lines)); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'stop_job', 'Send a signal to stop a background job', mutating(
    { host_id: z.string(), job_id: z.string(), signal: z.string().optional() },
    ({ job_id, signal = 'TERM' }) => `send SIG${signal} to job ${job_id}`,
    async ({ host_id, job_id, signal }) => {
      try { return execText(await stopJob(getHost(host_id), job_id, signal)); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'list_jobs', 'List background jobs this server knows about', readOnly(
    {}, async () => {
      const js = listJobs();
      if (!js.length) return text('No background jobs.');
      return text(js.map(j => `${j.id}  pid=${j.pid}  host=${j.hostId}  ${j.command}`).join('\n'));
    }
  ));

  // ── persistent shell sessions ───────────────────────────────────────────────
  regTool(server, ctx, 'shell_open', 'Open a persistent interactive shell session on a remote host (keeps working directory/env across shell_run calls)', readOnly(
    { host_id: z.string() },
    async ({ host_id }) => {
      try { return text(`Shell session opened. Session ID: ${await shellOpen(getHost(host_id))}`); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'shell_run', 'Run a command in a previously opened persistent shell session', mutating(
    { session_id: z.string(), command: z.string(), timeout_ms: z.number().optional() },
    ({ session_id, command }) => `run \`${command}\` in shell session ${session_id}`,
    async ({ session_id, command, timeout_ms }) => {
      try {
        const r = await shellRun(session_id, command, timeout_ms);
        return noteExit(text(`${r.output}${r.timedOut ? '\n[timed out waiting for completion; use shell_read, or shell_send to answer a prompt or interrupt]' : `\nExit: ${r.exitCode}`}`), r.exitCode ?? -1);
      } catch (e) { return err(e.message); }
    },
    ({ session_id, command }) => shellAtPrompt(session_id) && isReadOnly(command)
  ));

  regTool(server, ctx, 'shell_read', 'Read the latest output of a persistent shell session', readOnly(
    { session_id: z.string(), lines: z.number().int().min(1).max(2000).optional() },
    async ({ session_id, lines }) => {
      try { return text(shellRead(session_id, lines) || '(no output)'); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'shell_send', 'Type into a persistent shell session: answer a prompt, drive an interactive program, or send a key such as C-c', mutating(
    { session_id: z.string(), text: z.string().optional(), enter: z.boolean().optional(), key: z.enum(Object.keys(KEYS)).optional() },
    ({ session_id, text: t, key }) => `type ${JSON.stringify(t ?? '')}${key ? ` then ${key}` : ''} into shell session ${session_id}`,
    async ({ session_id, text: t = '', enter, key }) => {
      try {
        shellSend(session_id, t + (enter ? '\r' : '') + (key ? KEYS[key] : ''));
        await new Promise(r => setTimeout(r, 400));
        return text(shellRead(session_id, 40));
      } catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'shell_close', 'Close a persistent shell session', readOnly(
    { session_id: z.string() },
    async ({ session_id }) => {
      try { shellClose(session_id); return text(`Shell session ${session_id} closed.`); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'list_shells', 'List open persistent shell sessions', readOnly(
    {}, async () => {
      const ss = listShells();
      if (!ss.length) return text('No open shell sessions.');
      return text(ss.map(s => `${s.id}  host=${s.hostId}  opened=${s.openedAt}  closed=${s.closed}`).join('\n'));
    }
  ));

  // ── tunnels ──────────────────────────────────────────────────────────────────
  regTool(server, ctx, 'open_tunnel', 'Open an SSH port-forward tunnel to a remote host port', mutating(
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

  regTool(server, ctx, 'close_tunnel', 'Close an open SSH tunnel by ID', mutating(
    { tunnel_id: z.string() },
    ({ tunnel_id }) => `close tunnel ${tunnel_id}`,
    async ({ tunnel_id }) => {
      try { closeTunnel(tunnel_id); return text(`Tunnel ${tunnel_id} closed.`); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'list_tunnels', 'List all currently open SSH tunnels', readOnly(
    {}, async () => {
      const ts = listTunnels();
      if (!ts.length) return text('No active tunnels.');
      return text(ts.map(t => `${t.id}  127.0.0.1:${t.localPort} → ${t.hostId}:${t.remotePort}`).join('\n'));
    }
  ));

  regTool(server, ctx, 'git_log', 'Recent commits of a remote working tree', readOnly(
    { host_id: z.string(), cwd: z.string(), limit: z.number().int().min(1).max(500).optional() },
    async ({ host_id, cwd, limit }) => {
      try { return execText(await gitLog(getHost(host_id), cwd, limit)); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'list_services', 'List systemd services on a remote host (running by default)', readOnly(
    { host_id: z.string(), state: z.enum(['running', 'failed', 'all']).optional() },
    async ({ host_id, state = 'running' }) => {
      try { return execText(await serviceList(getHost(host_id), state)); }
      catch (e) { return err(e.message); }
    }
  ));

  // ── web UI terminal tabs ─────────────────────────────────────────────────────
  regTool(server, ctx, 'list_terminal_tabs', 'List the terminal tabs of the Conduit web UI and which one is active', readOnly(
    {}, async () => {
      try { return text(await listTerminals()); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'read_terminal_tab', 'Read what is on screen (and recent scrollback) in a web UI terminal tab. Defaults to the active tab', readOnly(
    { tab: z.number().int().min(1).optional(), lines: z.number().int().min(1).max(5000).optional() },
    async ({ tab, lines }) => {
      try { return text(await readTerminal(tab, lines)); }
      catch (e) { return err(e.message); }
    }
  ));

  regTool(server, ctx, 'send_terminal_tab', 'Type into a web UI terminal tab, where the operator can watch it happen. Set enter to run the line', mutating(
    { tab: z.number().int().min(1), text: z.string().optional(), enter: z.boolean().optional(), key: z.enum(Object.keys(KEYS)).optional() },
    ({ tab, text: t, enter, key }) => `type ${JSON.stringify(t ?? '')}${enter ? ' and press Enter' : ''}${key ? ` then ${key}` : ''} in terminal tab ${tab}`,
    async ({ tab, text: t, enter, key }) => {
      try { return text(await sendTerminal(tab, { text: t, enter, key })); }
      catch (e) { return err(e.message); }
    }
  ));

  // ── audit log ────────────────────────────────────────────────────────────────
  regTool(server, ctx, 'get_audit_log', 'Show recent Conduit tool-call audit log entries', readOnly(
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

  // nginx asks this before letting anyone near /ttyd.
  if (parts[0] === 'api' && parts[1] === 'session' && req.method === 'GET') {
    return isAuthorized(req) ? json({ authenticated: true }) : json({ authenticated: false }, 401);
  }
  if (parts[0] === 'api' && await handleAuth(req, res, parts, { json, readBody })) return;

  // Dashboard approvals. Dashboard credentials only: never the MCP secret.
  if (parts[0] === 'api' && parts[1] === 'approvals') {
    if (!isAuthorized(req)) return json({ error: 'Unauthorized' }, 401);
    if (req.method === 'GET' && !parts[2]) return json({ enabled: ['dashboard', 'chat'].includes(approvalMode()), requests: listApprovals() });
    if (req.method === 'POST' && parts[2]) {
      // A person decides. The API key is not enough: an agent that can read the
      // container's environment would otherwise approve its own requests.
      const user = currentUser(req);
      if (!user) return json({ error: 'Sign in to approve or deny' }, 401);
      try {
        const { approve } = JSON.parse(await readBody(req, 4096));
        decideApproval(parts[2], approve === true);
        auditLog({ tool: 'dashboard_approval', id: parts[2], approved: approve === true, by: user.username, ok: true });
        return json({ ok: true });
      } catch (e) { return json({ error: e.message }, e.status || 400); }
    }
    res.writeHead(404).end();
    return;
  }

  if (parts[0] === 'api' && parts[1] === 'activity' && req.method === 'GET') {
    if (!currentUser(req)) return json({ error: 'Unauthorized' }, 401);
    const entries = readAuditLog(100).flatMap((l) => { try { return [JSON.parse(l)]; } catch { return []; } });
    return json({ entries: entries.reverse() });
  }

  // The UI says which tab is in front, so agents can ask for "the active tab".
  if (parts[0] === 'api' && parts[1] === 'active-tab' && req.method === 'POST') {
    if (!isAuthorized(req)) return json({ error: 'Unauthorized' }, 401);
    try {
      setActiveTab(JSON.parse(await readBody(req, 4096)));
      return json({ ok: true });
    } catch (e) { return json({ error: e.message }, e.status || 400); }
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

    // Serves 2026-07-28 and older clients, statelessly in both cases.
    const ctx = { gone: false, name: nameHosts };
    res.on('close', () => { ctx.gone = true; });
    const onerror = (e) => console.error('[conduit-mcp] MCP request failed:', e.message);
    try {
      await toNodeHandler(createMcpHandler(() => makeServer(ctx), { onerror }), { onerror })(req, res, parsedBody);
    } catch (e) {
      onerror(e);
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
  announceSetup();
  console.log(`[conduit-mcp] approval mode: ${approvalMode()}`);
});
