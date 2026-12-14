import { z } from 'zod';
import { inputRequired } from '@modelcontextprotocol/server';
import { createHash, randomUUID } from 'node:crypto';
import { getSetting, setSetting } from './auth.js';
import { auditLog } from './audit.js';
import { severity } from './severity.js';

// Calls that only read run at once (see classify.js). Everything else follows
// one of these policies:
//   dashboard  (default) a person approves each exact call in the web UI.
//   chat       a person answers a prompt shown by the MCP client (elicitation,
//              protocol 2026-07-28). Clients that cannot show one fall back to
//              dashboard. The client is trusted to relay a person's answer.
//   confirm    the caller passes confirm:true. A speed bump, not an approval:
//              the agent can send it itself.
//   off        no gate at all.
// Set on the Settings page. CONDUIT_APPROVAL or CONDUIT_AUTO_APPROVE=true in the
// environment override it and lock the setting.
export const APPROVAL_MODES = ['dashboard', 'chat', 'confirm', 'off'];
const fromEnv = process.env.CONDUIT_AUTO_APPROVE === 'true' ? 'off'
  : APPROVAL_MODES.includes(process.env.CONDUIT_APPROVAL) ? process.env.CONDUIT_APPROVAL : null;

export const approvalLocked = () => fromEnv !== null;
export const approvalMode = () => {
  const saved = getSetting('approval_mode');
  return fromEnv ?? (APPROVAL_MODES.includes(saved) ? saved : 'dashboard');
};
export function setApprovalMode(mode) {
  if (approvalLocked()) throw new Error('Approval mode is fixed by an environment variable');
  if (!APPROVAL_MODES.includes(mode)) throw new Error('Unknown approval mode');
  setSetting('approval_mode', mode);
  requests.clear(); // nothing approved under the old mode carries over
  asks.clear();
}

const TTL_MS = 10 * 60 * 1000;
// How long a call is held open for the operator before the agent is told to
// retry. Kept under the usual 60 s MCP client timeout.
const waitSetting = Number(process.env.CONDUIT_APPROVAL_WAIT_SECONDS ?? 45);
const WAIT_MS = 1000 * (Number.isFinite(waitSetting) ? Math.max(0, Math.min(600, waitSetting)) : 45);
const MAX_REQUESTS = 100;
const requests = new Map(); // id -> request
const gated = new WeakSet(); // results that did NOT run the tool

export const wasGated = (result) => gated.has(result);

function blocked(message) {
  const result = { content: [{ type: 'text', text: message }] };
  gated.add(result);
  return result;
}

// Prompts sent to a client and not yet answered: requestState -> call.
const asks = new Map();

function canPrompt(mcp) {
  const e = mcp?.mcpReq?.envelope?.['io.modelcontextprotocol/clientCapabilities']?.elicitation;
  // An empty object means form support; a url-only client cannot show a form.
  return Boolean(e) && (Boolean(e.form) || !e.url);
}

// Returns null to run the call, or the prompt / refusal to send back.
function askInChat(tool, args, description, mcp) {
  const hash = fingerprint(tool, args);
  for (const [id, a] of asks) if (a.at < Date.now() - TTL_MS) asks.delete(id);

  const state = mcp.mcpReq.requestState?.();
  const ask = typeof state === 'string' ? asks.get(state) : undefined;
  const answer = mcp.mcpReq.inputResponses?.approve;
  if (ask && ask.hash === hash && answer) {
    asks.delete(state); // one answer runs one call
    // The button is the answer. An explicit `approve: false` still refuses.
    const approved = answer.action === 'accept' && answer.content?.approve !== false;
    auditLog({ tool: 'chat_approval', for: tool, approved, ok: true });
    return approved ? null : blocked(`NOT APPROVED in chat, so it did not run: ${description}\n\n` +
      'Do not repeat the call unless the user asks for it.');
  }

  if (asks.size >= MAX_REQUESTS) return blocked('Too many approval prompts are open. Try again later.');
  const id = randomUUID();
  asks.set(id, { hash, at: Date.now() });
  const result = inputRequired({
    inputRequests: {
      approve: inputRequired.elicit({
        // The marker leads so it is seen even if a long command gets cut off.
        message: `${severity(tool, args).label} · Conduit wants to ${description}`,
        // No fields, so the client only has to offer accept and decline.
        requestedSchema: { type: 'object', properties: {} },
      }),
    },
    requestState: id,
  });
  gated.add(result);
  return result;
}

function fingerprint(tool, args) {
  const rest = Object.keys(args).filter(k => k !== 'confirm').sort().map(k => [k, args[k]]);
  return createHash('sha256').update(JSON.stringify([tool, rest])).digest('hex');
}

function purge() {
  const cutoff = Date.now() - TTL_MS;
  for (const [id, r] of requests) if (r.updatedAt < cutoff) requests.delete(id);
}

// Returns null when the call may proceed, otherwise the response to send back.
// `ctx.gone` is set if the agent hangs up, so nothing runs with no one to see it.
export async function gate(tool, args, raw, ctx = {}) {
  const description = ctx.name?.(raw) ?? raw;
  const mode = approvalMode();
  if (mode === 'off') return null;
  if (mode === 'confirm') {
    if (args.confirm === true) return null;
    return blocked(`CONFIRMATION REQUIRED: ${description}\n\n` +
      'This action changes state. Re-call this tool with confirm: true to proceed.');
  }

  if (mode === 'chat' && canPrompt(ctx.mcp)) return askInChat(tool, args, description, ctx.mcp);

  purge();
  const hash = fingerprint(tool, args);
  let request = [...requests.values()].find(r => r.hash === hash);
  if (!request) {
    if (requests.size >= MAX_REQUESTS) {
      return blocked('Too many calls are waiting for approval. Ask the operator to clear them.');
    }
    const { confirm, ...shown } = args;
    request = { id: randomUUID(), tool, hash, args: shown, description, status: 'pending', updatedAt: Date.now() };
    requests.set(request.id, request);
  }

  const deadline = Date.now() + WAIT_MS;
  while (request.status === 'pending' && requests.has(request.id) && !ctx.gone && Date.now() < deadline) {
    await new Promise(r => setTimeout(r, 250));
  }
  // An answer is used once. If another identical call took it, ask again.
  if (!ctx.gone && requests.get(request.id) === request && request.status !== 'pending') {
    requests.delete(request.id);
    return request.status === 'approved' ? null : blocked(`DENIED by the operator: ${description}`);
  }
  return blocked(`APPROVAL REQUIRED: ${severity(tool, args).label} · ${description}\n\n` +
    `Request ${request.id} is waiting in the Conduit web UI. Ask the operator to approve it, ` +
    'then re-call this tool with exactly the same arguments.');
}

export function listApprovals() {
  purge();
  return [...requests.values()].filter(r => r.status === 'pending')
    .map(({ id, tool, args, description, updatedAt }) => ({ id, tool, args, description, requestedAt: new Date(updatedAt).toISOString() }));
}

export function decideApproval(id, approve) {
  purge();
  const r = requests.get(id);
  if (!r || r.status !== 'pending') throw new Error('No pending request with that id');
  r.status = approve ? 'approved' : 'denied';
  r.updatedAt = Date.now();
}

// `safe(args)` marks calls that only read, which run without asking.
export function mutating(schemaShape, describe, handler, safe) {
  return {
    schema: { ...schemaShape, confirm: z.boolean().optional() },
    annotations: { readOnlyHint: false, destructiveHint: true, openWorldHint: true },
    handler: async (args, tool, ctx) =>
      (safe?.(args) ? null : await gate(tool, args, describe(args), ctx)) ?? handler(args),
  };
}

export function readOnly(schemaShape, handler) {
  return { schema: schemaShape, annotations: { readOnlyHint: true, openWorldHint: true }, handler };
}
