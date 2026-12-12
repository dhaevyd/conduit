import { z } from 'zod';
import { createHash, randomUUID } from 'node:crypto';
import { getSetting, setSetting } from './auth.js';

// Three policies for tools that change state:
//   confirm    (default) the caller passes confirm:true. A speed bump, not an
//              approval: the agent can send it itself. Real prompting comes from
//              the MCP client, using the annotations set below.
//   dashboard  a human approves each exact call in the web UI.
//   off        no gate at all.
// Set on the Settings page. CONDUIT_APPROVAL or CONDUIT_AUTO_APPROVE=true in the
// environment override it and lock the setting.
export const APPROVAL_MODES = ['confirm', 'dashboard', 'off'];
const fromEnv = process.env.CONDUIT_AUTO_APPROVE === 'true' ? 'off'
  : APPROVAL_MODES.includes(process.env.CONDUIT_APPROVAL) ? process.env.CONDUIT_APPROVAL : null;

export const approvalLocked = () => fromEnv !== null;
export const approvalMode = () => {
  const saved = getSetting('approval_mode');
  return fromEnv ?? (APPROVAL_MODES.includes(saved) ? saved : 'confirm');
};
export function setApprovalMode(mode) {
  if (approvalLocked()) throw new Error('Approval mode is fixed by an environment variable');
  if (!APPROVAL_MODES.includes(mode)) throw new Error('Unknown approval mode');
  setSetting('approval_mode', mode);
  requests.clear(); // nothing approved under the old mode carries over
}

const TTL_MS = 10 * 60 * 1000;
const MAX_REQUESTS = 100;
const requests = new Map(); // id -> request
const gated = new WeakSet(); // results that did NOT run the tool

export const wasGated = (result) => gated.has(result);

function blocked(message) {
  const result = { content: [{ type: 'text', text: message }] };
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
export function gate(tool, args, description) {
  const mode = approvalMode();
  if (mode === 'off') return null;
  if (mode === 'confirm') {
    if (args.confirm === true) return null;
    return blocked(`CONFIRMATION REQUIRED: ${description}\n\n` +
      'This action changes state. Re-call this tool with confirm: true to proceed.');
  }

  purge();
  const hash = fingerprint(tool, args);
  const existing = [...requests.values()].find(r => r.hash === hash);
  if (existing?.status === 'approved') { requests.delete(existing.id); return null; }
  if (existing?.status === 'denied') {
    requests.delete(existing.id);
    return blocked(`DENIED by the operator: ${description}`);
  }
  if (!existing && requests.size >= MAX_REQUESTS) {
    return blocked('Too many calls are waiting for approval. Ask the operator to clear them.');
  }
  const request = existing || { id: randomUUID(), tool, hash, status: 'pending', updatedAt: Date.now() };
  if (!existing) {
    const { confirm, ...shown } = args;
    request.args = shown;
    requests.set(request.id, request);
  }
  return blocked(`APPROVAL REQUIRED: ${description}\n\n` +
    `Ask the operator to approve request ${request.id} in the Conduit web UI, ` +
    'then re-call this tool with exactly the same arguments.');
}

export function listApprovals() {
  purge();
  return [...requests.values()].filter(r => r.status === 'pending')
    .map(({ id, tool, args, updatedAt }) => ({ id, tool, args, requestedAt: new Date(updatedAt).toISOString() }));
}

export function decideApproval(id, approve) {
  purge();
  const r = requests.get(id);
  if (!r || r.status !== 'pending') throw new Error('No pending request with that id');
  r.status = approve ? 'approved' : 'denied';
  r.updatedAt = Date.now();
}

export function mutating(schemaShape, describe, handler) {
  return {
    schema: { ...schemaShape, confirm: z.boolean().optional() },
    annotations: { readOnlyHint: false, destructiveHint: true, openWorldHint: true },
    handler: async (args, tool) => gate(tool, args, describe(args)) ?? handler(args),
  };
}

export function readOnly(schemaShape, handler) {
  return { schema: schemaShape, annotations: { readOnlyHint: true, openWorldHint: true }, handler };
}
