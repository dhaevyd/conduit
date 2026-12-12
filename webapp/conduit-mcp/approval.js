import { z } from 'zod';
import { createHash, randomUUID } from 'node:crypto';

// Three policies for tools that change state:
//   default                      caller must pass confirm:true. This is a speed
//                                bump, not an approval: the agent can send it
//                                itself. Real prompting comes from the MCP
//                                client, using the annotations set below.
//   CONDUIT_APPROVAL=dashboard   a human must approve each exact call in the
//                                web UI. Enforced here; confirm is ignored.
//   CONDUIT_AUTO_APPROVE=true    no gate at all.
export const AUTO_APPROVE = process.env.CONDUIT_AUTO_APPROVE === 'true';
export const DASHBOARD_APPROVAL = !AUTO_APPROVE && process.env.CONDUIT_APPROVAL === 'dashboard';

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
  if (AUTO_APPROVE) return null;
  if (!DASHBOARD_APPROVAL) {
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
