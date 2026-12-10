import { z } from 'zod';

// Default policy: read-only tools (listing, reading, status/diff/logs
// checks) always run. Anything that changes state on a host — writing,
// deleting, executing, restarting, committing, pushing — requires the
// caller to pass confirm:true before it actually runs. The first call
// without confirm:true is a dry description of what would happen, not a
// silent no-op and not an execution.
//
// CONDUIT_AUTO_APPROVE=true removes the confirmation requirement entirely
// (for a single trusted agent / fully automated pipeline that already does
// its own approval upstream — e.g. this MCP connector's own "always allow"
// setting in the calling client). Off by default.
export const AUTO_APPROVE = process.env.CONDUIT_AUTO_APPROVE === 'true';

// Wraps a mutating tool's handler with the confirm gate and adds the
// `confirm` field to its schema. `describe(args)` renders a short, specific
// one-line summary of the pending action for the confirmation prompt.
export function mutating(schemaShape, describe, handler) {
  return {
    schema: { ...schemaShape, confirm: z.boolean().optional() },
    handler: async (args) => {
      if (!AUTO_APPROVE && args.confirm !== true) {
        return {
          content: [{
            type: 'text',
            text: `CONFIRMATION REQUIRED: ${describe(args)}\n\n` +
                  `This action changes state on the remote host. Re-call this tool with confirm: true to proceed.`,
          }],
        };
      }
      return handler(args);
    },
  };
}

// Read-only tools pass through unchanged — kept as a named wrapper so every
// tool registration in server.js reads the same way and the read/mutating
// split is visible at a glance.
export function readOnly(schemaShape, handler) {
  return { schema: schemaShape, handler };
}
