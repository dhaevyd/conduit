import { sshExec } from './ssh.js';
import { shQuote } from './util.js';

const ALLOWED_ACTIONS = new Set(['start', 'stop', 'restart', 'reload', 'enable', 'disable']);

export const serviceStatus = (h, service) =>
  sshExec(h, `systemctl status ${shQuote(service)} --no-pager -l`);

export function serviceAction(h, service, action) {
  if (!ALLOWED_ACTIONS.has(action)) {
    throw new Error(`Unknown service action "${action}" (expected one of: ${[...ALLOWED_ACTIONS].join(', ')})`);
  }
  // systemctl requires privilege for most of these; this intentionally does
  // NOT prepend sudo — whether the SSH user can manage services is a host
  // configuration decision, not something this tool should silently escalate.
  return sshExec(h, `systemctl ${action} ${shQuote(service)}`);
}
