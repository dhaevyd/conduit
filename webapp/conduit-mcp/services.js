import { sshExec } from './ssh.js';
import { operand } from './util.js';

const ALLOWED_ACTIONS = new Set(['start', 'stop', 'restart', 'reload', 'enable', 'disable']);

export const serviceStatus = async (h, service) =>
  sshExec(h, `systemctl status --no-pager -l -- ${operand(service, 'service')}`);

export async function serviceAction(h, service, action) {
  if (!ALLOWED_ACTIONS.has(action)) {
    throw new Error(`Unknown service action "${action}" (expected one of: ${[...ALLOWED_ACTIONS].join(', ')})`);
  }
  // Deliberately no sudo: whether the SSH user may manage services is host config.
  return sshExec(h, `systemctl ${action} -- ${operand(service, 'service')}`);
}

export const serviceList = (h, state) =>
  sshExec(h, `systemctl list-units --type=service --no-pager --plain ${state === 'all' ? '--all' : `--state=${state}`}`);
