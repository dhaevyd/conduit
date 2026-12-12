import { sshExec } from './ssh.js';
import { shQuote, clampInt } from './util.js';

function containerName(name) {
  if (!/^[A-Za-z0-9][A-Za-z0-9_.-]*$/.test(name)) throw new Error(`Invalid container name: ${JSON.stringify(name)}`);
  return shQuote(name);
}

export const dockerPs = (h) =>
  sshExec(h, 'docker ps --format "table {{.Names}}\\t{{.Image}}\\t{{.Status}}\\t{{.Ports}}"');

export const dockerLogs = async (h, container, lines) =>
  sshExec(h, `docker logs --tail ${clampInt(lines, 50, 1, 5000)} ${containerName(container)} 2>&1`);

// Single quotes, so $(...) is expanded inside the container, never on the host.
export const dockerExec = async (h, container, command) =>
  sshExec(h, `docker exec ${containerName(container)} sh -c ${shQuote(command)}`);

export const dockerRestart = async (h, container) =>
  sshExec(h, `docker restart ${containerName(container)}`);

export const dockerCompose = async (h, path, action) => {
  const [verb, ...rest] = action.trim().split(/\s+/);
  if (!['up', 'down', 'pull', 'ps', 'logs'].includes(verb) || (verb === 'up' && !rest.includes('-d'))) {
    throw new Error(`Action not allowed: ${action} (use up -d, down, pull, ps or logs)`);
  }
  // Every extra word is quoted, so it reaches compose as data.
  return sshExec(h, `cd -- ${shQuote(path)} && docker compose ${[verb, ...rest.map(shQuote)].join(' ')} 2>&1`, 120000);
};
