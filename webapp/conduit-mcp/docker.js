import { sshExec } from './ssh.js';

export const dockerPs = (h) =>
  sshExec(h, 'docker ps --format "table {{.Names}}\\t{{.Image}}\\t{{.Status}}\\t{{.Ports}}"');

export const dockerLogs = (h, container, lines = 50) =>
  sshExec(h, `docker logs --tail ${parseInt(lines)} ${container} 2>&1`);

export const dockerExec = (h, container, command) =>
  sshExec(h, `docker exec ${container} sh -c ${JSON.stringify(command)}`);

export const dockerRestart = (h, container) =>
  sshExec(h, `docker restart ${container}`);

export const dockerCompose = (h, path, action) => {
  const allowed = ['up -d', 'down', 'pull', 'ps', 'logs'];
  const act = action.trim();
  if (!allowed.some(a => act === a || act.startsWith(a.split(' ')[0] + ' '))) {
    return Promise.resolve({ stdout: '', stderr: `Action not allowed: ${act}`, exitCode: 1 });
  }
  return sshExec(h, `cd ${JSON.stringify(path)} && docker compose ${act} 2>&1`);
};
