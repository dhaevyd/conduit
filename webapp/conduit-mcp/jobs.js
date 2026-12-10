import { randomUUID } from 'node:crypto';
import { sshExec } from './ssh.js';
import { shQuote } from './util.js';

// In-memory registry of background jobs this server knows about. Jobs run
// detached on the remote host (nohup + /dev/null stdin, output redirected to
// a log file) so they survive the short-lived SSH connection each tool call
// makes — this registry just remembers where to look them up again.
const jobs = new Map();

export async function startBackgroundJob(h, command, { cwd } = {}) {
  const id = randomUUID();
  const logPath = `/tmp/conduit-job-${id}.log`;
  const cdPrefix = cwd ? `cd ${shQuote(cwd)} && ` : '';
  // `< /dev/null` detaches stdin so the job doesn't hang waiting on the
  // closing SSH channel; nohup + disown so a SIGHUP from the channel
  // closing doesn't take the job down with it.
  const cmd = `${cdPrefix}nohup sh -c ${shQuote(command)} > ${shQuote(logPath)} 2>&1 < /dev/null & disown; echo $!`;
  const r = await sshExec(h, cmd, 15000);
  const pid = parseInt(r.stdout.trim(), 10);
  if (!pid) throw new Error(`Failed to start background job: ${r.stderr || r.stdout || 'no PID returned'}`);
  jobs.set(id, { id, hostId: h.id, pid, logPath, command, cwd, startedAt: new Date().toISOString() });
  return { id, pid, logPath };
}

function getJob(id) {
  const job = jobs.get(id);
  if (!job) throw new Error(`Job ${id} not found`);
  return job;
}

export async function jobStatus(h, id) {
  const job = getJob(id);
  const r = await sshExec(h, `kill -0 ${job.pid} 2>/dev/null && echo running || echo stopped`);
  return { ...job, state: r.stdout.trim() === 'running' ? 'running' : 'stopped' };
}

export async function jobOutput(h, id, lines = 200) {
  const job = getJob(id);
  const n = Math.max(1, Math.min(5000, parseInt(lines, 10) || 200));
  return sshExec(h, `tail -n ${n} -- ${shQuote(job.logPath)} 2>&1`);
}

export async function stopJob(h, id, signal = 'TERM') {
  const job = getJob(id);
  return sshExec(h, `kill -${signal} ${job.pid}`);
}

export function listJobs() {
  return [...jobs.values()];
}
