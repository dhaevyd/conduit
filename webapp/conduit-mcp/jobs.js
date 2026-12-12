import { randomUUID } from 'node:crypto';
import { sshExec } from './ssh.js';
import { shQuote, signalName, clampInt } from './util.js';

// Jobs run detached on the remote host; this registry only remembers where to
// find them again.
const jobs = new Map();

export async function startBackgroundJob(h, command, { cwd } = {}) {
  const id = randomUUID();
  const logPath = `/tmp/conduit-job-${id}.log`;
  // cd runs on its own, so only the job itself is backgrounded and nothing
  // holds the SSH channel open. setsid gives the job its own process group.
  const cd = cwd ? `cd -- ${shQuote(cwd)} || exit 1\n` : '';
  const cmd = `${cd}umask_was=$(umask); umask 077; : > ${logPath}; umask "$umask_was"
if command -v setsid >/dev/null 2>&1; then S=setsid; else S=; fi
nohup $S sh -c ${shQuote(command)} > ${logPath} 2>&1 < /dev/null &
echo $!`;
  const r = await sshExec(h, `sh -c ${shQuote(cmd)}`, 15000);
  const pid = parseInt(r.stdout.trim(), 10);
  if (!pid) throw new Error(`Failed to start background job: ${r.stderr || r.stdout || 'no PID returned'}`);
  jobs.set(id, { id, hostId: h.id, pid, logPath, command, cwd, startedAt: new Date().toISOString() });
  return { id, pid, logPath };
}

function getJob(h, id) {
  const job = jobs.get(id);
  if (!job) throw new Error(`Job ${id} not found`);
  if (job.hostId !== h.id) throw new Error(`Job ${id} belongs to a different host`);
  return job;
}

export async function jobStatus(h, id) {
  const job = getJob(h, id);
  const r = await sshExec(h, `kill -0 ${job.pid} 2>/dev/null && echo running || echo stopped`);
  return { ...job, state: r.stdout.trim() === 'running' ? 'running' : 'stopped' };
}

export async function jobOutput(h, id, lines) {
  const job = getJob(h, id);
  return sshExec(h, `tail -n ${clampInt(lines, 200, 1, 5000)} -- ${shQuote(job.logPath)} 2>&1`);
}

// Signal the whole process group, so the job's children stop too.
export async function stopJob(h, id, signal) {
  const job = getJob(h, id);
  const sig = signalName(signal);
  return sshExec(h, `kill -s ${sig} -- -${job.pid} 2>/dev/null || kill -s ${sig} ${job.pid}`);
}

export function listJobs() {
  return [...jobs.values()];
}
