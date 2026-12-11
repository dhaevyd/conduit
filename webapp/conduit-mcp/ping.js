import net from 'node:net';

// A plain TCP connect probe to the host's SSH port — not a real SSH
// handshake, just "is something listening". Cheap and safe to run on every
// dashboard load, unlike actually authenticating. Bounded to 2.5s so one
// unreachable host never stalls the whole host list.
export function pingHost(host, port, timeoutMs = 2500) {
  return new Promise((resolve) => {
    const start = Date.now();
    const socket = net.connect({ host, port, timeout: timeoutMs });
    const done = (reachable) => {
      socket.destroy();
      resolve({ reachable, latencyMs: reachable ? Date.now() - start : null });
    };
    socket.once('connect', () => done(true));
    socket.once('timeout', () => done(false));
    socket.once('error', () => done(false));
  });
}
