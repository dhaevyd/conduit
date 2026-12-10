import { randomUUID } from 'node:crypto';

const tunnels = new Map();

export function registerTunnel({ hostId, remotePort, localPort, conn, stream }) {
  const id = randomUUID();
  tunnels.set(id, { id, hostId, remotePort, localPort, conn, stream });
  return id;
}

export function closeTunnel(id) {
  const t = tunnels.get(id);
  if (!t) throw new Error(`Tunnel ${id} not found`);
  t.stream?.end();
  t.conn?.end();
  tunnels.delete(id);
}

export function listTunnels() {
  return [...tunnels.values()].map(({ id, hostId, remotePort, localPort }) =>
    ({ id, hostId, remotePort, localPort })
  );
}
