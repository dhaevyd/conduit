import { readFileSync, writeFileSync, renameSync, existsSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import yaml from 'js-yaml';

const HOSTS_FILE = process.env.HOSTS_FILE || './config/hosts.yaml';

function read() {
  if (!existsSync(HOSTS_FILE)) return [];
  try {
    const doc = yaml.load(readFileSync(HOSTS_FILE, 'utf8'));
    return Array.isArray(doc?.hosts) ? doc.hosts : [];
  } catch {
    return [];
  }
}

function write(hosts) {
  const tmp = HOSTS_FILE + '.tmp';
  writeFileSync(tmp, yaml.dump({ hosts }), 'utf8');
  renameSync(tmp, HOSTS_FILE);
}

export function loadHosts() {
  return read();
}

export function addHost(h) {
  const hosts = read();
  const host = { id: randomUUID(), port: 22, ...h };
  hosts.push(host);
  write(hosts);
  return hosts;
}

export function updateHost(id, patch) {
  const hosts = read();
  const idx = hosts.findIndex(h => h.id === id);
  if (idx === -1) throw new Error(`Host ${id} not found`);
  hosts[idx] = { ...hosts[idx], ...patch, id };
  write(hosts);
  return hosts;
}

export function deleteHost(id) {
  const hosts = read().filter(h => h.id !== id);
  write(hosts);
  return hosts;
}
