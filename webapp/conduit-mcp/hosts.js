import { readFileSync, writeFileSync, renameSync, existsSync } from 'node:fs';
import { randomUUID, createCipheriv, createDecipheriv, randomBytes, scryptSync } from 'node:crypto';
import yaml from 'js-yaml';

const HOSTS_FILE = process.env.HOSTS_FILE || './config/hosts.yaml';

// Saved passwords are encrypted at rest (AES-256-GCM) with a key taken from
// CONDUIT_HOSTS_KEY. In memory they are always plaintext; the file never is.
// Keys are only derived from the env var, never written anywhere.
const KEY_SOURCE = process.env.CONDUIT_HOSTS_KEY || '';
const PREFIX = 'enc:v1:';
let cachedKey = null;

function encKey() {
  if (!KEY_SOURCE) return null;
  if (!cachedKey) cachedKey = scryptSync(KEY_SOURCE, 'conduit-hosts-v1', 32);
  return cachedKey;
}

function encryptPassword(plain) {
  const k = encKey();
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', k, iv);
  const ct = Buffer.concat([c.update(plain, 'utf8'), c.final()]);
  return PREFIX + Buffer.concat([iv, c.getAuthTag(), ct]).toString('base64');
}

function decryptPassword(stored) {
  // Legacy plaintext values (written before encryption) pass through unchanged.
  if (!stored.startsWith(PREFIX)) return stored;
  const k = encKey();
  if (!k) throw new Error('Saved host passwords are encrypted: set CONDUIT_HOSTS_KEY');
  const buf = Buffer.from(stored.slice(PREFIX.length), 'base64');
  const d = createDecipheriv('aes-256-gcm', k, buf.subarray(0, 12));
  d.setAuthTag(buf.subarray(12, 28));
  // Throws on a wrong key, so a bad key can never make us overwrite the file.
  return Buffer.concat([d.update(buf.subarray(28)), d.final()]).toString('utf8');
}

function requireKeyForPassword(h) {
  if (h.password && !encKey()) {
    throw new Error('Set CONDUIT_HOSTS_KEY before saving a host password');
  }
}

function read() {
  if (!existsSync(HOSTS_FILE)) return [];
  let hosts;
  try {
    const doc = yaml.load(readFileSync(HOSTS_FILE, 'utf8'));
    hosts = Array.isArray(doc?.hosts) ? doc.hosts : [];
  } catch {
    return [];
  }
  return hosts.map(h => (typeof h.password === 'string' && h.password
    ? { ...h, password: decryptPassword(h.password) }
    : h));
}

function write(hosts) {
  const sealed = hosts.map(h => (typeof h.password === 'string' && h.password && encKey()
    ? { ...h, password: encryptPassword(h.password) }
    : h));
  const tmp = HOSTS_FILE + '.tmp';
  writeFileSync(tmp, yaml.dump({ hosts: sealed }), 'utf8');
  renameSync(tmp, HOSTS_FILE);
}

export function loadHosts() {
  return read();
}

export function addHost(h) {
  requireKeyForPassword(h);
  const hosts = read();
  const host = { id: randomUUID(), port: 22, ...h };
  hosts.push(host);
  write(hosts);
  return hosts;
}

export function updateHost(id, patch) {
  requireKeyForPassword(patch);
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
