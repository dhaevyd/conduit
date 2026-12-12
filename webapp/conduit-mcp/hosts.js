import { readFileSync, writeFileSync, renameSync, existsSync } from 'node:fs';
import { randomUUID, createCipheriv, createDecipheriv, randomBytes, scryptSync } from 'node:crypto';
import yaml from 'js-yaml';

const HOSTS_FILE = process.env.HOSTS_FILE || './config/hosts.yaml';

// Saved passwords are encrypted at rest (AES-256-GCM) with a key derived from
// CONDUIT_HOSTS_KEY. In memory they are plaintext; the file never is.
const KEY_SOURCE = process.env.CONDUIT_HOSTS_KEY || '';
const PREFIX = 'enc:v1:';
let cachedKey = null;

function encKey() {
  if (!KEY_SOURCE) return null;
  if (!cachedKey) cachedKey = scryptSync(KEY_SOURCE, 'conduit-hosts-v1', 32);
  return cachedKey;
}

function encryptPassword(plain) {
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', encKey(), iv);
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
  return Buffer.concat([d.update(buf.subarray(28)), d.final()]).toString('utf8');
}

// An unreadable file is an error, never an empty inventory: the next save
// would otherwise overwrite every host.
function read() {
  if (!existsSync(HOSTS_FILE)) return [];
  const raw = readFileSync(HOSTS_FILE, 'utf8');
  if (!raw.trim()) return [];
  let doc;
  try { doc = yaml.load(raw); }
  catch (e) { throw new Error(`Cannot parse ${HOSTS_FILE}; fix it by hand. ${e.reason || e.message}`); }
  if (!Array.isArray(doc?.hosts)) throw new Error(`${HOSTS_FILE} has no "hosts" list; fix it by hand`);
  return doc.hosts.map(h => (typeof h.password === 'string' && h.password
    ? { ...h, password: decryptPassword(h.password) }
    : h));
}

function write(hosts) {
  const sealed = hosts.map(h => (typeof h.password === 'string' && h.password && encKey()
    ? { ...h, password: encryptPassword(h.password) }
    : h));
  const tmp = HOSTS_FILE + '.tmp';
  writeFileSync(tmp, yaml.dump({ hosts: sealed }), { encoding: 'utf8', mode: 0o600 });
  renameSync(tmp, HOSTS_FILE);
}

// Only known fields are accepted, and none may smuggle options or shell syntax.
const RULES = {
  label:    v => typeof v === 'string' && v.trim().length > 0 && v.length <= 100,
  host:     v => typeof v === 'string' && /^[A-Za-z0-9_[\]:%][A-Za-z0-9._[\]:%-]*$/.test(v),
  user:     v => typeof v === 'string' && /^[A-Za-z0-9_][A-Za-z0-9._@\\$-]*$/.test(v),
  port:     v => Number.isInteger(v) && v >= 1 && v <= 65535,
  keyPath:  v => typeof v === 'string' && !/[\0\r\n]/.test(v),
  password: v => v === null || (typeof v === 'string' && !/[\0\r\n]/.test(v)),
  hostKey:  v => v === '', // clients may only forget a pinned key, never set one
};

function clean(input, required = []) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new Error('Host must be an object');
  const out = {};
  for (const [field, valid] of Object.entries(RULES)) {
    if (input[field] === undefined) {
      if (required.includes(field)) throw new Error(`Missing field: ${field}`);
      continue;
    }
    if (!valid(input[field])) throw new Error(`Invalid value for ${field}`);
    out[field] = input[field];
  }
  if (out.password && !encKey()) throw new Error('Set CONDUIT_HOSTS_KEY before saving a host password');
  return out;
}

export function loadHosts() {
  return read();
}

export function addHost(input) {
  const fields = clean(input, ['label', 'host', 'user']);
  delete fields.hostKey;
  const hosts = read();
  hosts.push({ port: 22, ...fields, id: randomUUID() });
  write(hosts);
  return hosts;
}

export function updateHost(id, input) {
  const patch = clean(input);
  const hosts = read();
  const idx = hosts.findIndex(h => h.id === id);
  if (idx === -1) throw new Error(`Host ${id} not found`);
  const before = hosts[idx];
  const next = { ...before, ...patch, id };
  // A different address is a different machine: drop the old pin.
  if (next.hostKey === '' || next.host !== before.host || next.port !== before.port) delete next.hostKey;
  hosts[idx] = next;
  write(hosts);
  return hosts;
}

export function deleteHost(id) {
  const hosts = read().filter(h => h.id !== id);
  write(hosts);
  return hosts;
}

export function pinHostKey(id, key) {
  const hosts = read();
  const host = hosts.find(h => h.id === id);
  if (!host) return;
  if (host.hostKey && host.hostKey !== key) throw new Error(`HOST KEY MISMATCH for ${host.host}`);
  if (host.hostKey) return;
  host.hostKey = key;
  write(hosts);
}
