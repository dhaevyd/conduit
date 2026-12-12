// Web UI accounts, sessions and passkeys, stored in SQLite (built into Node).
import { DatabaseSync } from 'node:sqlite';
import { randomBytes, randomUUID, scrypt, timingSafeEqual, createHash } from 'node:crypto';
import { promisify } from 'node:util';
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';

const DB_FILE = process.env.CONDUIT_DB || './config/conduit.db';
const days = Number(process.env.CONDUIT_SESSION_DAYS);
export const SESSION_TTL_MS = (days > 0 && days <= 365 ? days : 7) * 24 * 60 * 60 * 1000;
export const MIN_PASSWORD = 10;
const scryptAsync = promisify(scrypt);

mkdirSync(dirname(DB_FILE), { recursive: true });
process.umask(0o077); // the database and its journal are private to this user
const db = new DatabaseSync(DB_FILE);
db.exec(`
  PRAGMA foreign_keys = ON;
  PRAGMA busy_timeout = 5000;
  CREATE TABLE IF NOT EXISTS users (
    id         TEXT PRIMARY KEY,
    username   TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password   TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    device     TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS passkeys (
    id           TEXT PRIMARY KEY,
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    public_key   BLOB NOT NULL,
    counter      INTEGER NOT NULL,
    transports   TEXT NOT NULL,
    rp_id        TEXT NOT NULL,
    created_at   INTEGER NOT NULL,
    last_used_at INTEGER
  );
`);

const get = (sql, ...args) => db.prepare(sql).get(...args);
const all = (sql, ...args) => db.prepare(sql).all(...args);
const exec = (sql, ...args) => db.prepare(sql).run(...args);
const sha256 = (s) => createHash('sha256').update(s).digest('hex');

// ── passwords ────────────────────────────────────────────────────────────────
async function hashPassword(password) {
  const salt = randomBytes(16);
  const key = await scryptAsync(password, salt, 32);
  return `scrypt:${salt.toString('base64')}:${key.toString('base64')}`;
}

async function passwordMatches(password, stored) {
  const [, salt, key] = stored.split(':');
  const expected = Buffer.from(key, 'base64');
  const actual = await scryptAsync(password, Buffer.from(salt, 'base64'), expected.length);
  return timingSafeEqual(actual, expected);
}

// Unknown usernames cost the same time as wrong passwords.
const decoy = await hashPassword(randomUUID());

function checkNewPassword(password) {
  if (typeof password !== 'string' || password.length < MIN_PASSWORD || password.length > 200) {
    throw new Error(`Password must be ${MIN_PASSWORD} to 200 characters`);
  }
}

// ── users ────────────────────────────────────────────────────────────────────
export const hasUsers = () => Boolean(get('SELECT 1 FROM users LIMIT 1'));

export async function createUser(username, password) {
  if (typeof username !== 'string' || !/^[A-Za-z0-9._@-]{1,64}$/.test(username)) {
    throw new Error('Username: 1 to 64 letters, digits, or . _ @ -');
  }
  checkNewPassword(password);
  const id = randomUUID();
  exec('INSERT INTO users VALUES (?, ?, ?, ?)', id, username, await hashPassword(password), Date.now());
  return { id, username };
}

// First account only: the check and the insert cannot be raced.
let settingUp = false;
export async function createFirstUser(username, password) {
  if (settingUp || hasUsers()) throw new Error('Conduit is already set up');
  settingUp = true;
  try { return await createUser(username, password); }
  finally { settingUp = false; }
}

export async function verifyLogin(username, password) {
  if (typeof username !== 'string' || typeof password !== 'string') return null;
  const user = get('SELECT * FROM users WHERE username = ?', username);
  const ok = await passwordMatches(password, user?.password || decoy);
  return ok && user ? { id: user.id, username: user.username } : null;
}

// Changing or resetting a password signs out every session.
export async function setPassword(userId, password) {
  checkNewPassword(password);
  exec('UPDATE users SET password = ? WHERE id = ?', await hashPassword(password), userId);
  exec('DELETE FROM sessions WHERE user_id = ?', userId);
}

export const userById = (id) => get('SELECT id, username FROM users WHERE id = ?', id);
export const findUser = (username) => get('SELECT id, username FROM users WHERE username = ?', username);
export const listUsernames = () => all('SELECT username FROM users ORDER BY username').map(u => u.username);
export const removePasskeys = (userId) => exec('DELETE FROM passkeys WHERE user_id = ?', userId);

// ── sessions (only a hash of the token is stored) ────────────────────────────
export function createSession(userId, device = '') {
  exec('DELETE FROM sessions WHERE expires_at < ?', Date.now());
  const token = randomBytes(32).toString('hex');
  const now = Date.now();
  exec('INSERT INTO sessions VALUES (?, ?, ?, ?, ?)', sha256(token), userId, now + SESSION_TTL_MS, now, String(device).slice(0, 200));
  return token;
}

export function sessionUser(token) {
  if (!token) return null;
  return get(`SELECT users.id, users.username FROM sessions JOIN users ON users.id = sessions.user_id
              WHERE token_hash = ? AND expires_at > ?`, sha256(token), Date.now()) || null;
}

export const endSession = (token) => exec('DELETE FROM sessions WHERE token_hash = ?', sha256(token || ''));

// ── passkeys ─────────────────────────────────────────────────────────────────
export const passkeysFor = (userId) =>
  all('SELECT id, name, transports, rp_id, created_at, last_used_at FROM passkeys WHERE user_id = ? ORDER BY created_at', userId)
    .map(p => ({ ...p, transports: JSON.parse(p.transports) }));

export function findPasskey(id) {
  const p = get('SELECT * FROM passkeys WHERE id = ?', String(id));
  return p ? { ...p, transports: JSON.parse(p.transports) } : null;
}

export function addPasskey({ id, userId, name, publicKey, counter, transports, rpId }) {
  exec('INSERT INTO passkeys VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)',
    id, userId, name, publicKey, counter, JSON.stringify(transports || []), rpId, Date.now());
}

export const touchPasskey = (id, counter) =>
  exec('UPDATE passkeys SET counter = ?, last_used_at = ? WHERE id = ?', counter, Date.now(), id);

export const deletePasskey = (userId, id) =>
  exec('DELETE FROM passkeys WHERE user_id = ? AND id = ?', userId, id).changes > 0;

export const sessionsFor = (userId, token) =>
  all('SELECT token_hash, created_at, device FROM sessions WHERE user_id = ? AND expires_at > ? ORDER BY created_at DESC', userId, Date.now())
    .map(s => ({ createdAt: s.created_at, device: s.device, current: s.token_hash === sha256(token || '') }));

export const endOtherSessions = (userId, token) =>
  exec('DELETE FROM sessions WHERE user_id = ? AND token_hash != ?', userId, sha256(token || ''));

// ── users (every account is an administrator) ────────────────────────────────
export const listUsers = () => all('SELECT id, username, created_at FROM users ORDER BY username');
export const deleteUser = (id) => exec('DELETE FROM users WHERE id = ?', id).changes > 0;

// ── settings changed from the web UI ─────────────────────────────────────────
export const getSetting = (key) => get('SELECT value FROM settings WHERE key = ?', key)?.value;
export const setSetting = (key, value) =>
  exec('INSERT INTO settings VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value', key, value);
