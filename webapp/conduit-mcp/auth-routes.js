// /api/setup, /api/login, /api/logout, /api/passkey/*, /api/account/*
import { randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import {
  generateRegistrationOptions, verifyRegistrationResponse,
  generateAuthenticationOptions, verifyAuthenticationResponse,
} from '@simplewebauthn/server';
import * as auth from './auth.js';
import { terminalAccess } from './terminal.js';
import { setSetting } from './auth.js';
import { approvalMode, approvalLocked, setApprovalMode } from './approval.js';
import { auditLog } from './audit.js';

export const SESSION_COOKIE = 'conduit_session';

export function parseCookies(req) {
  const out = {};
  for (const part of (req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

export const currentUser = (req) => auth.sessionUser(parseCookies(req)[SESSION_COOKIE]);

function sessionCookie(req, token, maxAgeSec) {
  const secure = req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : '';
  return `${SESSION_COOKIE}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAgeSec}${secure}`;
}

// At most 10 failed password, setup-code or passkey attempts per client per minute.
// Every attempt is counted up front (so parallel guesses cannot slip past) and
// handed back when it turns out to be right.
const attempts = new Map();
function allowed(req) {
  // X-Real-IP is trusted only from the local nginx; anyone else could forge it.
  const peer = req.socket.remoteAddress || 'unknown';
  const local = peer === '127.0.0.1' || peer === '::1' || peer === '::ffff:127.0.0.1';
  const ip = (local && req.headers['x-real-ip']) || peer;
  const now = Date.now();
  for (const [k, v] of attempts) if (now - v.start > 60_000) attempts.delete(k);
  const rec = attempts.get(ip) || { count: 0, start: now };
  rec.count += 1;
  attempts.set(ip, rec);
  return rec.count <= 10 ? () => { rec.count -= 1; } : null;
}

// Until the first account exists, creating it needs a code from the container
// log, so a stranger who finds the page first cannot claim it.
let setupCode = null;
export function announceSetup() {
  if (auth.hasUsers()) return;
  setupCode = randomBytes(6).toString('hex');
  console.log(`[conduit] FIRST RUN: open the web UI and create your account with setup code ${setupCode}`);
}
function codeMatches(given) {
  const a = Buffer.from(String(given ?? '').trim().toLowerCase());
  const b = Buffer.from(setupCode || '');
  return Boolean(setupCode) && a.length === b.length && timingSafeEqual(a, b);
}

// One-time WebAuthn challenges, five minutes each.
const challenges = new Map();
function remember(data) {
  const now = Date.now();
  for (const [k, v] of challenges) if (v.expires < now) challenges.delete(k);
  if (challenges.size >= 200) challenges.delete(challenges.keys().next().value);
  const id = randomUUID();
  challenges.set(id, { ...data, expires: now + 5 * 60 * 1000 });
  return id;
}
function recall(id, kind) {
  const c = challenges.get(id);
  challenges.delete(id);
  if (!c || c.kind !== kind || c.expires < Date.now()) throw new Error('That request expired. Try again.');
  return c;
}

// Passkeys are bound to the site name in the address bar. The caller has
// already checked that Origin matches this server.
function site(req) {
  const origin = req.headers.origin;
  if (!origin) throw new Error('Passkeys need a browser');
  return { origin, rpID: new URL(origin).hostname };
}

const fail = (status, message) => Object.assign(new Error(message), { status });

// Returns false if the path is not one of ours.
export async function handleAuth(req, res, parts, { json, readBody }) {
  const [, area, action, step] = parts;
  if (!['setup', 'login', 'logout', 'session-info', 'passkey', 'account'].includes(area)) return false;

  const body = async () => {
    if (!/^application\/json/i.test(req.headers['content-type'] || '')) throw fail(415, 'Send JSON');
    try { return JSON.parse(await readBody(req, 64 * 1024)); }
    catch (e) { throw e.status ? e : fail(400, 'Invalid JSON'); }
  };
  const signIn = (user, how) => {
    auditLog({ tool: 'web_login', user: user.username, method: how, ok: true });
    const token = auth.createSession(user.id, req.headers['user-agent']);
    return json({ ok: true }, 200, { 'Set-Cookie': sessionCookie(req, token, Math.floor(auth.SESSION_TTL_MS / 1000)) });
  };
  const post = req.method === 'POST';
  const throttle = () => {
    const succeeded = allowed(req);
    if (!succeeded) throw fail(429, 'Too many attempts. Wait a minute.');
    return succeeded;
  };

  try {
    if (area === 'session-info' && req.method === 'GET') {
      return json({ setupNeeded: !auth.hasUsers(), user: currentUser(req)?.username || null }), true;
    }
    if (area === 'setup' && post) {
      const succeeded = throttle();
      const { code, username, password } = await body();
      if (auth.hasUsers()) throw fail(409, 'Conduit is already set up');
      if (!codeMatches(code)) throw fail(401, 'Wrong setup code. It is in the container log.');
      const user = await auth.createFirstUser(username, password);
      setupCode = null;
      succeeded();
      return signIn(user, 'setup'), true;
    }
    if (area === 'login' && post) {
      const succeeded = throttle();
      const { username, password } = await body();
      const user = await auth.verifyLogin(username, password);
      if (!user) {
        auditLog({ tool: 'web_login', user: String(username).slice(0, 64), method: 'password', ok: false });
        throw fail(401, 'Wrong username or password');
      }
      succeeded();
      return signIn(user, 'password'), true;
    }
    if (area === 'logout' && post) {
      auth.endSession(parseCookies(req)[SESSION_COOKIE]);
      return json({ ok: true }, 200, { 'Set-Cookie': sessionCookie(req, '', 0) }), true;
    }

    if (area === 'passkey' && action === 'login' && post) {
      const { rpID, origin } = site(req);
      if (step === 'options') {
        const options = await generateAuthenticationOptions({ rpID, userVerification: 'required' });
        return json({ id: remember({ kind: 'login', challenge: options.challenge }), options }), true;
      }
      if (step === 'verify') {
        const succeeded = throttle();
        const { id, response } = await body();
        const { challenge } = recall(id, 'login');
        const key = auth.findPasskey(response?.id);
        if (!key) throw fail(401, 'That passkey is not registered here');
        const result = await verifyAuthenticationResponse({
          response, expectedChallenge: challenge, expectedOrigin: origin, expectedRPID: rpID,
          requireUserVerification: true,
          credential: { id: key.id, publicKey: key.public_key, counter: key.counter, transports: key.transports },
        });
        if (!result.verified) throw fail(401, 'Passkey check failed');
        succeeded();
        auth.touchPasskey(key.id, result.authenticationInfo.newCounter);
        const user = auth.userById(key.user_id);
        return signIn(user, 'passkey'), true;
      }
    }

    if (area === 'account') {
      // Needs a real login: the API secret alone cannot manage accounts.
      const user = currentUser(req);
      if (!user) throw fail(401, 'Log in with your account first');
      if (!action && req.method === 'GET') {
        const token = parseCookies(req)[SESSION_COOKIE];
        return json({
          username: user.username,
          sessions: auth.sessionsFor(user.id, token),
          users: auth.listUsers().map(u => ({ id: u.id, username: u.username, createdAt: u.created_at, self: u.id === user.id })),
          approval: { mode: approvalMode(), locked: approvalLocked() },
          agentTerminal: terminalAccess(),
          passkeys: auth.passkeysFor(user.id).map(p => ({ id: p.id, name: p.name, site: p.rp_id, createdAt: p.created_at, lastUsedAt: p.last_used_at })),
        }), true;
      }
      const recheck = async (password) => {
        const succeeded = throttle();
        if (!await auth.verifyLogin(user.username, password)) throw fail(403, 'Wrong password');
        succeeded();
      };
      if (action === 'sign-out-others' && post) {
        auth.endOtherSessions(user.id, parseCookies(req)[SESSION_COOKIE]);
        return json({ ok: true }), true;
      }
      // Changes to who can get in, or what agents may do, re-ask the password.
      if (action === 'approval' && post) {
        const { mode, password } = await body();
        await recheck(password);
        setApprovalMode(mode);
        auditLog({ tool: 'web_approval_mode', user: user.username, mode, ok: true });
        return json({ ok: true }), true;
      }
      if (action === 'agent-terminal' && post) {
        const { enabled, password } = await body();
        await recheck(password);
        setSetting('agent_terminal', enabled === true ? 'on' : 'off');
        auditLog({ tool: 'web_agent_terminal', user: user.username, enabled: enabled === true, ok: true });
        return json({ ok: true }), true;
      }
      if (action === 'users' && !step && post) {
        const { username, newPassword, password } = await body();
        await recheck(password);
        if (auth.findUser(String(username))) throw fail(409, 'That username is taken');
        await auth.createUser(username, newPassword);
        auditLog({ tool: 'web_user_added', user: user.username, added: username, ok: true });
        return json({ ok: true }), true;
      }
      if (action === 'users' && step && req.method === 'DELETE') {
        const { password } = await body();
        await recheck(password);
        if (step === user.id) throw fail(400, 'You cannot delete your own account');
        const target = auth.userById(step);
        if (!target || !auth.deleteUser(step)) throw fail(404, 'No such user');
        auditLog({ tool: 'web_user_removed', user: user.username, removed: target.username, ok: true });
        return json({ ok: true }), true;
      }
      if (action === 'password' && post) {
        const { current, next } = await body();
        await recheck(current);
        await auth.setPassword(user.id, next);
        return signIn(user, 'password-change'), true;
      }
      if (action === 'passkey' && step === 'options' && post) {
        const { password } = await body();
        await recheck(password); // a borrowed session must not add a lasting key
        const { rpID } = site(req);
        const options = await generateRegistrationOptions({
          rpName: 'Conduit', rpID, userName: user.username, userID: new TextEncoder().encode(user.id),
          excludeCredentials: auth.passkeysFor(user.id).map(p => ({ id: p.id, transports: p.transports })),
          authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
        });
        return json({ id: remember({ kind: 'register', challenge: options.challenge, userId: user.id }), options }), true;
      }
      if (action === 'passkey' && step === 'verify' && post) {
        const { id, response, name } = await body();
        const c = recall(id, 'register');
        if (c.userId !== user.id) throw fail(403, 'That request was for another account');
        const { rpID, origin } = site(req);
        const result = await verifyRegistrationResponse({
          response, expectedChallenge: c.challenge, expectedOrigin: origin, expectedRPID: rpID,
          requireUserVerification: true,
        });
        if (!result.verified) throw fail(400, 'Passkey was not accepted');
        const { credential } = result.registrationInfo;
        auth.addPasskey({
          id: credential.id, userId: user.id, name: String(name || 'Passkey').slice(0, 60),
          publicKey: credential.publicKey, counter: credential.counter,
          transports: response.response?.transports, rpId: rpID,
        });
        auditLog({ tool: 'web_passkey_added', user: user.username, ok: true });
        return json({ ok: true }), true;
      }
      if (action === 'passkey' && step && req.method === 'DELETE') {
        if (!auth.deletePasskey(user.id, step)) throw fail(404, 'No such passkey');
        auditLog({ tool: 'web_passkey_removed', user: user.username, ok: true });
        return json({ ok: true }), true;
      }
    }
    throw fail(404, 'Not found');
  } catch (e) {
    json({ error: e.message }, e.status || 400);
    return true;
  }
}
