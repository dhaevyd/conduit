import { startAuthentication } from '@simplewebauthn/browser';
import { $, banner } from './dom';

const BASE = window.MCP_API_URL || '';
export const apiBase = BASE;

export class ApiError extends Error {
  constructor(message: string, readonly status: number) { super(message); }
}

export async function api<T = unknown>(path: string, body?: unknown, method = body === undefined ? 'GET' : 'POST'): Promise<T> {
  const r = await fetch(`${BASE}/api/${path}`, {
    method,
    headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new ApiError((data as { error?: string }).error || `HTTP ${r.status}`, r.status);
  return data as T;
}

// '' when logged in, 'login' when a login is needed, otherwise what went wrong.
async function sessionCheck(): Promise<string> {
  try {
    const r = await fetch(`${BASE}/api/session`);
    if (r.status === 401) return 'login';
    return r.ok ? '' : `HTTP ${r.status}`;
  } catch (e) {
    return (e as Error).message;
  }
}

let waiters: Array<() => void> = [];
let setupNeeded = false;

export async function showLogin(): Promise<void> {
  const overlay = $('#login-overlay');
  const waiting = new Promise<void>((resolve) => waiters.push(resolve));
  if (overlay.hidden) {
    ({ setupNeeded } = await api<{ setupNeeded: boolean }>('session-info').catch(() => ({ setupNeeded: false })));
    $('#login-title').textContent = setupNeeded ? 'Create your Conduit account' : 'Log in to Conduit';
    $('#login-submit').textContent = setupNeeded ? 'Create account' : 'Log in';
    $('#login-code-group').hidden = !setupNeeded;
    $<HTMLInputElement>('#login-code').required = setupNeeded;
    $<HTMLInputElement>('#login-password').autocomplete = setupNeeded ? 'new-password' : 'current-password';
    $('#login-passkey').hidden = setupNeeded || !window.PublicKeyCredential;
    overlay.hidden = false;
    $(setupNeeded ? '#login-code' : '#login-user').focus();
  }
  return waiting;
}

function signedIn() {
  $<HTMLFormElement>('#login-form').reset();
  $('#login-overlay').hidden = true;
  waiters.splice(0).forEach((resolve) => resolve());
}

/** Resolves once there is a valid session. */
export async function ensureSession() {
  let reason: string;
  while ((reason = await sessionCheck())) {
    if (reason === 'login') { banner(''); await showLogin(); continue; }
    banner(`Cannot reach the Conduit API: ${reason}. Retrying…`);
    await new Promise((r) => setTimeout(r, 3000));
  }
  banner('');
}

export function initLogin() {
  const error = $('#login-error');
  $('#login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    error.textContent = '';
    const username = $<HTMLInputElement>('#login-user').value.trim();
    const password = $<HTMLInputElement>('#login-password').value;
    try {
      if (setupNeeded) await api('setup', { code: $<HTMLInputElement>('#login-code').value, username, password });
      else await api('login', { username, password });
      signedIn();
    } catch (err) { error.textContent = (err as Error).message; }
  });
  $('#login-passkey').addEventListener('click', async () => {
    error.textContent = '';
    try {
      const { id, options } = await api<{ id: string; options: any }>('passkey/login/options', {});
      const response = await startAuthentication({ optionsJSON: options });
      await api('passkey/login/verify', { id, response });
      signedIn();
    } catch (err) { error.textContent = (err as Error).message; }
  });
}
