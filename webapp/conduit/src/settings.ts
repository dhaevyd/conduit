import { startRegistration } from '@simplewebauthn/browser';
import { api, ApiError, showLogin } from './api';
import { $, h, toast, when } from './dom';

interface Account {
  username: string;
  sessions: { current: boolean; createdAt: number; device: string }[];
  users: { id: number; username: string; createdAt: number; self: boolean }[];
  passkeys: { id: string; name: string; site: string; lastUsedAt: number | null }[];
  approval: { mode: string; locked: boolean };
  agentTerminal: boolean;
}

function row(title: string, detail: string, button?: { label: string; run: () => void }) {
  return h('div', { class: 'row' },
    h('div', {}, h('strong', {}, title), h('small', {}, detail)),
    button ? h('button', { class: 'btn danger small', type: 'button', onclick: button.run }, button.label) : null);
}

// "Mozilla/5.0 (…) Chrome/120…" tells nobody anything; name the browser and system.
function device(agent: string) {
  const browser = agent.match(/(Edg|OPR|Firefox|Chrome|Safari)\//)?.[1] ?? 'Browser';
  const system = agent.match(/iPhone|iPad|Android|Mac OS X|Windows|Linux/)?.[0] ?? 'unknown system';
  return `${({ Edg: 'Edge', OPR: 'Opera' } as Record<string, string>)[browser] ?? browser} on ${system.replace('Mac OS X', 'macOS')}`;
}

// Runs an account action, says what happened, and reloads the page's data.
async function act(work: () => Promise<unknown>, done: string) {
  try {
    await work();
    await loadSettings();
    toast(done);
  } catch (e) { toast((e as Error).message, 'error'); }
}

export async function loadSettings() {
  let data: Account;
  try {
    data = await api<Account>('account');
  } catch (e) {
    if ((e as ApiError).status === 401) { await showLogin(); return loadSettings(); }
    return toast((e as Error).message, 'error');
  }
  $('#settings-user').textContent = `Signed in as ${data.username}`;

  $('#passkey-list').replaceChildren(...(data.passkeys.length ? data.passkeys.map((p) =>
    row(p.name, `For ${p.site}. Last used ${when(p.lastUsedAt)}`, { label: 'Remove', run: () => {
      if (confirm(`Remove the passkey "${p.name}"?`)) act(() => api(`account/passkey/${encodeURIComponent(p.id)}`, undefined, 'DELETE'), 'Passkey removed');
    } })) : [h('p', { class: 'quiet' }, 'No passkeys yet.')]));

  $('#session-list').replaceChildren(...data.sessions.map((s) =>
    row(s.current ? `${device(s.device)} (this one)` : device(s.device), `Signed in ${when(s.createdAt)}`)));

  const form = $<HTMLFormElement>('#agent-form');
  (form.elements.namedItem('mode') as RadioNodeList).value = data.approval.mode;
  for (const radio of form.querySelectorAll<HTMLInputElement>('input[name=mode]')) radio.disabled = data.approval.locked;
  $('#approval-locked').hidden = !data.approval.locked;
  (form.elements.namedItem('terminal') as HTMLInputElement).checked = data.agentTerminal;
  form.dataset.mode = data.approval.mode;
  form.dataset.terminal = String(data.agentTerminal);

  $('#user-list').replaceChildren(...data.users.map((u) =>
    row(u.username, u.self ? 'You' : `Added ${when(u.createdAt)}`, u.self ? undefined : { label: 'Remove', run: () => {
      const password = prompt(`Type your password to remove "${u.username}"`);
      if (password) act(() => api(`account/users/${u.id}`, { password }, 'DELETE'), 'User removed');
    } })));
}

function onSubmit(id: string, handler: (form: HTMLFormElement, values: Record<string, string>) => void) {
  const form = $<HTMLFormElement>(id);
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    handler(form, Object.fromEntries(new FormData(form)) as Record<string, string>);
  });
}

function showSection(name: string) {
  for (const s of document.querySelectorAll<HTMLElement>('.settings-section')) s.hidden = s.id !== `settings-${name}`;
  for (const b of document.querySelectorAll<HTMLElement>('[data-section]')) b.classList.toggle('active', b.dataset.section === name);
}

export function initSettings() {
  for (const b of document.querySelectorAll<HTMLElement>('[data-section]')) b.addEventListener('click', () => showSection(b.dataset.section!));
  showSection('agents');

  onSubmit('#password-form', (form, v) => act(async () => { await api('account/password', v); form.reset(); }, 'Password changed'));
  onSubmit('#passkey-form', (form, v) => act(async () => {
    const { id, options } = await api<{ id: string; options: any }>('account/passkey/options', { password: v.password });
    const response = await startRegistration({ optionsJSON: options });
    await api('account/passkey/verify', { id, response, name: v.name });
    form.reset();
  }, 'Passkey added'));
  onSubmit('#agent-form', (form, v) => act(async () => {
    const terminal = v.terminal === 'on';
    const mode = v.mode ?? form.dataset.mode; // disabled radios are not submitted
    if (mode !== form.dataset.mode) await api('account/approval', { mode, password: v.password });
    if (String(terminal) !== form.dataset.terminal) await api('account/agent-terminal', { enabled: terminal, password: v.password });
    (form.elements.namedItem('password') as HTMLInputElement).value = '';
  }, 'Agent access saved'));
  onSubmit('#user-form', (form, v) => act(async () => { await api('account/users', v); form.reset(); }, 'User added'));
  $('#btn-sign-out-others').addEventListener('click', () => act(() => api('account/sign-out-others', {}), 'Other devices signed out'));
  $('#btn-logout').addEventListener('click', async () => { await api('logout', {}); location.reload(); });
}
