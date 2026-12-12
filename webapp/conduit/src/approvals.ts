import { api, ApiError, showLogin } from './api';
import { $, h, toast, when } from './dom';
import { hosts } from './hosts';

interface Request { id: string; tool: string; args: Record<string, unknown>; description: string; requestedAt: string }
interface Entry {
  ts: string; tool: string; ok?: boolean; outcome?: string; approved?: boolean; by?: string; user?: string;
  host_id?: string; command?: string; script?: string; text?: string; path?: string; container?: string;
  service?: string; exitCode?: number; error?: string;
}

const hostName = (id: unknown) => hosts.find((x) => x.id === id)?.label ?? (typeof id === 'string' ? id.slice(0, 8) : '');
// The part of a call that says what it will do, shown large.
const MAIN = ['command', 'script', 'text', 'content', 'patch', 'path', 'action'];

let shown = '';
let known = new Set<string>();
let openView: () => void = () => {};

async function decide(id: string, approve: boolean) {
  try {
    await api(`approvals/${id}`, { approve });
    toast(approve ? 'Approved' : 'Denied');
  } catch (e) {
    // A proxy that adds the API key still needs a person signed in to decide.
    if ((e as ApiError).status === 401) await showLogin();
    else toast((e as Error).message, 'error');
  }
  poll();
}

function card(q: Request) {
  const main = MAIN.find((k) => typeof q.args[k] === 'string');
  const rest = Object.entries(q.args).filter(([k]) => k !== main && k !== 'host_id');
  return h('article', { class: 'request' },
    h('header', {},
      h('strong', {}, q.args.host_id ? hostName(q.args.host_id) : 'Conduit'),
      h('code', {}, q.tool),
      h('time', {}, when(q.requestedAt))),
    main ? h('pre', { class: 'command' }, String(q.args[main])) : h('p', {}, q.description),
    rest.length ? h('dl', {}, ...rest.flatMap(([k, v]) =>
      [h('dt', {}, k), h('dd', {}, typeof v === 'string' ? v : JSON.stringify(v))])) : null,
    h('div', { class: 'actions' },
      h('button', { class: 'btn primary', type: 'button', onclick: () => decide(q.id, true) }, 'Approve'),
      h('button', { class: 'btn danger', type: 'button', onclick: () => decide(q.id, false) }, 'Deny')));
}

async function poll() {
  const data = await api<{ requests: Request[] }>('approvals').catch(() => null);
  if (!data) return;
  const { requests } = data;
  const count = requests.length;
  for (const badge of document.querySelectorAll<HTMLElement>('.badge')) {
    badge.textContent = String(count);
    badge.hidden = !count;
  }
  document.title = count ? `(${count}) Conduit` : 'Conduit';

  const fresh = requests.find((q) => !known.has(q.id));
  known = new Set(requests.map((q) => q.id));
  if (fresh && $('#view-approvals').hidden) {
    toast(`Waiting for approval: ${fresh.description}`.slice(0, 160), 'ok', { label: 'Review', run: openView });
  }

  const key = requests.map((q) => q.id).join();
  if (key === shown && $('#pending').childElementCount) return; // keep scroll position while reading
  shown = key;
  $('#pending').replaceChildren(...(count ? requests.map(card)
    : [h('p', { class: 'quiet' }, 'Nothing is waiting. Read-only commands run on their own; changes show up here.')]));
  loadActivity();
}

function state(e: Entry): [string, string] {
  if (e.tool === 'dashboard_approval') return e.approved ? ['Approved', 'up'] : ['Denied', 'down'];
  if (e.outcome === 'not_run_needs_approval') return ['Held', 'checking'];
  return e.ok ? ['Done', 'up'] : ['Failed', 'down'];
}

export async function loadActivity() {
  if ($('#view-approvals').hidden) return;
  const data = await api<{ entries: Entry[] }>('activity').catch(() => null);
  if (!data) return;
  $('#activity').replaceChildren(...data.entries.filter((e) => e.tool !== 'dashboard_approval').map((e) => {
    const [label, kind] = state(e);
    const detail = e.command ?? e.script ?? e.text ?? e.path ?? e.container ?? e.service ?? e.user ?? '';
    return h('tr', {},
      h('td', {}, when(e.ts)),
      h('td', {}, hostName(e.host_id)),
      h('td', {}, h('code', {}, e.tool)),
      h('td', { class: 'detail', title: detail }, detail),
      h('td', {}, h('span', { class: 'status', 'data-state': kind }, label)));
  }));
}

export function initApprovals(show: () => void) {
  openView = show;
}
export function startPolling() {
  poll();
  setInterval(() => { poll(); }, 3000);
}
export const refreshApprovals = () => { shown = ''; return poll(); };
