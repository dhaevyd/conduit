import { api, ApiError } from './api';
import { $, h, toast } from './dom';

export interface Host {
  id: string;
  label: string;
  host: string;
  port: number;
  user: string;
  keyPath?: string;
  hasPassword?: boolean;
  hostKey?: string;
}

export let hosts: Host[] = [];
let editing: string | null = null;
let onOpen: (host: Host) => void = () => {};

const input = (id: string) => $<HTMLInputElement>(`#host-${id}`);

export async function loadHosts() {
  try {
    ({ hosts } = await api<{ hosts: Host[] }>('hosts'));
  } catch (e) {
    hosts = [];
    toast(`Could not load hosts: ${(e as Error).message}`, 'error');
  }
  render();
}

function render() {
  const list = $('#host-list');
  if (!hosts.length) {
    list.replaceChildren(h('div', { class: 'empty' },
      h('strong', {}, 'No hosts yet'),
      h('p', {}, 'Add an SSH server to open terminals on it and let agents work on it.'),
      h('button', { class: 'btn primary', type: 'button', onclick: () => showForm(null) }, 'Add host')));
    return;
  }
  list.replaceChildren(...hosts.map((host) => {
    const status = h('span', { class: 'status', 'data-state': 'checking' }, 'checking');
    ping(host, status);
    return h('div', { class: 'host', 'data-id': host.id },
      h('div', { class: 'host-name' }, h('strong', {}, host.label), h('code', {}, `${host.user}@${host.host}:${host.port}`)),
      status,
      h('span', { class: 'host-auth' }, host.keyPath ? 'SSH key' : host.hasPassword ? 'Saved password' : 'No saved login'),
      h('div', { class: 'actions' },
        h('button', { class: 'btn primary', type: 'button', onclick: () => onOpen(host) }, 'Open terminal'),
        h('button', { class: 'btn', type: 'button', onclick: () => showForm(host) }, 'Edit'),
        h('button', { class: 'btn danger', type: 'button', onclick: () => remove(host) }, 'Delete')));
  }));
}

async function ping(host: Host, el: HTMLElement) {
  const r = await api<{ reachable: boolean; latencyMs: number }>(`hosts/${encodeURIComponent(host.id)}/ping`)
    .catch(() => ({ reachable: false, latencyMs: 0 }));
  el.dataset.state = r.reachable ? 'up' : 'down';
  el.textContent = r.reachable ? `Up, ${r.latencyMs} ms` : 'Unreachable';
}

function showForm(host: Host | null) {
  editing = host?.id ?? null;
  $('#host-title').textContent = host ? `Edit ${host.label}` : 'Add host';
  input('label').value = host?.label ?? '';
  input('host').value = host?.host ?? '';
  input('port').value = String(host?.port ?? 22);
  input('user').value = host?.user ?? '';
  input('key').value = host?.keyPath ?? '';
  input('password').value = '';
  input('password').placeholder = host?.hasPassword ? 'Saved. Leave blank to keep it' : '';
  input('clear-pw').checked = false;
  $('#host-clear-pw-wrap').hidden = !host?.hasPassword;
  input('forget-key').checked = false;
  $('#host-forget-key-wrap').hidden = !host?.hostKey;
  $('#host-fingerprint').textContent = host?.hostKey ? `Pinned key ${host.hostKey}` : '';
  $('#host-error').textContent = '';
  $<HTMLDialogElement>('#host-dialog').showModal();
}

async function remove(host: Host) {
  if (!confirm(`Delete ${host.label}?`)) return;
  try { await api(`hosts/${encodeURIComponent(host.id)}`, undefined, 'DELETE'); }
  catch (e) { toast((e as ApiError).message, 'error'); }
  loadHosts();
}

export function initHosts(open: (host: Host) => void) {
  onOpen = open;
  const dialog = $<HTMLDialogElement>('#host-dialog');
  $('#btn-add-host').addEventListener('click', () => showForm(null));
  $('#host-cancel').addEventListener('click', () => dialog.close());
  $('#host-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    $('#host-error').textContent = '';
    const payload: Record<string, unknown> = {
      label: input('label').value.trim(),
      host: input('host').value.trim(),
      port: Number(input('port').value) || 22,
      user: input('user').value.trim(),
      keyPath: input('key').value.trim(), // empty clears it
    };
    if (input('clear-pw').checked) payload.password = '';
    else if (input('password').value) payload.password = input('password').value;
    if (input('forget-key').checked) payload.hostKey = '';
    try {
      await api(editing ? `hosts/${encodeURIComponent(editing)}` : 'hosts', payload, editing ? 'PUT' : 'POST');
      dialog.close();
      loadHosts();
    } catch (err) { $('#host-error').textContent = `Could not save: ${(err as Error).message}`; }
  });
}
