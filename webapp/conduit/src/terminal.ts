import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import { WebLinksAddon } from '@xterm/addon-web-links';
import { api, apiBase, ensureSession } from './api';
import { $, h, toast } from './dom';
import { THEME } from './theme';
import type { Host } from './hosts';

const MAX_SLOTS = Number(window.MAX_SLOTS) || 10;

interface Tab {
  id: string;
  slot: number;
  label: string;
  term: Terminal;
  fit: FitAddon;
  pane: HTMLElement;
  dispose: () => void;
}

const tabs: Tab[] = [];
let activeId: string | null = null;
let nextShell = 1;
let fontSize = 14;

const active = () => tabs.find((t) => t.id === activeId);
export const hasTabs = () => tabs.length > 0;
export const refit = () => active()?.fit.fit();

// Tells the server which tab is in front, so agents can ask for "the active tab".
function report() {
  api('active-tab', { slot: active()?.slot ?? null, tabs: tabs.map(({ slot, label }) => ({ slot, label })) }).catch(() => {});
}

function shQuote(s: string) { return `'${String(s).replace(/'/g, `'\\''`)}'`; }
function sshCommandFor(host: Host) {
  const parts = ['ssh'];
  if (host.port && Number(host.port) !== 22) parts.push('-p', String(Number(host.port)));
  if (host.keyPath) parts.push('-i', shQuote(host.keyPath));
  parts.push('--', shQuote(`${host.user}@${host.host}`));
  return parts.join(' ') + '\r';
}

// ttyd protocol. To the server: first a plain JSON hello, then '0'+input or
// '1'+resize. From the server: '0'+output, '1' title, '2' preferences.
function connectTtyd(slot: number, term: Terminal, fit: FitAddon, pane: HTMLElement, host: Host | null, autoPassword: string | null) {
  const base = (apiBase || location.origin).replace(/^http/, 'ws');
  // A host tab asks for a new tmux window, so the ssh command is never typed
  // into whatever an earlier tab left running in this slot.
  let initialCommand = host ? sshCommandFor(host) : null;
  let fresh = Boolean(host);
  let ws: WebSocket;
  let dead = false;
  let pwTail = '';
  let pw = autoPassword; // held in memory only; cleared after one use
  const td = new TextDecoder();

  function connect() {
    ws = new WebSocket(`${base}/ttyd/${slot}/ws${fresh ? '?arg=fresh' : ''}`, ['tty']); // ttyd stays silent without it
    fresh = false;
    ws.binaryType = 'arraybuffer';

    ws.onopen = () => {
      ws.send(JSON.stringify({ AuthToken: '', columns: term.cols, rows: term.rows }));
      if (initialCommand) {
        const command = initialCommand;
        initialCommand = null; // never again after a reconnect
        setTimeout(() => ws.readyState === 1 && ws.send('0' + command), 700);
        setTimeout(() => { pw = null; }, 30000);
      }
    };

    ws.onmessage = ({ data }: MessageEvent<string | ArrayBuffer>) => {
      const bytes = typeof data === 'string' ? null : new Uint8Array(data);
      const kind = bytes ? String.fromCharCode(bytes[0]) : (data as string)[0];
      if (kind !== '0') return;
      const output = bytes ? bytes.subarray(1) : (data as string).slice(1);
      term.write(output);
      if (pw && host) {
        pwTail = (pwTail + (typeof output === 'string' ? output : td.decode(output))).slice(-600);
        // Answer only this host's own OpenSSH prompt, not any "password:".
        const plain = pwTail.replace(/\x1b\[[0-9;?]*[A-Za-z]/g, '').replace(/[\r\n]/g, '');
        const who = `${host.user}@${host.host}`;
        if (plain.includes(`${who}'s password:`) || plain.includes(`(${who}) Password:`)) {
          ws.send('0' + pw + '\r');
          pw = null;
          pwTail = '';
        }
      }
    };

    ws.onclose = async () => {
      if (dead) return;
      pw = null;
      term.writeln('\r\n\x1b[33m[conduit] disconnected, reconnecting…\x1b[0m');
      await ensureSession(); // an expired login shows the form and waits
      if (!dead) setTimeout(connect, 2000);
    };
    ws.onerror = () => ws.close();
  }
  connect();

  term.onData((d) => { if (ws.readyState === 1) ws.send('0' + d); });
  const observer = new ResizeObserver(() => {
    if (!pane.offsetWidth) return; // hidden: keep the last real size
    fit.fit();
    if (ws.readyState === 1) ws.send('1' + JSON.stringify({ columns: term.cols, rows: term.rows }));
  });
  observer.observe(pane);

  return () => { dead = true; pw = null; observer.disconnect(); ws.close(); };
}

// A host with a saved password gets it typed at the SSH prompt.
async function savedPassword(host: Host | null) {
  if (!host || host.keyPath || !host.hasPassword) return null;
  return api<{ password: string | null }>(`hosts/${encodeURIComponent(host.id)}/password`)
    .then((r) => r.password, () => null);
}

export async function openTab(host: Host | null = null) {
  const password = await savedPassword(host);
  const used = new Set(tabs.map((t) => t.slot));
  const slot = Array.from({ length: MAX_SLOTS }, (_, i) => i + 1).find((n) => !used.has(n));
  if (!slot) return toast(`All ${MAX_SLOTS} tabs are open. Close one first.`, 'error');

  const id = `tab-${Date.now()}`;
  const label = host ? host.label : `shell ${nextShell++}`;
  const pane = h('div', { class: 'term-pane active' });
  $('#terminal-area').append(pane);

  const term = new Terminal({
    theme: THEME, fontSize, lineHeight: 1.2, cursorBlink: true, scrollback: 10000, macOptionIsMeta: true,
    fontFamily: '"JetBrains Mono", "Cascadia Code", "Fira Code", monospace',
  });
  const fit = new FitAddon();
  term.loadAddon(fit);
  term.loadAddon(new WebLinksAddon());
  term.open(pane);
  fit.fit();
  term.textarea?.addEventListener('focus', () => showKeyBar(true));
  term.textarea?.addEventListener('blur', () => setTimeout(() => showKeyBar(false), 150));
  pane.addEventListener('touchend', () => term.focus(), { passive: true });

  const dispose = connectTtyd(slot, term, fit, pane, host, password);
  tabs.push({ id, slot, label, term, fit, pane, dispose });
  switchTab(id);
}

function closeTab(id: string) {
  const i = tabs.findIndex((t) => t.id === id);
  if (i < 0) return;
  const [tab] = tabs.splice(i, 1);
  tab.dispose();
  tab.term.dispose();
  tab.pane.remove();
  if (activeId === id) {
    activeId = null;
    if (tabs.length) return switchTab(tabs[Math.max(0, i - 1)].id);
  }
  renderTabs();
  report();
}

function switchTab(id: string) {
  activeId = id;
  for (const t of tabs) t.pane.classList.toggle('active', t.id === id);
  const tab = active();
  if (!tab) return;
  tab.fit.fit();
  tab.term.focus();
  renderTabs();
  report();
}

function renderTabs() {
  const list = $('#tabs');
  list.replaceChildren(...tabs.map((tab) =>
    h('div', { class: `tab${tab.id === activeId ? ' active' : ''}`, title: `Terminal tab ${tab.slot}`, onclick: () => switchTab(tab.id) },
      h('span', { class: 'tab-slot' }, String(tab.slot)),
      h('span', {}, tab.label),
      h('button', { class: 'tab-close', type: 'button', 'aria-label': `Close ${tab.label}`,
        onclick: (e: Event) => { e.stopPropagation(); closeTab(tab.id); } }, '✕'))));
}

// ── Mobile key bar and gestures ──
function showKeyBar(show: boolean) {
  const bar = $('#kbd-bar');
  bar.classList.toggle('open', show && window.innerWidth <= 768);
  placeKeyBar();
}
function placeKeyBar() {
  const vv = window.visualViewport;
  if (!vv) return;
  const keyboard = window.innerHeight - (vv.offsetTop + vv.height);
  $('#kbd-bar').style.bottom = keyboard > 10 ? `${keyboard}px` : '0px';
}
function setFontSize(n: number) {
  fontSize = Math.max(9, Math.min(24, n));
  $('#kb-font-label').textContent = String(fontSize);
  for (const t of tabs) { t.term.options.fontSize = fontSize; t.fit.fit(); }
}
const paste = async () => {
  try { active()?.term.paste(await navigator.clipboard.readText()); } catch { /* not allowed */ }
};

export function initTerminal() {
  $('#btn-new-tab').addEventListener('click', () => openTab());
  window.addEventListener('focus', report);
  document.addEventListener('keydown', (e) => {
    if (e.ctrlKey && e.shiftKey && e.key === 'T') { e.preventDefault(); openTab(); }
    if (e.ctrlKey && e.shiftKey && e.key === 'W') { e.preventDefault(); if (activeId) closeTab(activeId); }
    if (e.ctrlKey && e.key >= '1' && e.key <= '9') {
      const tab = tabs[Number(e.key) - 1];
      if (tab) { e.preventDefault(); switchTab(tab.id); }
    }
  });

  window.visualViewport?.addEventListener('resize', placeKeyBar);
  window.visualViewport?.addEventListener('scroll', placeKeyBar);

  // Sticky Ctrl: the next letter typed is sent as a control character.
  const ctrl = $('#kb-ctrl');
  ctrl.addEventListener('click', () => {
    const tab = active();
    if (!tab) return;
    const armed = ctrl.classList.toggle('armed');
    if (!armed) return;
    tab.term.textarea?.addEventListener('keydown', (e) => {
      if (e.key.length === 1) {
        e.preventDefault();
        tab.term.paste(String.fromCharCode(e.key.toUpperCase().charCodeAt(0) & 0x1f));
      }
      ctrl.classList.remove('armed');
    }, { capture: true, once: true });
  });

  const SEQUENCES: Record<string, string> = {
    Tab: '\t', Esc: '\x1b', '↑': '\x1b[A', '↓': '\x1b[B', '←': '\x1b[D', '→': '\x1b[C',
    Home: '\x1b[H', End: '\x1b[F', Del: '\x7f', '|': '|', '/': '/', '~': '~', '-': '-',
  };
  $('#kb-keys').replaceChildren(...Object.entries(SEQUENCES).map(([name, seq]) =>
    h('button', { class: 'kb-btn', type: 'button', onclick: () => { active()?.term.paste(seq); active()?.term.focus(); } }, name)));
  $('#kb-paste').addEventListener('click', paste);
  $('#kb-font-up').addEventListener('click', () => setFontSize(fontSize + 1));
  $('#kb-font-down').addEventListener('click', () => setFontSize(fontSize - 1));

  // Swipe switches tabs, pinch zooms, long press copies, two-finger tap pastes.
  const area = $('#terminal-area');
  let x = 0, y = 0, pinch = 0, pinchSize = 14, twoFingers = 0;
  let longPress: number | undefined;
  const distance = (t: TouchList) => Math.hypot(t[0].clientX - t[1].clientX, t[0].clientY - t[1].clientY);
  area.addEventListener('touchstart', (e) => {
    x = e.touches[0].clientX; y = e.touches[0].clientY;
    if (e.touches.length === 2) { pinch = distance(e.touches); pinchSize = fontSize; twoFingers = Date.now(); }
    if (e.touches.length === 1) {
      longPress = window.setTimeout(async () => {
        const selection = active()?.term.getSelection();
        if (selection) { await navigator.clipboard?.writeText(selection); toast('Copied'); }
      }, 500);
    }
  }, { passive: true });
  area.addEventListener('touchmove', (e) => {
    clearTimeout(longPress);
    if (e.touches.length === 2 && pinch) setFontSize(Math.round(pinchSize * distance(e.touches) / pinch));
  }, { passive: true });
  area.addEventListener('touchend', (e) => {
    clearTimeout(longPress);
    if (e.changedTouches.length === 2 && Date.now() - twoFingers < 300) { paste(); return; }
    const dx = e.changedTouches[0].clientX - x;
    const dy = e.changedTouches[0].clientY - y;
    if (Math.abs(dx) < 60 || Math.abs(dy) > Math.abs(dx) * 0.8) return;
    const i = tabs.findIndex((t) => t.id === activeId);
    const next = tabs[i + (dx < 0 ? 1 : -1)];
    if (next) switchTab(next.id);
  }, { passive: true });
}
