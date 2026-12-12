import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { getSetting } from './auth.js';
import { clampInt } from './util.js';

// The web UI's tabs are tmux sessions "tab-N" in this container.
const run = promisify(execFile);
const tmux = async (...args) => (await run('tmux', args, { maxBuffer: 8 * 1024 * 1024 })).stdout;

export const KEYS = {
  Enter: '\r', Tab: '\t', Escape: '\x1b', 'C-c': '\x03', 'C-d': '\x04', 'C-z': '\x1a', 'C-u': '\x15',
  Up: '\x1b[A', Down: '\x1b[B', Right: '\x1b[C', Left: '\x1b[D',
};

export const terminalAccess = () => getSetting('agent_terminal') !== 'off';

let active = null;
const labels = new Map(); // slot -> label shown in the UI
export function setActiveTab({ slot, tabs = [] }) {
  labels.clear();
  for (const t of tabs.slice(0, 100)) {
    if (Number.isInteger(t?.slot)) labels.set(t.slot, String(t.label ?? '').slice(0, 80));
  }
  active = Number.isInteger(slot) && labels.has(slot) ? slot : null;
}

function allow() {
  if (!terminalAccess()) throw new Error('The operator has turned off agent access to terminal tabs (Settings, Agents)');
}
// "=name:" means exactly this session, its current window.
const target = (slot) => `=tab-${slot}:`;

export async function listTerminals() {
  allow();
  const out = await tmux('list-panes', '-a', '-f', '#{&&:#{window_active},#{pane_active}}', '-F',
    '#{session_name}|#{pane_current_command}|#{pane_current_path}');
  const rows = out.split('\n').filter((l) => l.startsWith('tab-')).map((l) => {
    // tmux mangles tabs outside a UTF-8 locale; the path goes last as it may hold "|".
    const [name, command, ...rest] = l.split('|');
    const path = rest.join('|');
    const slot = Number(name.slice(4));
    const open = labels.has(slot) ? `open as "${labels.get(slot)}"` : 'not open in the UI';
    return { slot, line: `${slot}${slot === active ? ' *' : ''}  ${open}  running: ${command}  in: ${path}` };
  }).sort((a, b) => a.slot - b.slot);
  return ['Tabs (* = active):', ...rows.map((r) => r.line)].join('\n');
}

export async function readTerminal(slot, lines) {
  allow();
  const tab = slot ?? active;
  if (!tab) throw new Error('No tab is active in the web UI. Use list_terminal_tabs and pass a tab number.');
  const out = await tmux('capture-pane', '-p', '-J', '-t', target(tab), '-S', `-${clampInt(lines, 200, 1, 5000)}`);
  return `[tab ${tab}${tab === active ? ', active' : ''}]\n${out.replace(/\s+$/, '')}`;
}

export async function sendTerminal(slot, { text = '', enter = false, key } = {}) {
  allow();
  // Bytes go through as hex, so nothing in them is read as a tmux key name.
  const bytes = Buffer.from(text + (enter ? '\r' : '') + (key ? KEYS[key] : ''));
  for (let i = 0; i < bytes.length; i += 512) {
    await tmux('send-keys', '-t', target(slot), '-H', ...[...bytes.subarray(i, i + 512)].map((b) => b.toString(16)));
  }
  await new Promise((r) => setTimeout(r, 500));
  return readTerminal(slot, 40);
}
