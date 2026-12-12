import '@xterm/xterm/css/xterm.css';
import '@fontsource/inter/400.css';
import '@fontsource/inter/500.css';
import '@fontsource/inter/600.css';
import '@fontsource/jetbrains-mono/400.css';
import '@fontsource/jetbrains-mono/500.css';
import './styles.css';
import { ensureSession, initLogin } from './api';
import { initApprovals, refreshApprovals, startPolling } from './approvals';
import { $, banner } from './dom';
import { initHosts, loadHosts } from './hosts';
import { initSettings, loadSettings } from './settings';
import { hasTabs, initTerminal, openTab, refit } from './terminal';

function switchView(name: string) {
  for (const view of document.querySelectorAll<HTMLElement>('.view')) view.hidden = view.id !== `view-${name}`;
  for (const b of document.querySelectorAll<HTMLElement>('[data-view]')) b.classList.toggle('active', b.dataset.view === name);
  if (name === 'terminal') refit();
  if (name === 'hosts') loadHosts();
  if (name === 'approvals') refreshApprovals();
  if (name === 'settings') loadSettings();
}

window.addEventListener('error', (e) => banner(`Something broke: ${e.message}`));
window.addEventListener('unhandledrejection', (e) => banner(`Something broke: ${e.reason?.message ?? e.reason}`));

initLogin();
initTerminal();
initSettings();
initApprovals(() => switchView('approvals'));
initHosts((host) => { switchView('terminal'); openTab(host); });
for (const b of document.querySelectorAll<HTMLElement>('[data-view]')) b.addEventListener('click', () => switchView(b.dataset.view!));
$('#mob-new-tab').addEventListener('click', () => { switchView('terminal'); openTab(); });

// Everything needs a session, so wait for one first.
await ensureSession();
await loadHosts();
if (!hasTabs()) await openTab();
startPolling();
