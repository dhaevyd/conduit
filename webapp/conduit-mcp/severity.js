// A hint for the person approving, not a security control: approval is still
// required whatever this says. When unsure it answers MEDIUM, never LOW.
import { isReadOnly } from './classify.js';

const word = (names) => new RegExp(`(?:^|[\\s;&|(\`'"/])(?:${names})(?=$|[\\s;&|)\`'".])`, 'i');

// First match wins.
const HIGH = [
  ['deletes things', word('rm|rmdir|unlink|shred|truncate|wipefs|prune')],
  ['deletes things', /\bfind\b.*\s-delete\b|\bkubectl\b.*\bdelete\b|\bdocker\b.*\b(rm|rmi|down)\b|\bgit\b.*\b(clean|reset\s+--hard)\b|\b(apt|apt-get|apk|opkg|dnf|yum)\b.*\b(remove|purge|del|autoremove)\b|\bdrop\s+(table|database)\b/i],
  ['rewrites history', /\bgit\b.*\bpush\b.*(\s--force|\s-f\b|\s--delete\b)/i],
  ['disks', word('dd|mkfs(\\.\\w+)?|fdisk|sfdisk|parted|cryptsetup')],
  ['takes the host down', word('reboot|shutdown|poweroff|halt|init\\s+[06]')],
  ['stops services', /\b(systemctl|service)\b.*\b(stop|disable|mask)\b|\bkubectl\b.*\b(drain|cordon|scale)\b/i],
  ['kills processes', word('kill|pkill|killall')],
  ['runs as root', word('sudo|su|doas')],
  ['network or firewall', word('iptables|nft|ufw|firewall-cmd|ifdown')],
  ['users or permissions', /\b(passwd|useradd|userdel|usermod|visudo|chpasswd)\b|\b(chmod|chown)\b.*\s-\w*R/],
  ['pipes into a shell', /\|\s*(ba|z|da)?sh\b/],
  ['writes to system files', />\s*\/(etc|boot|dev(?!\/null))\b|\btee\b.*\s\/(etc|boot)\//],
];

const SENSITIVE_PATH = /^\/(etc|boot|usr|lib|bin|sbin)(\/|$)|\/\.ssh(\/|$)|authorized_keys|crontab/;

const tag = (level, why) => ({ level, why, label: `${{ LOW: '🟢', MEDIUM: '🟡', HIGH: '🔴' }[level]} ${level}${why ? ` (${why})` : ''}` });

export function severity(tool, args = {}) {
  if (['delete_file', 'remove_path'].includes(tool)) return tag('HIGH', 'deletes things');
  if (tool === 'kill_process') return tag('HIGH', 'kills processes');
  if (tool === 'service_action' && ['stop', 'disable'].includes(args.action)) return tag('HIGH', 'stops services');
  if (tool === 'git_branch' && /delete/i.test(args.action ?? '')) return tag('HIGH', 'deletes things');
  if (tool === 'docker_compose' && /^\s*(down|rm)\b/.test(args.action ?? '')) return tag('HIGH', 'deletes things');

  // Whatever will be executed or typed.
  const code = [args.command, args.script, args.text, tool === 'docker_compose' ? args.action : null]
    .filter((v) => typeof v === 'string').join('\n');
  const hit = code && HIGH.find(([, re]) => re.test(code));
  if (hit) return tag('HIGH', hit[0]);

  const paths = [args.path, args.remote_path, args.to, args.from, args.cwd].filter((v) => typeof v === 'string');
  if (/^(write|edit|append|patch|upload)_|^(move|copy)_path$/.test(tool) && paths.some((p) => SENSITIVE_PATH.test(p))) {
    return tag('HIGH', 'changes system files');
  }

  if (['make_directory', 'git_add', 'git_commit'].includes(tool)) return tag('LOW');
  // Held only because it uses a plain variable, e.g. `echo $SHELL`.
  if (typeof args.command === 'string' && isReadOnly(args.command.replace(/\$\{?[A-Za-z_]\w*\}?/g, 'x'))) return tag('LOW', 'only reads');
  return tag('MEDIUM', 'changes something');
}
