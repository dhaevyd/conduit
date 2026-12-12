// Decides whether a shell command only reads. It is an allow list: anything the
// parser does not fully understand, or does not know to be harmless, is treated
// as a change and goes to approval.

// Splits a command line into simple commands of words. Returns null for
// anything that could run or write something not visible in the words.
export function parse(source) {
  const src = String(source).replace(/\\\n/g, '');
  if (/[^\n\t\x20-\x7e -￿]/.test(src)) return null;
  const commands = [];
  let words = [];
  let word = null; // { text, glob }
  const add = (c, glob = false) => {
    word ??= { text: '', glob: false };
    word.text += c;
    word.glob ||= glob;
  };
  const endWord = () => { if (word) words.push(word); word = null; };
  const endCommand = () => { endWord(); if (words.length) commands.push(words); words = []; };

  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (c === "'") {
      const end = src.indexOf("'", i + 1);
      if (end < 0) return null;
      add(src.slice(i + 1, end));
      i = end;
    } else if (c === '"') {
      add('');
      for (i++; i < src.length && src[i] !== '"'; i++) {
        if ('$`!'.includes(src[i])) return null;
        if (src[i] === '\\' && '"\\$`'.includes(src[i + 1])) i++;
        add(src[i]);
      }
      if (i >= src.length) return null;
    } else if (c === '\\') {
      if (i + 1 >= src.length || src[i + 1] === '\n') return null;
      add(src[++i]);
    } else if (c === ' ' || c === '\t') {
      endWord();
    } else if (c === '>' || c === '&') {
      // The only redirections allowed throw output away or merge the streams.
      const rest = src.slice(i);
      const fd = word && /^[12]$/.test(word.text) ? word.text : '';
      const m = rest.match(/^(?:&>|>)\s*\/dev\/null(?![^\s;|&])/) || (fd === '2' && rest.match(/^>&1(?![^\s;|&])/));
      if (m) {
        if (fd) word = null; else endWord();
        i += m[0].length - 1;
      } else if (rest.startsWith('&&')) {
        endCommand();
        i++;
      } else return null;
    } else if (c === '|') {
      if (src[i + 1] === '&') return null;
      endCommand();
      if (src[i + 1] === '|') i++;
    } else if (c === ';' || c === '\n') {
      endCommand();
    } else if ('$`!(){}<'.includes(c) || (c === '#' && !word)) {
      return null;
    } else {
      add(c, '*?['.includes(c));
    }
  }
  endCommand();
  return commands;
}

// GNU tools accept any unambiguous prefix of a long option, so "--out" counts
// as "--output".
function uses(args, { short = '', long = [] }) {
  return args.some((a) => {
    if (a.startsWith('--')) {
      const name = a.slice(2).split('=')[0];
      return name !== '' && long.some((l) => l.startsWith(name));
    }
    return a.startsWith('-') && [...short].some((s) => a.slice(1).includes(s));
  });
}
const without = (rules) => (args) => !uses(args, rules);
const operands = (args) => args.filter((a) => !a.startsWith('-'));
const oneOf = (...names) => (args) => names.includes(args[0]);
const onlyFlags = (re) => (args) => args.every((a) => re.test(a));
const any = () => true;

// First argument is a sub-command from the table; its rule checks the rest.
const sub = (table) => (args) => Object.hasOwn(table, args[0]) && table[args[0]](args.slice(1));

const gitRead = without({ long: ['output', 'open-files-in-pager', 'ext-diff', 'textconv'] });
const GIT = sub({
  status: gitRead, log: gitRead, diff: gitRead, show: gitRead, blame: gitRead, shortlog: gitRead,
  'rev-parse': any, describe: any, 'ls-files': any, 'ls-tree': any,
  branch: onlyFlags(/^(-a|-r|-v|-vv|--all|--list|--show-current|--remotes|--verbose)$/),
  tag: onlyFlags(/^(-l|--list|-n\d*)$/),
  remote: (a) => a.length === 0 || (a.length === 1 && a[0] === '-v') || a[0] === 'get-url' || (a[0] === 'show' && a.length === 2),
  stash: (a) => a[0] === 'list' || (a[0] === 'show' && gitRead(a)),
  config: (a) => (a[0] === '--get' && a.length === 2) || (a[0] === '--list' && a.length === 1) || (a[0] === '-l' && a.length === 1),
});

const COMPOSE = sub({ ps: any, logs: any, ls: any, images: any, top: any, config: without({ short: 'o', long: ['output'] }) });
const DOCKER_TOP = sub({
  ps: any, images: any, logs: any, inspect: any, version: any, info: any, port: any, diff: any, history: any, top: any,
  stats: (a) => a.includes('--no-stream'),
  network: oneOf('ls', 'inspect'), volume: oneOf('ls', 'inspect'),
  container: oneOf('ls', 'inspect', 'logs', 'top', 'port'),
  image: oneOf('ls', 'inspect', 'history'),
  system: oneOf('df'),
});
const DOCKER = (args) => {
  if (args[0] !== 'compose') return DOCKER_TOP(args);
  let i = 1;
  while (['-f', '--file', '-p', '--project-name'].includes(args[i])) i += 2;
  return COMPOSE(args.slice(i));
};

const KUBECTL = sub({
  get: any, describe: any, logs: any, top: any, explain: any, version: any,
  'api-resources': any, 'api-versions': any,
  'cluster-info': (a) => a.length === 0,
  config: oneOf('view', 'get-contexts', 'current-context'),
  rollout: oneOf('status', 'history'),
  auth: oneOf('can-i'),
});

const SYSTEMCTL = (args) => {
  const verb = operands(args)[0];
  return verb === undefined || ['status', 'show', 'is-active', 'is-enabled', 'is-failed', 'list-units',
    'list-unit-files', 'list-timers', 'list-sockets', 'list-dependencies', 'cat', 'get-default'].includes(verb);
};

const IP = (args) => {
  let i = 0;
  while (/^-(4|6|s|br|brief|details|d|o|c|color|j|json|p|pretty)$/.test(args[i])) i++;
  const [object, verb] = args.slice(i);
  return /^(a|addr|address|l|link|r|route|n|neigh|neighbour|rule|maddr)$/.test(object) &&
    (verb === undefined || /^(show|list|ls|get)$/.test(verb));
};

// name -> rule for its arguments. `glob` says unquoted wildcards are safe,
// which is only true where no option of that command can change anything.
const free = (check = any) => ({ check, glob: true });
const fixed = (check) => ({ check, glob: false });

const COMMANDS = {
  ...Object.fromEntries(('ls cat head tail wc stat du df free uptime uname whoami id groups pwd echo which ' +
    'nproc lscpu lsblk lsusb lspci lsmod printenv pgrep ps vmstat readlink realpath basename dirname md5sum ' +
    'sha1sum sha256sum grep egrep fgrep zcat zgrep cut tr comm diff cmp column nl tac rev jq last w who ' +
    'getent true false test sleep cd nslookup host').split(' ').map((n) => [n, free()])),

  find: fixed((a) => !a.some((x) => /^-(delete|exec|execdir|ok|okdir|fprint|fprint0|fprintf|fls)$/.test(x))),
  rg: fixed(without({ long: ['pre', 'hostname-bin', 'search-zip'], short: 'z' })),
  sort: fixed(without({ short: 'o', long: ['output', 'compress-program'] })),
  uniq: fixed((a) => operands(a).length <= 1),
  file: fixed(without({ short: 'C', long: ['compile'] })),
  yq: fixed(without({ short: 'is', long: ['inplace', 'in-place', 'split-exp'] })),
  date: fixed((a) => a.every((x) => x.startsWith('+') || /^(-u|-R|--utc|--iso-8601(=\w+)?|-I\w*)$/.test(x))),
  hostname: fixed(onlyFlags(/^-[fiIsdAy]$/)),
  dmesg: fixed(without({ short: 'cCDEn', long: ['clear', 'read-clear', 'console-off', 'console-on', 'console-level'] })),
  journalctl: fixed(without({ long: ['vacuum-size', 'vacuum-time', 'vacuum-files', 'rotate', 'flush', 'sync',
    'relinquish-var', 'smart-relinquish-var', 'setup-keys', 'update-catalog', 'cursor-file'] })),
  ss: fixed(without({ short: 'KD', long: ['kill', 'diag'] })),
  netstat: fixed(any),
  lsof: fixed(without({ short: 'D' })),
  top: fixed((a) => a.includes('-b')),
  ping: fixed((a) => a.some((x) => /^-c\d*$/.test(x))),
  dig: fixed(without({ short: 'f' })),
  sed: fixed((a) => a[0] === '-n' && /^\d+(,\d+)?p$/.test(a[1]) && a.slice(2).every((x) => !x.startsWith('-'))),
  command: fixed((a) => a[0] === '-v'),
  type: free(),
  mount: fixed((a) => a.length === 0),
  crontab: fixed((a) => a.length === 1 && a[0] === '-l'),
  service: fixed((a) => a.length === 2 && a[1] === 'status'),
  systemctl: fixed(SYSTEMCTL),
  git: fixed((a) => {
    let i = 0;
    while (a[i] === '-C' || a[i] === '--no-pager') i += a[i] === '-C' ? 2 : 1;
    return GIT(a.slice(i));
  }),
  docker: fixed(DOCKER),
  'docker-compose': fixed(COMPOSE),
  kubectl: fixed(KUBECTL),
  ip: fixed(IP),
  apt: fixed(oneOf('list', 'show', 'policy', 'search')),
  'apt-cache': fixed(oneOf('show', 'policy', 'search', 'depends', 'rdepends')),
  dpkg: fixed((a) => ['-l', '-L', '-s', '-S'].includes(a[0])),
  npm: fixed(oneOf('ls', 'list')),
  pip: fixed(oneOf('list', 'show', 'freeze')),
  'nvidia-smi': fixed(onlyFlags(/^(-L|-q|--query[\w-]*=[\w.,]+|--format=[\w,]+)$/)),
  zpool: fixed(oneOf('status', 'list')),
  zfs: fixed(oneOf('list')),
  tailscale: fixed(oneOf('status')),
};

export function isReadOnly(command) {
  const commands = parse(command);
  if (!commands?.length) return false;
  return commands.every(([name, ...args]) => {
    if (name.glob || !Object.hasOwn(COMMANDS, name.text)) return false;
    const rule = COMMANDS[name.text];
    if (!rule.glob && args.some((a) => a.glob)) return false;
    return rule.check(args.map((a) => a.text));
  });
}

// A script is read-only if its lines are. A sh/bash shebang is the only comment allowed.
export function isReadOnlyScript(script) {
  return isReadOnly(String(script).replace(/^#!\/(usr\/)?bin\/(env )?(ba)?sh[ \t]*\n/, ''));
}
