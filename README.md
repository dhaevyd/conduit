# Conduit

Conduit is a self-hosted remote control panel for a fleet of servers, built so
an MCP agent (and, separately, a human via a browser terminal) can manage them.

## Components

- **`webapp/conduit-mcp`** — Node HTTP server exposing:
  - an MCP endpoint at `/mcp/<MCP_SECRET>` with tools for SSH command/script
    execution, file editing and file ops, search, git, systemd, Docker and
    Compose, Kubernetes, background jobs, persistent shells and SSH tunnels,
    across any host in the inventory.
  - a REST API for the web UI (login, hosts, approvals).
- **`webapp/conduit`** — web dashboard (host list + tabbed terminals).
- **`Dockerfile`** + **`deploy/`** — one image running the UI, ttyd/tmux
  terminals and the API.
- **`webapp/compose.yaml`** — runs that image with persistent volumes.

## Tool list (MCP)

| Area | Runs at once | Needs approval |
|---|---|---|
| Inventory/info | `list_servers`, `get_server_info`, `list_processes`, `get_logs`, `check_port`, `open_terminal` | `kill_process` |
| Commands | `run_command`, `run_script`, `docker_exec`, `shell_run` when the command only reads | the same tools for anything else |
| Files | `read_file`, `read_file_range`, `list_directory`, `download_file`, `path_exists`, `grep_files`, `find_files` | `write_file`, `edit_file`, `append_file`, `patch_file`, `delete_file`, `upload_file`, `make_directory`, `move_path`, `copy_path`, `remove_path` |
| Git | `git_status`, `git_diff`, `git_log`, `git_branch` (list) | `git_branch` (create/checkout/delete), `git_add`, `git_commit`, `git_pull`, `git_push` |
| Services | `service_status`, `list_services` | `service_action` |
| Docker | `docker_ps`, `docker_logs`, `docker_compose` (ps/logs) | `docker_restart`, `docker_compose` (up/down/pull) |
| Kubernetes | `k8s_get`, `k8s_describe`, `k8s_logs` | `k8s_rollout_restart` |
| Background jobs | `job_status`, `job_output`, `list_jobs` | `start_background_job`, `stop_job` |
| Persistent shell | `shell_open`, `shell_read`, `shell_close`, `list_shells` | `shell_send` |
| Web UI terminal tabs | `list_terminal_tabs`, `read_terminal_tab` | `send_terminal_tab` |
| Tunnels | `list_tunnels` | `open_tunnel`, `close_tunnel` |
| Audit | `get_audit_log` | |

### What counts as reading

`classify.js` holds an allow list: commands such as `ls`, `cat`, `grep`, `df`,
`ps`, `docker ps`, `systemctl status`, `journalctl`, `git log` and
`kubectl get`, joined with pipes, `&&` or `;`. Anything it does not recognise
needs approval, including redirects to a file, `$` variables and `$()`, `sudo`,
`xargs`, `awk` and `curl`. In a persistent shell, nothing runs on its own while
a program may be reading the input.

Reading includes reading secrets: files, `printenv` and `docker inspect` run
without asking, as does anything on screen in a terminal tab (which can be
turned off under Settings).

### Approving changes

| Mode | How to enable | Who approves |
|---|---|---|
| Ask me (default) | Settings, or `CONDUIT_APPROVAL=dashboard` | A signed-in person, on the Approvals screen. The call is held for 45 seconds; after that the agent repeats it once approved. Requests expire after 10 minutes. |
| Ask me in chat | Settings, or `CONDUIT_APPROVAL=chat` | A person, in a prompt shown by the agent's app (MCP elicitation, protocol 2026-07-28). Apps that cannot show one use the Approvals screen. Conduit trusts the app to report a person's answer. |
| Agent confirms | Settings, or `CONDUIT_APPROVAL=confirm` | Nobody: the agent sends `confirm: true` itself. |
| Run everything | Settings, or `CONDUIT_AUTO_APPROVE=true` | Nobody. |

`DASHBOARD_SECRET` cannot approve requests. Approval does not protect you from
an agent that can use a browser already signed in to Conduit, or that can change
files on the Conduit server itself.

Every call is written to `AUDIT_LOG_FILE` as one JSON line: time, tool, target,
exit code, and whether it ran, failed or was held for approval. Commands and
scripts are logged (first 2000 characters); set `CONDUIT_AUDIT_COMMANDS=false`
if yours may contain secrets. File contents and patches are never logged.

## Configuration

Set these in your environment (or an `.env` file next to `compose.yaml`)
before starting the stack:

| Variable | Required | Purpose |
|---|---|---|
| `MCP_SECRET` | yes | Path segment gating the MCP endpoint. Min 16 chars. |
| `DASHBOARD_SECRET` | yes | API key for scripts or an auth proxy, sent as `Authorization: Bearer` or `X-Conduit-Secret`. People log in with accounts instead. Min 16 chars, different from `MCP_SECRET`. |
| `CONDUIT_HOSTS_KEY` | for passwords | Encrypts saved host passwords (AES-256-GCM). Generate with `openssl rand -base64 32`. Losing it makes them unrecoverable. |
| `CONDUIT_DB` | no | SQLite file for accounts, sessions, passkeys and settings. |
| `CONDUIT_SESSION_DAYS` | no | How long a login lasts (default 7). |
| `CONDUIT_APPROVAL` | no | `dashboard`, `confirm` or `off`. Overrides the Settings page. |
| `CONDUIT_APPROVAL_WAIT_SECONDS` | no | How long a call waits for approval (default 45). |
| `CONDUIT_AUTO_APPROVE` | no | `true` removes the gate. |
| `CONDUIT_AUDIT_COMMANDS` | no | `false` keeps commands and scripts out of the audit log. |
| `CONDUIT_ALLOWED_ORIGINS` | no | Extra browser origins, comma-separated. Only needed if your reverse proxy rewrites `Host`. |
| `CONDUIT_TUNNEL_BIND` | no | Address tunnels listen on inside the Conduit server (default `127.0.0.1`). |
| `CONDUIT_MAX_FILE_BYTES` | no | Largest file or line range read (default 10 MiB). |
| `CONDUIT_MAX_OUTPUT_BYTES` | no | Command output kept per stream (default 1 MiB). |
| `CONDUIT_MAX_BODY_BYTES` | no | Largest MCP request (default 16 MiB). |
| `HOSTS_FILE` | no | Host inventory path (default `./config/hosts.yaml`). |
| `AUDIT_LOG_FILE` | no | Audit log path (default `./config/audit.log`). |
| `WEB_PORT` / `MCP_PORT` | no | Published ports (defaults `3000` / `8932`). |
| `MAX_SLOTS` | no | Terminal slots (default 10). |
| `TZ` | no | Time zone. |
| `CONDUIT_ALLOWED_HOSTS` | no | Vite dev server only. |

Generate strong, independent secrets, e.g.:

```sh
openssl rand -hex 32   # MCP_SECRET
openssl rand -hex 32   # DASHBOARD_SECRET
```

## Running

```sh
cd webapp
docker compose up -d --build --remove-orphans
```

- Web UI: `http://<host>:${WEB_PORT:-3000}`, see Accounts below.
- MCP: `http://<host>:${MCP_PORT:-8932}/mcp/<MCP_SECRET>`.
- Put TLS in front of both if they leave a network you trust. The MCP secret is
  part of the URL, so keep it out of proxy access logs.

Tests: `cd webapp/conduit-mcp && npm ci && npm test` (Linux; needs `bash`,
`git` and `script`).

## Accounts

On first run, `docker logs <container>` shows a one-time setup code. Open the
web UI, enter it, and choose a username and password. Passkeys are optional:
add one under Settings, over HTTPS, using the site's domain name (not an IP).

Settings also manages your password, signed-in devices, users and agent
access. Every user is a full administrator.

Locked out? On the Docker host:

```sh
docker exec -it <container> node /app/reset-password.js <username>
```

## Host inventory

Hosts live in `config/hosts.yaml` (gitignored): `id`, `label`, `host`, `port`,
`user`, then `password` or `keyPath`, and `hostKey` once pinned. Passwords are
encrypted; the rest is plain text. If the file cannot be parsed, Conduit reports
an error and leaves it alone.

SSH host keys are trusted on first use and pinned. A different key is refused
before any credential is sent. After rebuilding a server, edit the host and tick
"Forget host key".

## Security notes

- An agent with the MCP secret can read anything on every host in the inventory,
  and can change things with your approval. There is no per-host allow list.
- Anyone logged in to the web UI is a full administrator: the terminal runs as
  root in the container and can read the hosts file and server process memory.
- The web UI and API refuse cross-origin browser requests, sessions use
  `HttpOnly; SameSite=Strict` cookies, and ttyd listens on loopback only.
- Values placed in shell commands are single-quoted, and values that could be
  read as options are refused.
- Jobs, shells, tunnels, sessions and pending approvals are held in memory and
  are lost on restart (detached jobs keep running on the host).

Each prompt starts with a severity marker (🟢 LOW, 🟡 MEDIUM, 🔴 HIGH) worked out
from the tool and command. It is a hint to help you read, not a safety check.
