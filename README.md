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

| Area | Read-only (always runs) | Mutating (requires `confirm:true`, see below) |
|---|---|---|
| Inventory/info | `list_servers`, `get_server_info`, `list_processes`, `get_logs`, `check_port`, `open_terminal` | `run_command`, `run_script`, `kill_process` |
| Files | `read_file`, `read_file_range`, `list_directory`, `download_file`, `path_exists`, `grep_files`, `find_files` | `write_file`, `edit_file`, `append_file`, `patch_file`, `delete_file`, `upload_file`, `make_directory`, `move_path`, `copy_path`, `remove_path` |
| Git | `git_status`, `git_diff`, `git_branch` (list action) | `git_branch` (create/checkout/delete), `git_add`, `git_commit`, `git_pull`, `git_push` |
| Services | `service_status` | `service_action` |
| Docker | `docker_ps`, `docker_logs` | `docker_exec`, `docker_restart`, `docker_compose` |
| Kubernetes | `k8s_get`, `k8s_describe`, `k8s_logs` | `k8s_rollout_restart` |
| Background jobs | `job_status`, `job_output`, `list_jobs` | `start_background_job`, `stop_job` |
| Persistent shell | `shell_close`, `list_shells` | `shell_open`, `shell_run` |
| Tunnels | `list_tunnels` | `open_tunnel`, `close_tunnel` |
| Audit | `get_audit_log` | — |

### Approving state changes

| Mode | How to enable | Who approves |
|---|---|---|
| Confirm flag (default) | — | Nobody, necessarily: the call must carry `confirm: true`, which an agent can send itself. Rely on your MCP client's prompts: every tool carries `readOnlyHint` / `destructiveHint` annotations. |
| Dashboard | Settings page, or `CONDUIT_APPROVAL=dashboard` | You, in the web UI. Each exact call (tool + arguments) is approved once, and the agent then repeats it. Requests expire after 10 minutes. |
| None | Settings page, or `CONDUIT_AUTO_APPROVE=true` | Nobody. |

Dashboard mode needs the web UI open to see requests. It does not protect you
from an agent that can run commands on the Conduit server itself or that knows
`DASHBOARD_SECRET`.

Read-only tools never ask. They can still read any file the SSH user can read.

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
| `CONDUIT_APPROVAL` | no | `confirm` or `dashboard`. Overrides the Settings page. |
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
approval. Every user is a full administrator.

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

- An agent with the MCP secret has a shell on every host in the inventory. There
  is no per-host allowlist or command filter.
- Anyone logged in to the web UI is a full administrator: the terminal runs as
  root in the container and can read the hosts file and server process memory.
- The web UI and API refuse cross-origin browser requests, sessions use
  `HttpOnly; SameSite=Strict` cookies, and ttyd listens on loopback only.
- Values placed in shell commands are single-quoted, and values that could be
  read as options are refused. `run_command`, `run_script`, `shell_run`,
  `start_background_job` and `docker_exec`'s `command` run what you send.
- Jobs, shells, tunnels, sessions and pending approvals are held in memory and
  are lost on restart (detached jobs keep running on the host).
