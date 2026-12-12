# Conduit

Conduit is a self-hosted remote control panel for a fleet of servers, built so
an MCP agent (and, separately, a human via a browser terminal) can manage them.

## Components

- **`webapp/conduit-mcp`** — Node HTTP server exposing:
  - an MCP endpoint at `/mcp/<MCP_SECRET>` with tools for SSH command/script
    execution, file editing (find/replace, append, unified-diff patch,
    line-range reads), file ops (mkdir, move, copy, exists, remove), content
    and name search (grep/find), git (status, diff, add, commit, branch,
    pull, push), systemd service control, Docker and Docker Compose, Kubernetes
    (`kubectl get/describe/logs/rollout restart`), background jobs, a
    persistent interactive shell session, and SSH port tunnels — across any
    host in the inventory.
  - a REST API at `/api/hosts` for listing/adding/editing/removing hosts,
    backed by `config/hosts.yaml`.
- **`webapp/conduit-home`** — container serving a browser-based terminal
  (ttyd/tmux) for interactive shell access.
- **`webapp/conduit`** — Termius-style web dashboard (host list + tabbed
  terminal) served as static assets.
- **`webapp/compose.yaml`** — Docker Compose file wiring the above together.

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

### Confirm-before-acting

Every mutating tool call without `confirm: true` returns a one-line
description of what it *would* do and does not execute. Re-calling the same
tool with `confirm: true` runs it for real. This is enforced server-side in
`approval.js`, independent of whatever approval UI the calling MCP client
has — a second, cheap backstop.

Set `CONDUIT_AUTO_APPROVE=true` to drop this requirement entirely (e.g. for
a single trusted automated pipeline that already gates its own actions
upstream, or if your MCP client's own "always allow" setting is already
doing this job and you don't want it twice). Default is `false`.

Every tool call — read-only and mutating alike — is written to
`AUDIT_LOG_FILE` (default `./config/audit.log`) as one JSON line: timestamp,
tool name, a few identifying args (host/path/service/etc.), and whether it
succeeded. File contents, scripts, patches, and commit messages are
deliberately never logged. Read recent entries with the `get_audit_log` tool.

## Configuration

Set these in your environment (or an `.env` file next to `compose.yaml`)
before starting the stack:

| Variable           | Required | Purpose                                                        |
|--------------------|----------|------------------------------------------------------------------|
| `MCP_SECRET`        | yes      | Path segment gating the MCP endpoint (`/mcp/<MCP_SECRET>`). Min 16 chars. |
| `DASHBOARD_SECRET`  | yes      | Secret gating the `/api/hosts` REST API. The web container (`conduit-home`) adds it to proxied API and terminal-auth requests on the server, so the browser never sees it and the UI needs no key prompt. Anyone who can reach the web UI gets the API, so keep the site behind SSO or another login. Min 16 chars, and **must be different from `MCP_SECRET`** — the two endpoints are kept on separate credentials on purpose. |
| `CONDUIT_HOSTS_KEY` | yes if using passwords | Encrypts saved host passwords at rest (AES-256-GCM). Required before saving any host password. Generate with `openssl rand -base64 32`. Losing it makes stored passwords unrecoverable; existing plaintext passwords still read and are encrypted on the next save. |
| `CONDUIT_ALLOWED_HOSTS` | no   | Comma-separated hostnames the Vite dev server accepts (e.g. `dash.example.com,.example.com`). Dev only; `localhost` is always allowed. |
| `MCP_UPSTREAM`      | no       | Where `conduit-home` proxies `/api` (default `http://conduit-mcp:8932`). Set it only if the API runs somewhere other than the compose service. |
| `HOSTS_FILE`        | no       | Path to the YAML file storing host inventory (default `./config/hosts.yaml`). |
| `WEB_PORT`          | no       | Host port for the terminal UI (default `3000`). |
| `MCP_PORT`          | no       | Host port for the MCP/REST server (default `8932`). |
| `MAX_SLOTS`         | no       | Max concurrent terminal sessions in `conduit-home`. |
| `AUDIT_LOG_FILE`    | no       | Path to the tool-call audit log (default `./config/audit.log`). |
| `CONDUIT_AUTO_APPROVE` | no    | `true` to skip the `confirm:true` requirement on mutating tools (default `false` — confirmation required). |
| `TZ`                | no       | Timezone for both containers (default `Europe/Dublin`). |

Generate strong, independent secrets, e.g.:

```sh
openssl rand -hex 32   # MCP_SECRET
openssl rand -hex 32   # DASHBOARD_SECRET
```

## Running

```sh
cd webapp
docker compose up -d
```

- MCP clients connect to `http://<host>:${MCP_PORT:-8932}/mcp/<MCP_SECRET>`.
- The host inventory API lives at `http://<host>:${MCP_PORT:-8932}/api/hosts`
  and requires the dashboard secret on every request, either as
  `Authorization: Bearer <DASHBOARD_SECRET>` or `X-Conduit-Secret: <DASHBOARD_SECRET>`.
- The browser terminal is served at `http://<host>:${WEB_PORT:-3000}`.

## Host inventory

Hosts are stored in `config/hosts.yaml` (gitignored), one entry per SSH
target: `id`, `label`, `host`, `port`, `user`, and either `password` or
`keyPath`. This file is **not encrypted at rest** — keep its volume access
restricted to trusted operators, and prefer key-based auth over passwords
where you can.

## Security notes

- Both the MCP and dashboard secrets are compared with a timing-safe
  comparison (`crypto.timingSafeEqual`), not `===`, to avoid leaking
  correctness via response timing.
- `MCP_SECRET` and `DASHBOARD_SECRET` are intentionally separate: a leak of
  one does not expose the other surface. Treat both as credentials with the
  same sensitivity as the SSH passwords/keys they guard access to.
- `run_command` / `run_script` / `docker_exec` / `shell_run`, and to a lesser
  extent the git/service/k8s/job tools, give an agent an unrestricted shell
  on every inventoried host. There is no per-host allowlist or command
  filtering — the entire access boundary is the MCP secret, the per-tool
  confirm gate, and your network perimeter. Run this only on networks you
  control, and don't expose `MCP_PORT` to the public internet without a
  reverse proxy and additional access control in front of it.
- All shell arguments built by these tools (paths, branch names, service
  names, etc.) are single-quote shell-escaped (see `util.js`'s `shQuote`)
  rather than interpolated raw or double-quoted, specifically to block
  `$(...)`/backtick/variable-expansion injection from an argument value.
  Free-form fields that are *meant* to be a shell command or script
  (`run_command`, `run_script`, `shell_run`, `docker_exec`'s `command`) are
  passed through as-is by design — that's the tool's job — so the real
  control there is the confirm gate and host access, not quoting.
- `patch_file` and `git_commit` write their payload (the diff / the commit
  message) to a remote temp file via SFTP and reference it with `shQuote`,
  rather than interpolating potentially large/multi-line content into a
  shell command line.
- Background jobs and persistent shell sessions are tracked in this
  server's memory only; they don't survive a restart of `conduit-mcp` (the
  remote process/job itself does, since it's detached — only Conduit's
  record of it is lost).
