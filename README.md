# Conduit

Conduit is a self-hosted remote control panel for a fleet of servers, built so
an MCP agent (and, separately, a human via a browser terminal) can manage them.

## Components

- **`webapp/conduit-mcp`** — Node HTTP server exposing:
  - an MCP endpoint at `/mcp/<MCP_SECRET>` with tools for SSH command/script
    execution, SFTP file read/write/list/delete, Docker container and compose
    management, and SSH port tunnels, across any host in the inventory.
  - a REST API at `/api/hosts` for listing/adding/editing/removing hosts,
    backed by `config/hosts.yaml`.
- **`webapp/conduit-home`** — container serving a browser-based terminal
  (ttyd/tmux) for interactive shell access.
- **`webapp/conduit`** — Vite-based frontend scaffold for the web dashboard.
- **`webapp/compose.yaml`** — Docker Compose file wiring the above together.

## Configuration

Set these in your environment (or an `.env` file next to `compose.yaml`)
before starting the stack:

| Variable           | Required | Purpose                                                        |
|--------------------|----------|------------------------------------------------------------------|
| `MCP_SECRET`        | yes      | Path segment gating the MCP endpoint (`/mcp/<MCP_SECRET>`). Min 16 chars. |
| `DASHBOARD_SECRET`  | yes      | Bearer/header secret gating the `/api/hosts` REST API. Min 16 chars, and **must be different from `MCP_SECRET`** — the two endpoints are kept on separate credentials on purpose. |
| `HOSTS_FILE`        | no       | Path to the YAML file storing host inventory (default `./config/hosts.yaml`). |
| `WEB_PORT`          | no       | Host port for the terminal UI (default `3000`). |
| `MCP_PORT`          | no       | Host port for the MCP/REST server (default `8932`). |
| `MAX_SLOTS`         | no       | Max concurrent terminal sessions in `conduit-home`. |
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
- `run_command` / `run_script` / `docker_exec` give an agent an unrestricted
  shell on every inventoried host. There is no per-host allowlist or command
  filtering — the entire access boundary is the MCP secret plus your network
  perimeter. Run this only on networks you control, and don't expose
  `MCP_PORT` to the public internet without a reverse proxy and additional
  access control in front of it.
