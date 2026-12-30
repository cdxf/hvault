# `hvault`

**`git stash` for AI agents** — save the goal, the rationale, and what's left, then pop it into the next agent from anywhere.

## Components

- `cmd/hvaultd`: Cloud-backed HTTP API server (v1) with pure-Go SQLite storage (`modernc.org/sqlite`), Google OAuth login/registration, membership tiers, and bearer token authentication.
- `cmd/hvault`: Single-binary CLI exposing `login`, `whoami`, `create`, `push`, `pop`, and `list` with local cache in `.hvault/<project>/handoff.md`.
- `scripts/login.sh`: Standalone shell script that prints a login URL for Google sign-in/registration and saves credentials locally to `~/.hvault/config`.

## Quick Start

### 1. Build both binaries

```sh
go build -o hvaultd ./cmd/hvaultd
go build -o hvault ./cmd/hvault
```

### 2. Start the API server

**With Google OAuth (recommended for production):**

Configure an OAuth 2.0 Web Client in Google Cloud Console with authorized redirect URI:
`<HVAULT_PUBLIC_URL>/auth/google/callback` (e.g., `http://localhost:8080/auth/google/callback`).

```sh
GOOGLE_CLIENT_ID="your-client-id.apps.googleusercontent.com" \
GOOGLE_CLIENT_SECRET="your-client-secret" \
HVAULT_PUBLIC_URL="http://localhost:8080" \
./hvaultd --addr :8080 --db hvault.db
```

**Local development mode (simulated Google sign-in + Creem test billing):**

```sh
# Linux / macOS
CREEM_API_KEY="creem_test_..." \
CREEM_WEBHOOK_SECRET="whsec_..." \
./hvaultd --addr :8080 --db hvault.db --dev-auth

# PowerShell
$env:CREEM_API_KEY="creem_test_..."
$env:CREEM_WEBHOOK_SECRET="whsec_..."
.\hvaultd.exe --addr :8080 --db hvault.db --dev-auth
```

To forward Creem test webhooks locally during development (prints `CREEM_WEBHOOK_SECRET` on startup):

```sh
creem listen --forward-to http://localhost:8080/v1/webhooks/creem
```

*(Static workspace tokens via `HVAULT_TOKEN` / `HVAULT_TOKENS="tok1:alice,tok2:bob"` also remain supported for CI/bots.)*

### 3. Landing Page, Script Install & Member Portal

Once `hvaultd` is running, open `http://localhost:8080/` in your browser:

- **`/`** — Landing page introducing `hvault`, one-liner install script, and membership tiers.
- **`/login.sh`** (also `/install.sh`) — Hosted shell script pre-configured for your server URL:
  ```sh
  curl -fsSL http://localhost:8080/login.sh | bash
  ```
- **`/member`** — Member portal (Google Sign-In) showing your membership tier, project quota, projects list, and manual API token generator.

You can also run the local repo script or built-in CLI command directly:

```sh
./scripts/login.sh
# or:
hvault login
```

1. The script prints a URL (e.g. `http://localhost:8080/auth/login?session=...`).
2. Open the URL in your browser and click **Continue with Google** to sign in or register.
3. New users start on the **Free** tier (`5` projects, `100 MB` total storage, `30`-day retention). One-time passes (**30 Days — $15**, **90 Days — $40**, **180 Days — $75**, **365 Days — $145**) unlock unlimited projects, `10 GB` total storage, and `30`-day retention after the pass ends — with no auto-renewal and automatic stacking onto remaining time.
4. Once completed, your terminal receives a one-time API token and saves it to `~/.hvault/config` (`chmod 600`).

Verify your account and membership:

```sh
hvault whoami
```

### 4. Handoff Commands

```sh
# 1. Create a project and scaffold .hvault/checkout-refactor/handoff.md
hvault create checkout-refactor

# 2. Edit .hvault/checkout-refactor/handoff.md, then push an immutable snapshot
hvault push checkout-refactor

# 3. Pop the latest snapshot on another machine/agent (prints handoff.md to stdout)
hvault pop checkout-refactor

# Fetch a specific historical version
hvault pop --version 1 checkout-refactor

# 4. List all projects in your workspace
hvault list

# 5. Upload scratch or external files (even files outside your project directory)
hvault upload checkout-refactor .hvault/checkout-refactor/scratch/notes.txt
hvault upload checkout-refactor /path/outside/repo/architecture.png

# 6. List, download, or remove attached files
hvault files checkout-refactor
hvault download checkout-refactor
hvault rm checkout-refactor external/architecture.png

# 7. Upgrade the CLI manually (or rely on automatic daily self-upgrade; disable with HVAULT_AUTO_UPGRADE=false)
hvault upgrade --check
hvault upgrade
hvault version
```

### 5. MCP Server (`hvault mcp`)

Expose `hvault` directly as native tools (`hvault_list`, `hvault_create`, `hvault_push`, `hvault_pop`, `hvault_upload_file`, `hvault_list_files`, `hvault_download_file`, `hvault_delete_file`, `hvault_whoami`) to any MCP-compatible AI client (Antigravity, Claude Code, Cursor, Codex, Claude Desktop):

```json
{
  "mcpServers": {
    "hvault": {
      "command": "hvault",
      "args": ["mcp"]
    }
  }
}
```

`hvault mcp` runs over stdio and reuses your `~/.hvault/config` credentials automatically.

## HTTP API (v1)

### Auth & Membership

| Method & Path | Description |
| --- | --- |
| `POST /v1/auth/sessions` | Starts a browser login session; returns `session_id`, `poll_secret`, and `login_url`. |
| `GET /v1/auth/sessions/:id` | Polled by CLI/script with `X-Hvault-Poll-Secret`; returns `202` while pending or `200` with one-time `token` and `user`. |
| `GET /auth/login?session=:id` | Browser login/registration page with Google OAuth button. |
| `GET /auth/google/start` | Redirects to Google OAuth 2.0 consent screen. |
| `GET /auth/google/callback` | Exchanges Google OAuth code, upserts member, issues hashed API token. |
| `GET /v1/me` | Authenticated. Returns user profile, membership tier/status, and project quota usage. |

### Handoff Vault (requires `Authorization: Bearer <token>`)

| Method & Path | Description |
| --- | --- |
| `POST /v1/projects` | Body `{ "name": "checkout-refactor" }`. Creates project and `v0` template (enforces membership quota). |
| `POST /v1/projects/:name/push` | Accepts raw `text/markdown` (optional `X-Hvault-Agent` header) or JSON `{ "markdown": "...", "agent": "..." }`. Saves immutable `vN` snapshot. |
| `GET /v1/projects/:name/latest` | Optional `?version=N`. Returns raw `text/markdown` with `X-Hvault-Version` header. |
| `GET /v1/projects` | Returns JSON list of projects (`name`, `latest_version`, `status`, `last_agent`, `updated_at`). |
| `GET /v1/projects/:name/files` | Lists attached scratch & external files and total byte count. |
| `PUT /v1/projects/:name/files/:path` | Uploads or replaces a scratch/external file (enforces 100 MB Free / 10 GB Paid storage quota). |
| `GET /v1/projects/:name/files/:path` | Downloads an attached scratch or external file. |
| `DELETE /v1/projects/:name/files/:path` | Deletes an attached file and frees storage quota. |
| `GET /healthz` | Unauthenticated health check. |

## Docker Deployment

```sh
docker compose up -d --build
```

The container persists SQLite (`HVAULT_DB=/data/hvault.db`) and uploaded file blobs (`HVAULT_DATA_DIR=/data/files`) in the `/data` volume, and bundles prebuilt cross-platform `hvault` CLI binaries for `/downloads/hvault/{goos}/{goarch}`.

## Security Note

> **Do not paste API keys, passwords, tokens, or secrets into `handoff.md`.**
> For production deployments, run `hvaultd` behind TLS/HTTPS (e.g., Caddy, Nginx, or a cloud load balancer).
