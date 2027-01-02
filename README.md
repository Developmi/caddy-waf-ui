<div align="center">

<img src="assets/caddy-waf-ui.webp" alt="Caddy WAF UI logo" width="120"/>

# caddy-waf-ui | Developmi

> _Sidecar management UI for [caddy-waf](https://github.com/Developmi/caddy-waf): per-site WAF mode, CRS exclusions, IP rules, and rollback without modifying your base Caddyfile._

[![Version](https://img.shields.io/github/v/tag/Developmi/caddy-waf-ui?sort=semver&style=for-the-badge&label=Version)](https://github.com/Developmi/caddy-waf-ui/tags)
[![Go](https://img.shields.io/badge/Go-1.27.5--stdlib--only-00ADD8?style=for-the-badge&logo=go&logoColor=white)](https://go.dev)
[![License](https://img.shields.io/github/license/Developmi/caddy-waf-ui?style=for-the-badge)](./LICENSE)
[![Status](https://img.shields.io/badge/Status-Production_Active-brightgreen?style=for-the-badge)](./CHANGELOG.md)
[![CI](https://img.shields.io/github/actions/workflow/status/Developmi/caddy-waf-ui/test.yml?branch=main&style=for-the-badge&logo=githubactions&logoColor=white&label=CI)](https://github.com/Developmi/caddy-waf-ui/actions)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?style=for-the-badge&logo=docker&logoColor=white)](./Dockerfile)
[![Supply Chain](https://img.shields.io/badge/Supply_Chain-Cosign_|_SLSA_|_Trivy-4A90D9?style=for-the-badge)](https://github.com/Developmi/caddy-waf-ui/actions/workflows/build.yml)

</div>

---

## Table of Contents

- [Overview](#overview)
- [Prerequisites](#prerequisites)
- [Quick Start](#quick-start)
- [Architecture](#architecture)
- [Docker deployment](#docker-deployment)
- [Configuration](#configuration)
- [Tests](#tests)
- [Features](#features)
- [Security Model](#security-model)
- [Ansible Integration](#ansible-integration)
- [Integration Contract](./INTEGRATION.md)
- [Rollback](#rollback)
- [Roadmap](#roadmap)
- [Security](#security)
- [Changelog](#changelog)
- [Contributing](#contributing)
- [License](#license)
- [Contact & support](#contact--support)

---

## Overview

`caddy-waf-ui` is a self-hosted sidecar that runs alongside your `caddy-waf` container and exposes a minimal web UI to manage WAF behavior at runtime - without requiring access to your Ansible inventory, vault, or base Caddyfile.

**It does NOT replace Ansible.** Your base Caddyfile remains Ansible-owned and immutable from the UI's perspective. The UI writes exclusively to a dedicated `ui-managed/` volume that Caddy imports as an overlay.

```text
Internet → Caddy (base Caddyfile, Ansible-owned, :ro)
                └── per-slug overlay imports from ui-managed/ (INTEGRATION.md §5)  ← UI writes here only
                         ↑
                   caddy-waf-ui (sidecar, :rw on ui-managed only)
```

### What you can do from the UI

- Toggle `SecRuleEngine` per site (DetectionOnly / On / Off)
- Add/remove CRS exclusions per site (by rule ID or tag, optionally scoped to one query parameter)
- Manage IP allowlist and denylist per site
- View and search recent Coraza detection logs
- Export a site as a standalone Caddyfile block, or as `hardened` `ingress.yml` keys
- Rollback any site config to a previous snapshot

---

## Prerequisites

- Docker 24.x+ and Docker Compose v2.x+
- the `caddy-waf` stack v3.10.0+ (image `ghcr.io/developmi/caddy-waf`) running with `caddy_admin_enabled: true` - note: the WAF stack and this UI have independent version lines
- Caddy Admin API reachable at `caddy:2019` (Docker internal network only)
- Tailscale or equivalent for UI access (UI binds to `0.0.0.0:8080` by default)

> **UI bind note:** the default `0.0.0.0:8080` listener is reachable by any client on the LAN — over plain HTTP, because the UI does not terminate TLS itself. The session cookie's `Secure` flag only applies in a secure context (HTTPS; loopback is exempt, LAN addresses are not): over a LAN IP, browsers do not honor the cookie and the bearer token used by `/api/*` crosses the wire in cleartext. If you do not need LAN-wide access, narrow the listener — `CADDY_UI_BIND=127.0.0.1:8080` for loopback-only access (recommended; `Secure` cookies keep working over HTTP loopback), or bind to your Tailscale interface IP (`tailscale ip -4`) so remote access travels only over the encrypted Tailnet. The Tailscale flow above remains valid.

---

## Quick Start

> Three-repo deployment contract (mounts, admin API, per-slug imports, emergency/drift procedures): see [INTEGRATION.md](./INTEGRATION.md).

### Try it from a clone

The UI needs nothing but a Caddy running `caddy-waf` and a Caddyfile that imports its overlays. Save this as `Caddyfile` in the repository root:

```caddyfile
{
	admin 0.0.0.0:2019
	order coraza_waf first
	auto_https disable_redirects
}

http://localhost {
	import /etc/caddy/ui-managed/ip-rules-localhost.conf
	import /etc/caddy/ui-managed/waf-localhost.conf
	reverse_proxy example-app:80
}
```

```bash
export CADDY_UI_TOKEN="$(openssl rand -hex 32)"
docker compose up -d --build
echo "$CADDY_UI_TOKEN"   # sign in at http://127.0.0.1:8080
```

Pick a mode for `localhost`, then send `http://localhost/?q=<script>alert(1)</script>` and read the detection on the Overview. The Admin API stays on the compose network: never publish port 2019.

## Add it to your own stack

### 1. Add the per-slug import directives to your Caddyfile

In your Caddyfile, add to each **UI-managed** site block, in this order - `ip-rules` first, then `waf`. The example below is an Ansible `Caddyfile.j2` template; a plain Caddyfile takes the literal file names, as above:

```caddyfile
{{ svc.domain }} {
    import /etc/caddy/ui-managed/ip-rules-{{ svc.domain | replace('.', '_') }}.conf
    import /etc/caddy/ui-managed/waf-{{ svc.domain | replace('.', '_') }}.conf
    ...
}
```

Do **not** `import waf` in managed blocks (the overlay embeds its own `coraza_waf` - a second engine breaks the reload), and do **not** use a glob (`*.conf`): a specific import whose file is missing **hard-fails Caddy startup**, so Ansible must pre-create empty placeholder files before first boot. Exclusions are never imported from the Caddyfile - they enter via the Coraza internal `Include` inside the overlay. See [INTEGRATION.md](./INTEGRATION.md) §5 for the full contract.

The UI refuses to change a site whose overlay the Caddyfile does not import, instead of reporting a success that changes nothing.

**Behind a proxy or CDN**, IP rules match `client_ip`, so tell Caddy whom to trust, or every visitor looks like the proxy:

```caddyfile
{
	servers {
		trusted_proxies static private_ranges   # your proxy's ranges
		trusted_proxies_strict                  # ignore values the visitor prepends
		client_ip_headers CF-Connecting-IP X-Forwarded-For
	}
}
```

The UI reads the Coraza audit log as another user, and the `caddy-waf` image ships it owner-only: copy the `audit-log-init` service of [`docker-compose.yml`](./docker-compose.yml) too, which makes it `0640` for Caddy's group, and keep the `group_add` below.

### 2. Provide runtime variables (without hard dependency on .env)

```bash
# Option A (local convenience):
cp .env.example .env
chmod 600 .env
# Edit .env - set CADDY_UI_TOKEN and CADDY_ADMIN_URL

# Option B (recommended for remote/prod):
export CADDY_UI_TOKEN="<secret>"
export CADDY_ADMIN_URL="http://caddy-waf:2019"
```

### 3. Add the sidecar to your compose

```yaml
# In your existing docker-compose.yml, add:
  caddy-waf-ui:
    # Tag v1.5.0 is published by the maintainer, and the build workflow (build.yml) signs (keyless
    # cosign) and publishes to ghcr.io/developmi/caddy-waf-ui whenever a v*
    # tag is pushed - publication is at the maintainer's discretion. Pin an
    # immutable digest in production (SECURITY.md: never `:latest`). Building
    # from source stays the dev path (same as this repo's docker-compose.yml).
    build: .
    container_name: caddy-waf-ui
    group_add:
      - "1337" # Caddy's group, to read the audit log
    restart: unless-stopped
    ports:
      - "127.0.0.1:8080:8080"
    networks:
      - public_net
    volumes:
      - caddy-ui-config:/ui-managed:rw
      - caddy-ui-backups:/backups:rw
    environment:
      - CADDY_UI_TOKEN=${CADDY_UI_TOKEN:-}
      - CADDY_ADMIN_URL=${CADDY_ADMIN_URL:-http://caddy-waf:2019}
      - CADDY_UI_CADDYFILE=${CADDY_UI_CADDYFILE:-/etc/caddy/Caddyfile}
      - CADDY_UI_MANAGED_DIR=${CADDY_UI_MANAGED_DIR:-/ui-managed}
      - CADDY_UI_INCLUDE_DIR=${CADDY_UI_INCLUDE_DIR:-/etc/caddy/ui-managed}
      - CADDY_UI_BACKUP_DIR=${CADDY_UI_BACKUP_DIR:-/backups}
      - CADDY_UI_BACKUP_KEEP=${CADDY_UI_BACKUP_KEEP:-10}
      - CADDY_UI_BIND=${CADDY_UI_BIND:-0.0.0.0:8080}
      - CADDY_UI_LOG_LEVEL=${CADDY_UI_LOG_LEVEL:-info}
      - CADDY_UI_AUDIT_LOG=${CADDY_UI_AUDIT_LOG:-/data/logs/coraza-audit.log}
    depends_on:
      - caddy

volumes:
  caddy-ui-config:
  caddy-ui-backups:
```

Then mount the shared volume on Caddy (`:ro`):

```yaml
  caddy:
    volumes:
      # ... existing volumes ...
      - caddy-ui-config:/etc/caddy/ui-managed:ro   # ← add this line
```

### 4. Start

```bash
docker compose up -d caddy-waf-ui
```

On a **fresh environment** (first start, or after `docker compose down -v`), the one-shot `ui-config-init` service creates the overlay files that the Caddyfile imports before Caddy starts - idempotent, it never overwrites existing configs (existing domains/apps keep their runtime overlays). It runs as `uiuser` (same uid as the UI), so the UI can always overwrite them later.

> The stack boots from a clean volume with **no manual steps**: `docker compose up -d`. If you add new UI-managed domains to the Caddyfile later, `docker compose run --rm ui-config-init` recreates their missing overlays.

Access the UI at `http://127.0.0.1:8080` (or via your Tailscale IP).

---

## 🏗️ Architecture

Single static Go binary (standard library only, no runtime dependencies). The UI runs as a sidecar next to `caddy-waf`, owns a dedicated `ui-managed/` overlay volume, and talks to Caddy exclusively through the Admin API (`POST /load` + read-back verification). The full design, data flow, and the three-repo deployment contract live in [ARCHITECTURE.md](./ARCHITECTURE.md) and [INTEGRATION.md](./INTEGRATION.md).

```
caddy-waf-ui/
├── cmd/server/          # entrypoint: env config, wiring, HTTP server
├── internal/
│   ├── auth/            # bearer token + cookie-session auth, HMAC-CSRF
│   ├── caddy/           # Caddy Admin API client, reload, read-back verify
│   ├── config/          # centralized environment configuration
│   ├── domain/          # site config model (slug, overlay generation)
│   ├── files/           # atomic writes, snapshots, retention
│   ├── iprules/         # IP allow/deny rule rendering
│   ├── logs/            # structured JSON logging + Coraza audit reader
│   ├── ratelimit/       # native sliding token-bucket rate limiter
│   ├── service/         # shared chain: validate → backup → generate → write → reload → audit
│   ├── ui/              # SSR pages (html/template + go:embed), PRG forms
│   └── waf/             # WAF mode / CRS exclusion rendering
└── tests/integration/   # end-to-end API + SSR tests against a live stack
```

Request flow: `Browser → UI (rate limit + auth + CSRF) → internal/service chain → ui-managed/ overlay → POST /load → read-back verify → audit log`.

---

## 🐳 Docker deployment

Multi-stage build (builder → runtime), non-root `uiuser` (UID 1000:1000), digest-pinned base images (`golang:1.27.5-alpine`, `alpine:3.25.1`) - never `:latest`. Tag `v1.5.0` is published by the maintainer, and the `build` workflow (`build.yml`) builds, scans, signs (keyless cosign), verifies, and publishes to `ghcr.io/developmi/caddy-waf-ui` **only when a `v*.*.*` tag is pushed** - the published image appears at the maintainer's discretion, not automatically. Until then, build from source:

```bash
docker build -t caddy-waf-ui:local .
```

The repo's `docker-compose.yml` wires the UI into the `caddy-waf` stack with shared volumes:

```bash
docker compose up -d caddy-waf-ui
```

> **Security callout:** the UI runs as a non-root user (`uiuser`, UID/GID 1000) with write access **only** to the `ui-managed/` and `/backups` volumes; Caddy mounts `ui-managed/` read-only; the UI port is published on `127.0.0.1` only; the Caddy Admin API is never exposed to the host.
>
> **Token handling:** `CADDY_UI_TOKEN` in `.env` is **dev-only**. In production, inject it from the orchestrator's secret manager (e.g. `environment: CADDY_UI_TOKEN=${CADDY_UI_TOKEN}` with the value sourced outside the repo) or Docker secrets - never commit it in `.env` files.
>
> **Hardened numeric `USER 1000:1000`:** the runtime user and group are deterministically declared as `1000:1000` (`addgroup -g 1000 uiuser && adduser -u 1000 -G uiuser -D uiuser`), strictly complying with Hadolint DL3066 while matching the exact ownership required for named volumes (`ui-managed`, `backups`).

---

## Configuration

All configuration is via environment variables. No config file, no database.

| Variable | Required | Default | Description |
|---|---|---|---|
| `CADDY_UI_TOKEN` | ✅ | - | Bearer token for UI authentication |
| `CADDY_ADMIN_URL` | ✅ | `http://caddy-waf:2019` | Caddy Admin API endpoint |
| `CADDY_UI_CADDYFILE` | | `/etc/caddy/Caddyfile` | Caddyfile read by reload and sent to `POST /load` as `text/caddyfile` |
| `CADDY_UI_MANAGED_DIR` | | `/ui-managed` | Path inside container where UI writes configs |
| `CADDY_UI_INCLUDE_DIR` | | `/etc/caddy/ui-managed` | Caddy-side view of the overlay dir, referenced by the generated `Include` directive (must match the mount point inside the Caddy container) |
| `CADDY_UI_BACKUP_DIR` | | `/backups` | Path inside container for snapshots |
| `CADDY_UI_BACKUP_KEEP` | | `10` | Number of snapshots to retain per domain |
| `CADDY_UI_BIND` | | `0.0.0.0:8080` | UI listen address |
| `CADDY_UI_SESSION_TIMEOUT` | | `15m` | Browser sessions end after this much inactivity (Go duration) |
| `CADDY_UI_LOG_LEVEL` | | `info` | Log verbosity: `debug`, `info`, `warn`, `error` |
| `CADDY_UI_AUDIT_LOG` | | `/data/logs/coraza-audit.log` | Coraza audit log path read by the log viewer |

### .env.example

```env
# --- UI Authentication ---
# Bearer token for UI authentication (generate with: openssl rand -hex 32)
#
# DEV-ONLY: this file is optional convenience for local runs and stores the
# token in plaintext. For production, do NOT put the token in .env - inject it
# from the orchestrator's secret manager via env interpolation instead, e.g.:
#   environment:
#     - CADDY_UI_TOKEN=${CADDY_UI_TOKEN}   # sourced from the secret manager,
#                                          # never committed, never in .env
# or use Docker secrets mounted to a file (the UI reads CADDY_UI_TOKEN as env).
CADDY_UI_TOKEN=change-me-generate-with-openssl-rand-hex-32

# --- Caddy Admin API (internal Docker network only) ---
CADDY_ADMIN_URL=http://caddy-waf:2019

# --- Caddyfile reload ---
# Caddyfile read by reload and sent to POST /load as text/caddyfile (10s timeout).
# If unset, defaults to /etc/caddy/Caddyfile.
CADDY_UI_CADDYFILE=/etc/caddy/Caddyfile

# --- Paths (match your volume mounts) ---
CADDY_UI_MANAGED_DIR=/ui-managed
# Caddy's view of the overlay volume: the Include directive of the generated
# overlays references it. Must match the mount point inside the Caddy
# container (see INTEGRATION.md §3).
CADDY_UI_INCLUDE_DIR=/etc/caddy/ui-managed
CADDY_UI_BACKUP_DIR=/backups
CADDY_UI_BACKUP_KEEP=10

# --- Runtime ---
# Listen address (restrict to loopback or Tailscale interface)
CADDY_UI_BIND=0.0.0.0:8080
# Structured JSON log level (debug, info, warn, error) - fail-safe: info
CADDY_UI_LOG_LEVEL=info
# Coraza audit log path read by the log viewer
CADDY_UI_AUDIT_LOG=/data/logs/coraza-audit.log
# Browser sessions end after this much inactivity
CADDY_UI_SESSION_TIMEOUT=15m

# --- Compose stack (optional - consumed by docker-compose.yml for caddy-waf) ---
ACME_EMAIL=admin@example.com
SITE_ADDRESS=localhost
BACKEND_UPSTREAM=example-app:80
CADDY_WAF_IMAGE=ghcr.io/developmi/caddy-waf:v3.10.0@sha256:23ae701ff04ae23dc69939d4f549c8751ca35fc52a0b2f97915e994b6f1dbab2
EXAMPLE_APP_IMAGE=ghcr.io/developmi/caddy-waf:v3.10.0@sha256:23ae701ff04ae23dc69939d4f549c8751ca35fc52a0b2f97915e994b6f1dbab2
```

---

## 🧪 Tests

Unit tests cover the service chain, overlay generation, auth (constant-time compare, sessions, CSRF), the Caddy Admin client (including read-back verification), atomic file writes, snapshot retention, and the audit-log reader. Integration tests in `tests/integration/` exercise the REST API and SSR pages against a stub Admin API, and `tests/e2e/` drives the UI against a real `caddy-waf` container (`make test-e2e`, needs Docker).

```bash
make test                  # full test suite (fmt, vet, lint, vuln, race, fuzz, coverage gate, integration)
make test-e2e              # end-to-end against a real caddy-waf container
make test-race             # unit tests with race detector
make test-fuzz             # native Go fuzzing suite (slug validation & audit log parsing)
make test-coverage-gate    # strict coverage verification (fails if statement coverage < 85%)
make test-coverage         # HTML/summary test coverage report
make release-ready         # full pre-release gate (doctor, check, test-security)
```

> CI runs three workflows on every PR: **lint** (`make lint`), **test** (`make test`, `make test-e2e` and compose validation), and **build** (multi-arch build + `make test-security` Trivy gate with SARIF artifacts). [Dependabot](.github/dependabot.yml) keeps gomod, uv, Docker, Docker Compose, and GitHub Actions dependencies up to date (weekly, `chore(deps):` commits). On `v*.*.*` tag pushes, `build.yml` pushes by digest, gates with `make scan-image`, signs with keyless Cosign + `cosign verify`, attaches CycloneDX SBOM and SLSA provenance, and only then creates release tags.

---

## Features

### WAF Mode Toggle (per site)

Each domain managed by the UI gets its own file:

```
/ui-managed/waf-{domain}.conf
```

Content example:

```caddyfile
# Caddy WAF UI managed - do not edit manually
# domain: api.example.com | mode: On | updated: 2026-07-22T14:00:00Z
coraza_waf {
    directives `
        Include /etc/caddy/coraza.conf
        Include /etc/caddy/owasp-crs/crs-setup.conf
        Include /etc/caddy/owasp-crs/rules/*.conf
        SecRuleEngine On
        # exclusions sha256:e3b0c44298fc1c14
        Include /etc/caddy/ui-managed/exclusions-api_example_com.conf
        SecAuditEngine RelevantOnly
        SecAuditLog /data/logs/coraza-audit.log
        SecAuditLogFormat JSON
        SecAuditLogParts ABDFHKZ
    `
}
```

The overlay is an inline `coraza_waf { ... }` block (no named snippet wrapper), directly importable inside site blocks. The `# domain: | mode: | updated:` header is the machine-readable contract consumed by the domain scanner; the `Include` path comes from `CADDY_UI_INCLUDE_DIR`.

### CRS Exclusions (per site)

Exclusions are written to `/ui-managed/exclusions-{domain}.conf`, by rule ID or by tag, for the whole site or for one query parameter:

```
SecRuleRemoveById 941100
SecRuleRemoveByTag "attack-xss"
SecRuleUpdateTargetById 942100 "!ARGS:q"
SecRuleUpdateTargetByTag "attack-xss" "!ARGS:html"
```

The per-domain **exclusions page** offers a catalog of common CRS rules by ID; tags are set through the API. Every entry can be removed again. One attack usually matches several rules, so excluding a single ID may not be enough: the log viewer shows which rule still fires.

Caddy reuses a WAF whose directives did not change, so the UI writes a digest of the exclusions next to their `Include` in the WAF overlay.

### IP Rules (per site)

Written to `/ui-managed/ip-rules-{domain}.conf`. They match the visitor address (`client_ip`) and answer `401` before the WAF runs:

```caddyfile
# Denylist
@ip_deny_api_example_com {
    client_ip 198.51.100.7/32 192.0.2.0/24
}
redir @ip_deny_api_example_com /blocked 401

# Allowlist (if set, all other addresses are denied)
@ip_allow_api_example_com {
    not client_ip 203.0.113.0/24
}
redir @ip_allow_api_example_com /blocked 401
```

`redir` rather than `abort` because Caddy runs `handle` blocks before `abort`. The first allowlist entry needs a confirmation (`"confirm_allowlist": true` in the API). Files written by earlier versions are upgraded on rollback and on the next change.

### Log Viewer

Reads (bounded tail) from `/data/logs/coraza-audit.log` (shared volume, read-only access for the UI). Filterable by:

- Domain
- Rule ID
- Severity
- Action (detected / blocked)
- Time range

Each entry shows the trigger details as columns - timestamp, action (DETECTED / BLOCKED), rule ID, client IP, and URI:

```
2026-07-22 14:32:11  BLOCKED  941100  203.0.113.7  GET /search?q=<script>
```

Exclusions are managed from the per-domain exclusions page.

---

## Security Model

| Control | Implementation |
|---|---|
| **AC-3** - Access control | Bearer token auth on all UI routes; Admin API never exposed beyond Docker network |
| **AC-4** - Info flow | UI writes only to `ui-managed/` volume; base Caddyfile mounted `:ro` |
| **AU-12** - Audit logging | All UI actions logged to stdout in JSON with actor, timestamp, action, domain |
| **CSP** - Browser content security | `Content-Security-Policy` on every response (`default-src 'self'`); assets self-hosted and embedded in the binary (Pico CSS v2.1.1 pinned, no CDN); no inline scripts or styles |
| **SC-8** - Transmission security | UI binds to `0.0.0.0:8080` by default; host exposure restricted via compose port mapping, external access via Caddy+mTLS if needed |
| **SC-28** - Protection at rest | `.env` permissions enforced at `600`; token never stored in config files |
| **SI-4** - Monitoring | Log viewer surfaces WAF detections (implemented); one-click exclusion path discourages disabling (planned) |
| **CM-3** - Config change control | Every write creates a snapshot before applying; UI rollback implemented (snapshot restore + reload) |

### Threat model

The UI assumes the **Docker network is trusted** (same compose stack). If Caddy itself is compromised, the Admin API is accessible - this is a known tradeoff for the hot-reload capability. Mitigations:

- Admin API is **localhost-only** within Docker (`caddy:2019`, not exposed to host)
- The UI container has **no access to certs, base Caddyfile, or Ansible vault**
- All writes are **audited** and **reversible**
- `ui-managed/` isolation limits blast radius to runtime WAF overrides only

---

## Ansible Integration

The only required change to your Ansible roles is:

**`group_vars/all/caddy.yml`**

```yaml
# Enable Admin API when caddy-waf-ui is present on this node
caddy_admin_enabled: "{{ caddy_ui_enabled | default(false) }}"
```

**`host_vars/{node}.yml`** (per node that runs the UI)

```yaml
caddy_ui_enabled: true
```

**`Caddyfile.j2`** - add one line to each site block:

```jinja
{{ svc.domain }} {
    import /etc/caddy/ui-managed/ip-rules-{{ svc.domain | replace('.', '_') }}.conf
    import /etc/caddy/ui-managed/waf-{{ svc.domain | replace('.', '_') }}.conf
    ...
}
```

Managed blocks never `import waf` (the overlay embeds its own `coraza_waf`). The slug is `domain.DomainSlug(domain)` - lowercase, `.` → `_`, `*` → `wildcard`, `-` → `_` - and Ansible must pre-create empty placeholders for both files before first boot (a specific import that is missing hard-fails Caddy startup). Exclusions are reached via the Coraza internal `Include` inside the overlay, never via the Caddyfile. See [INTEGRATION.md](./INTEGRATION.md) §5.

Ansible never writes to `ui-managed/`. The volume is owned exclusively by `caddy-waf-ui`. Subsequent `ansible-playbook` runs update the base Caddyfile only - they do not affect UI-managed overrides.

---

## Rollback

Before every write, the UI snapshots the current state:

```
/backups/{domain}/
    ├── 2026-07-22T14-00-00Z.waf.conf
    ├── 2026-07-22T13-45-00Z.ip-rules.conf
    └── ... (up to CADDY_UI_BACKUP_KEEP snapshots)
```

Rolling back:

1. Select domain → History tab
2. View diff between current and snapshot
3. Click Rollback → UI writes snapshot + calls `POST /load` on Caddy Admin API
4. Snapshot of the pre-rollback state is saved first (rollback is itself reversible)

---

## Roadmap

The product evolution, milestone breakdown (from `v1.0.0` foundation to `v3.0.0` enterprise IaC automation), and technical controls are tracked in the dedicated [ROADMAP.md](./ROADMAP.md).

| Horizon | Primary Focus | Reference |
|---|---|---|
| **v1.x** | Core UI sidecar, NIST hardening, wildcard domains, and safe changes and configuration export | [ROADMAP.md#-upcoming-milestones](./ROADMAP.md#-upcoming-milestones) |
| **v2.x** | Granular Coraza Paranoia Level tuning, CIDR radix matching, security dashboard | [ROADMAP.md#v200--granular-waf--coraza-engine-tuning](./ROADMAP.md#v200--granular-waf--coraza-engine-tuning) |
| **v3.x** | Ansible YAML export, Vault integration, and Admin API mTLS authentication | [ROADMAP.md#v300--enterprise-iac--automation](./ROADMAP.md#v300--enterprise-iac--automation) |

---

## 🔒 Security

This project follows a **coordinated disclosure** policy.
If you discover a vulnerability, **do not open a public issue**.
See [SECURITY.md](./SECURITY.md) for reporting instructions, response timelines, and the accepted residual risk on the Caddy Admin API channel.

---

## 📋 Changelog

See [CHANGELOG.md](./CHANGELOG.md) for the full version history.
The project follows [Keep a Changelog](https://keepachangelog.com/) and [Semantic Versioning](https://semver.org/).

---

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](./CONTRIBUTING.md) before opening a PR.  
This project follows [Conventional Commits](https://www.conventionalcommits.org/) and the Developmi engineering standard.

---

## License

Copyright © 2026 Miguel Lozano | Developmi.  
Licensed under the [MIT License](./LICENSE).

---

## 🤝 Contact & support

**Maintained by:** Miguel Lozano | Developmi

- **Role:** Infrastructure & DevSecOps Consultant
- **Philosophy:** _Security is not a feature; it is the baseline._
- **Website:** [developmi.com](https://developmi.com)
- **GitHub:** [Miguel Lozano](https://github.com/Miguel-DevOps)
- **LinkedIn:** [Miguel Lozano](https://www.linkedin.com/in/miguel-dev-ops)
