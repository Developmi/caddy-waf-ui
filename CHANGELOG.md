# Changelog - caddy-waf-ui

All notable changes to this project will be documented in this file.

Format: [Keep a Changelog](https://keepachangelog.com/) · Versioning: [Semantic Versioning](https://semver.org/)

---

## [1.5.0] - 2027-01-02

### Upgrade notes

* A site whose overlay the Caddyfile does not import is now refused.
* The first allowlist entry through the API needs `"confirm_allowlist": true`.
* Signing out ends every browser session; sessions also end after 15 minutes without requests, and on restart.
* Stacks that share `caddy_data` with the UI need the `audit-log-init` service and `group_add: ["1337"]` on the UI.
* Behind a proxy, set `trusted_proxies` so IP rules see the visitor.
* Parameter exclusions saved by earlier versions never took effect. They do from the next change or rollback of that site, and exports already write them in the effective form: review them.
* `EXAMPLE_APP_IMAGE` is no longer read.

### Added

* Export of a site as a standalone Caddyfile block or as `hardened` `ingress.yml` keys.
* Removal of single exclusions and IP rules.
* Preflight of every change with the Admin API `/adapt`, and a warning when Caddy has no WAF engine.
* Session inactivity timeout (`CADDY_UI_SESSION_TIMEOUT`).
* Detections, recent entries and the reported rule set on the Overview.
* `make test-e2e`: end-to-end tests against a real `caddy-waf`, also in CI.

### Fixed

* Saved exclusions now reach the running WAF, and parameter-scoped ones take effect.
* IP rules match the visitor behind a proxy and block sites that use `handle`.
* Detections show up: readable audit log in the compose stack, Coraza's real timestamp format.
* Sites on non-default ports no longer have every change reverted.
* Concurrent rule changes no longer drop each other, and two changes within a second keep both snapshots.
* Version and paths on screen come from the build and the configuration.
* Rolling back to the oldest snapshot works, legacy exclusions are upgraded on rollback, a commented import no longer counts, and exclusions are refused until the site has a WAF mode.
* The healthcheck probes the bound address.
* The compose example backend starts; stylesheet icons are no longer blocked by the CSP.

### Security

* Audit log entries no longer include request bodies.
* The CSRF token is only read from the request body.
* Token guessing on page routes is rate limited, and a logout cannot be outlived by a concurrent renewal.
* Golang builder image digest refreshed.

---

## [1.4.10] - 2026-12-26

### Changed

* **Base image & upstream stack alignment (`fix(docker)`)**: Bumped runtime and `example-app` base image to `alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e` (retaining `busybox`/`busybox-binsh`/`ssl_client=1.38.0-r13` transitional pin for `CVE-2026-124747`) and default `CADDY_WAF_IMAGE` to `ghcr.io/developmi/caddy-waf:v3.10.0@sha256:23ae701ff04ae23dc69939d4f549c8751ca35fc52a0b2f97915e994b6f1dbab2` across `docker-compose.yml`, `.env.example`, `README.md`, and `.trivyignore.yaml`.
* **Toolchain refresh (`chore(tools)`)**: Bumped `trivy` (`0.77.0`), `hadolint` (`2.17.0`), `cosign` (`3.1.7`), `syft` (`1.58.0`), `rekor-cli` (`1.6.6`), `yq` (`4.55.1`), `shellcheck` (`0.12.0`), `uv` (`0.14.0`), `golangci-lint` (`2.16.0`), and `go-ftw` (`2.8.0`) in `tools/versions.mk` with verified SHA-256 checksums.
* **Python dev deps (`chore(deps)`)**: Removed unused `zizmor>=1.26.1` from `pyproject.toml` and `uv.lock` (`zizmor` runs via pinned `tools/bin/zizmor`).

### Fixed

* **Documentation & VEX parity (`docs`, `chore(security)`)**: Updated stale `busybox=1.38.0-r9` impact statement in `vex/caddy-waf-ui-vex.json` to `1.38.0-r13`, clarified `uv` vs `tools/bin/zizmor` in `CONTRIBUTING.md`, and added the missing `[1.4.9]` compare link in `CHANGELOG.md`.

---

## [1.4.9] - 2026-12-22

### Changed

* **Structured log key (`fix(domain)`)**: scanner warnings now report the overlay file name under the `file` key instead of `archivo`. Log pipelines that filter or alert on `archivo` must switch to `file`.
* **Upstream baseline sync (`docs`, `fix(compose)`)**: `Caddyfile.example` follows the `caddy-waf:v3.9.1` baseline (global `metrics`, `(upstream_resilience)` snippet on every `reverse_proxy`, `email {$ACME_EMAIL:}`). Copy it over any local `Caddyfile` (the integration tests require both to be byte-identical). The `caddy-waf` compose healthcheck now probes `:2019/metrics` instead of `pgrep caddy`.

### Added

* **Build version in the binary**: `-X main.version` is stamped from the `VERSION` build argument (tag version on release builds, `dev` otherwise) and logged at startup.
* **`CODEOWNERS`**: every pull request requires a maintainer review.
* **Tests**: `main()` exit path and startup version log (`cmd/server` coverage 80% to 100%), scanner log key, and an example-Caddyfile baseline check.

### Fixed

* **`SECURITY.md` signature verification**: the `cosign verify` identity now uses `refs/tags/v<version>`, matching the tag-triggered signing workflow.
* **Language consistency**: remaining Spanish fixtures, comments, and test data translated to English.

---

## [1.4.8] - 2026-12-20

### Security

* **BusyBox CVE-2026-124747 Remediation (`fix(docker)`, `chore(security)`)**: Upgraded `busybox`, `busybox-binsh`, and `ssl_client` pins in `Dockerfile` to `1.38.0-r13` (resolving `CVE-2026-124747`); pruned resolved `CVE-2026-107494` and `CVE-2026-140044` exceptions from `.trivyignore.yaml`; scoped `CVE-2026-116587` (`caddy-waf:v3.9.1`) and `CVE-2026-124747` (`1.38.0-r9` base digests) with deadline `2027-01-19`.

### Changed

* **Upstream `caddy-waf` Alignment & Hygiene (`fix(docker)`, `ci`, `chore(git)`, `docs`)**: Updated default `CADDY_WAF_IMAGE` pin to `ghcr.io/developmi/caddy-waf:v3.9.1@sha256:b2af2587337d44af59ef06c49fca36011c3a8cc98251e8ad41966ee1ce2ef53e` across `docker-compose.yml`, `.env.example`, and `README.md`; annotated `upload-sarif` SHA pin with `# v4.39.5` in `build.yml`; aligned `.gitignore` (`*.env`, `!*.env.example`, `.vscode/*`); synced `README.md` (Go `1.27.5` badge, `v3.9.1+` prerequisites) and `CONTRIBUTING.md` (`go 1.27.5`).

---

## [1.4.7] - 2026-12-14

### Changed

* **Runtime & Base Image Upgrades (`chore(deps)`, `fix(docker)`)**: Upgraded Go toolchain and `go.mod` to **Go 1.27.5** (`golang:1.27.5-alpine`), runtime base image to **Alpine 3.25.0** (`busybox`, `busybox-binsh`, `ssl_client` pinned to `1.38.0-r9`), and Compose `CADDY_WAF_IMAGE` / `EXAMPLE_APP_IMAGE` to `caddy-waf:v3.8.0` and `alpine:3.25.0`.
* **Documentation & VEX Alignment (`docs`, `chore(security)`)**: Updated `vex/caddy-waf-ui-vex.json` impact statements for `golang:1.27.5-alpine` and `alpine:3.25.0`; synced `AGENTS.md` (`openssl=3.5.10-r0`, `Go 1.27.5`, `Alpine 3.25.0`, `build.yml`), `README.md`, and `SECURITY.md` (`v1.4.7`).

---

## [1.4.6] - 2026-12-02

### Security

* **BusyBox & OpenSSL CVE Remediation (`fix(docker)`, `chore(security)`)**: Pinned `busybox=1.37.0-r32`, `busybox-binsh=1.37.0-r32`, and `ssl_client=1.37.0-r32` in `Dockerfile` to mitigate `CVE-2026-140044`; expanded `vex/caddy-waf-ui-vex.json` (`not_affected` for compile-time-only `golang:1.27.4-alpine` builder packages `CVE-2026-140044` and `CVE-2026-107494`); and added `purl`-scoped 30-day `.trivyignore.yaml` exceptions for unpatched upstream base layers (`alpine:3.24.4` and `caddy-waf:v3.7.2`) while enforcing `1.37.0-r32` and `3.5.10-r0` on the final runtime image.

---

## [1.4.5] - 2026-12-01

### Changed

* **Container Hardening & Digest Pinning (`fix(docker)`)**: Pinned `golang:1.27.4-alpine`, `alpine:3.24.4`, `ghcr.io/developmi/caddy-waf:v3.7.2`, and `example-app` (`alpine:3.24.4`) to immutable `@sha256:` digests; updated Alpine `openssl` pin to **3.5.10-r0**; added `pids_limit` and uniform runtime containment across all Compose services; aligned `.dockerignore` with depth-prefixed secret exclusions; fixed `SC2013` in `scripts/init-ui-managed.sh`.
* **Deterministic Toolchain & 3-Workflow CI (`ci(workflows)`)**: Replaced `docker-build-scan-sign.yml` with `build.yml` (digest-first push, `make scan-image` per arch, `tools/bin/cosign` keyless sign + `cosign verify`, `tools/bin/syft` CycloneDX SBOM + `cosign attest` + SLSA provenance + `cosign verify-attestation`, and owner-aware digest rollback); aligned `Makefile`, `tools/versions.mk`, `tools/install.sh` (removed host `trivy` symlink), `lint.yml`, `test.yml` (`actions/setup-go` v7.1.0), and `.github/dependabot.yml` (`uv`, `docker-compose`, `groups`).
* **Documentation & Repository Hygiene (`docs`, `chore(git)`)**: Aligned `.gitignore` with the zero-trust master; updated `README.md` dynamic badges, license footer, and Contact role; aligned `CONTRIBUTING.md` (Go `1.27.4`) and `SECURITY.md` (`build.yml` Cosign identity).

### Security

* **OpenVEX & Scoped Trivy Exception (`chore(security)`)**: Added `vex/caddy-waf-ui-vex.json` (`not_affected` for builder-only `CVE-2026-124709` under `CGO_ENABLED=0`) and scoped 30-day `.trivyignore.yaml` exception (`CVE-2026-116587` in external `caddy-waf:v3.7.2`).

---

## [1.4.4] - 2026-11-20

### Changed

* **Alpine 3.24 Package Pin Alignment (`fix(docker)`)**: Updated `openssl` pin to **3.5.9-r1** in `Dockerfile` to match upstream Alpine 3.24 APKINDEX refresh.
* **CI Actions Modernization (`ci(deps)`)**: Updated `docker/login-action` to **v4.8.0**, `sigstore/cosign-installer` to **v4.1.3**, and `github/codeql-action/upload-sarif` to **v4.39.3** (`e9c4b4b153701845b921f167180044d14fe89b94`).
* **Tooling Stability (`fix(tools)`)**: Pinned `govulncheck` to **v1.9.0** in `tools/versions.mk` to ensure compatibility with GitHub Actions runner ambient toolchains.

---

## [1.4.3] - 2026-11-16

### Security

* **Go 1.27.4 Toolchain Upgrade (`chore(deps)`)**: Updated toolchain and `go.mod` to **Go 1.27.4** and builder stage to `golang:1.27.4-alpine`, mitigating stdlib `net/http` race condition (CVE-2026-97054) and cgo/compiler flag injection vulnerabilities (CVE-2026-97043, CVE-2026-97042, CVE-2026-97041).

### Changed

* **Alpine 3.24.4 Runtime (`chore(deps)`)**: Updated base image to `alpine:3.24.4` with verified `ca-certificates=20261020-r0`, `openssl=3.5.9-r0`, and `tzdata=2026f-r0` package pins.
* **Development Tooling (`chore(tools)`)**: Upgraded Trivy to **0.76.2** with updated asset checksums in `tools/versions.mk`.
* **CI Dependencies (`ci(deps)`)**: Updated GitHub Actions (`upload-sarif`, `setup-uv`) to latest pinned commit SHAs.
* **Upstream caddy-waf Alignment (`chore(deps)`)**: Updated default `caddy-waf` reference to **v3.7.0** across `docker-compose.yml`, `.env.example`, `README.md`, and `INTEGRATION.md`.

---

## [1.4.2] - 2026-11-04

### Changed

* **Alpine 3.24.3 Package Pin Alignment (`fix(docker)`)**: Updated `tzdata` pin to **2026f-r0** in `Dockerfile` to match upstream Alpine 3.24 APKINDEX refresh.
* **Compose Default Fallback (`fix(compose)`)**: Added default fallback `ACME_EMAIL=${ACME_EMAIL:-admin@example.com}` in `docker-compose.yml` to prevent Caddyfile parsing errors on bare boots without a custom `.env`.
* **Upstream caddy-waf Alignment (`chore(deps)`)**: Updated default `caddy-waf` reference to **v3.6.3** across `docker-compose.yml`, `.env.example`, `README.md`, and `INTEGRATION.md`.

---

## [1.4.1] - 2026-10-28

### Changed

* **Runtime Base Image (`chore(deps)`)**: Upgraded runtime to **Alpine 3.24.3** with verified `ca-certificates=20261020-r0` pin (aligned with Alpine 3.24.3 APKINDEX).
* **Go Toolchain (`chore(deps)`)**: Upgraded build stage to `golang:1.27.3-alpine` and updated `go.mod` to Go 1.27.3.
* **Development & CI Tooling (`chore(deps)`)**: Upgraded Trivy to **0.76.1** in `tools/versions.mk` and CI workflows.
* **Upstream caddy-waf Alignment (`chore(deps)`)**: Updated default `caddy-waf` reference to **v3.6.2** across `docker-compose.yml`, `.env.example`, `README.md`, and `INTEGRATION.md`.

---

## [1.4.0] - 2026-10-11

### Added

* **Native Fuzz Testing (`feat(testing)`)**: Added native Go fuzzing harnesses (`internal/domain/slug_fuzz_test.go`, `internal/logs/reader_fuzz_test.go`) validating domain slug sanitation and corrupted Coraza audit log parsing resilience against arbitrary mutation streams (`make test-fuzz`).
* **Enforced Coverage Gate (`feat(ci)`)**: Added automated statement coverage gate (`make test-coverage-gate`) ensuring repository code coverage strictly meets or exceeds 85% across all packages (verified at 92.8%).

### Security & Hardening

* **Container Security Gate (`feat(security)`)**: Integrated Trivy v0.74.0 container vulnerability scanning (`make test-security`) into the testing toolchain and unified `make test`, enforcing 0 HIGH and 0 CRITICAL findings with host detection and pinned release verification.
* **Numeric UID Container Hardening (`fix(docker)`)**: Resolved Hadolint DL3066 by switching to deterministic numeric `USER 1000:1000` with explicit `addgroup -g 1000 uiuser && adduser -u 1000 -G uiuser -D uiuser` in `Dockerfile`.
* **Go Toolchain & Context Safety (`chore(deps)`)**: Upgraded builder image to `golang:1.27.2-alpine` and updated `go.mod` to Go 1.27.2. Enforced context-aware HTTP requests (`http.NewRequestWithContext`) in `internal/caddy/admin.go`.
* **Advanced Static Analysis (`feat(lint)`)**: Enabled security linters `bodyclose`, `nilerr`, `noctx`, and `contextcheck` in `.golangci.yml` with zero false-positives.
* **Upstream caddy-waf Alignment**: Updated default `caddy-waf` container image tag from `v3.6.0` to `v3.6.1` across `docker-compose.yml`, `.env.example`, `README.md`, and `INTEGRATION.md`.
* **Dev Tools Updates**: Bumped `golangci-lint` to `v2.14.0`, `govulncheck` to `v1.8.0`, and pinned `trivy` to `v0.74.0` in `tools/versions.mk`.

---

## [1.3.0] - 2026-10-07

### Added

* **Wildcard Domain Support (`feat(service)`)**: Enabled support for wildcard domains (`*.example.com`) across domain validation, API mutations, overlay rendering, and integration tests, aligning with `DomainSlug` filesystem conventions.
* **Service Mutation Serialization (`fix(concurrency)`)**: Added process-wide mutex `chainMu` to serialize overlay backups, writes, and Caddy Admin API reloads, preventing race conditions and backup timestamp collisions under concurrent load.
* **Rate Limiting & CSP Baseline (`feat(caddyfile)`)**: Aligned [Caddyfile.example](file:///mnt/Workspace/_02_SECURITY/caddy-waf-ui/Caddyfile.example) with `caddy-waf` v3.6.0 by adding `(rate_limiting)` snippet, global `order rate_limit before basicauth`, and `Content-Security-Policy` header in `(security_headers)`.

### Security & Dependencies

* **Rate Limiter Host Keying Fix (`fix(security)`)**: Resolved client rate limiter bypass where ephemeral TCP ports were included in bucket keys. Stripped ports via `net.SplitHostPort` in `Login` and `API` middlewares, enforcing strict per-client IP throttling regardless of socket churn.
* **Upstream caddy-waf Alignment**: Updated default `caddy-waf` container image tag from `v3.5.5` to `v3.6.0` (incorporating Caddy 2.11.7 and OWASP CRS v4.30.0) across `docker-compose.yml`, `.env.example`, `README.md`, and `INTEGRATION.md`.
* **Runtime Alpine & Package Pins Hardening**: Bumped runtime image to `alpine:3.24.2` and updated package pins (`openssl=3.5.9-r0`, `tzdata=2026e-r0`) in `Dockerfile`, maintaining 0 CVEs on Trivy scan and full Go stdlib purity.
* **CI/CD Actions Updates**: Updated GitHub Actions pins including `astral-sh/setup-uv` to `v10.2.0`, `docker/setup-buildx-action` to `v4.4.1`, and `docker/build-push-action` to `v7.4.0`.

### Documentation

* **Accurate Rate Limiting & Standards Alignment**: Updated `SECURITY.md` to document active token-bucket rate limiting, reconciled component trees in `ARCHITECTURE.md` and `README.md` (`internal/config`, `internal/ratelimit`), translated residual Spanish terms in `INTEGRATION.md`, and aligned badges to `v1.3.0`.

---

## [1.2.0] - 2026-09-25

### Added

* **Perimeter Security Hardening (`feat(caddyfile)`)**: Added `(security_headers)` snippet (`-Server`, `-X-Powered-By`, `Permissions-Policy`, `X-Permitted-Cross-Domain-Policies`, CSP/HSTS) and defense-in-depth `@sensitive_paths` block returning 403 Forbidden on `.git`, `.env`, and sensitive files.
* **Modernized Makefile**: Introduced unified `make test` combining format checks, vetting, 5 linters, and race-detected tests, alongside granular test targets (`test-unit`, `test-race`, `test-coverage`, `test-integration`, `test-pkg`) and ergonomics (`fmt-fix`, `clean`).

### Security

* **Least-Privilege Pipeline Decoupling (`ci(pipeline)`)**: Decoupled `docker-build-scan-sign.yml` into a 3-job workflow (`scan` with read-only permissions, `test` gate, and tag-only `publish` with scoped Cosign, SLSA, and GHCR write permissions). Configured with `cancel-in-progress: false` to ensure atomic artifact generation.

### Testing

* **Enterprise Statement Coverage (≥ 90%)**: Elevated unit and statement test coverage above 90% across all packages (`internal/config` 100%, `internal/auth` 96.1%, `internal/waf` 95.1%, `internal/logs` 94.3%, `internal/iprules` 93.1%, `internal/ratelimit` 92.7%, `internal/ui` 92.6%, `internal/domain` 92.6%, `internal/service` 92.4%, `internal/caddy` 92.2%, `internal/files` 91.3%, `cmd/server` 80.0%), achieving **92.8%** global statements coverage. Added branch coverage for HTTP streaming passthroughs (`Flusher`, `Hijacker`, `ReaderFrom`).

### Changed

* **Upstream caddy-waf Alignment**: Updated default `caddy-waf` container image tag from `v3.5.4` to `v3.5.5` across `docker-compose.yml`, `.env.example`, `README.md`, `INTEGRATION.md`, and `Dockerfile`.
* **Metadata & Badges**: Synchronized manifest versions (`pyproject.toml`, `uv.lock`), documentation badges, and security policies to `v1.2.0`.

---

## [1.1.2] - 2026-09-23

### Fixed

* **CI/CD SBOM Release Asset Upload**: Disabled `upload-release-assets` in `anchore/sbom-action` (`docker-build-scan-sign.yml`) to prevent 403 `Resource not accessible by integration` errors when generating SBOMs. OCI SBOM attestation via Cosign (`cosign attest`) remains active and fully functional.
* **GHCR Rollback API Compatibility**: Removed invalid `-f confirm=true` flag in the GitHub Actions package version rollback step, aligning with the GitHub REST API DELETE endpoint schema.

### Changed

* **Upstream caddy-waf Alignment**: Updated default `caddy-waf` container image tag from `v3.4.0` to `v3.5.4` across `docker-compose.yml`, `.env.example`, `README.md`, and `INTEGRATION.md` (incorporating coraza-caddy v2.6.1 and zero Trivy findings).
* **Metadata & Badges**: Synchronized manifest versions and documentation badges to `v1.1.2`.

---

## [1.1.1] - 2026-09-23

### Security

* **Supply Chain Integrity**: Implemented cryptographic SHA256 checksum verification in `tools/install.sh` and `tools/versions.mk` for pre-compiled third-party tool binaries (`actionlint`, `hadolint`, `golangci-lint`), enforcing fail-closed integrity prior to extraction and execution.
* **Container Hardening**: Defined explicit memory and CPU constraints across all Compose services, added bounded JSON log rotation (`max-size: "10m"`, `max-file: "3"`), and enforced container lockdown directives (`no-new-privileges: true`, `cap_drop: [ALL]`, `tmpfs`) on the `ui-config-init` service.
* **Workflow Permissions**: Enforced least-privilege scoping in `docker-build-scan-sign.yml` by reducing workflow-level permissions to `contents: read` and scoping write capabilities (`packages`, `id-token`, `attestations`, `security-events`) exclusively to the build and publish job.

### Fixed

* **Dockerfile Package Pins**: Updated pinned Alpine 3.23 package versions (`ca-certificates=20260909-r0`, `tzdata=2026d-r0`) to resolve upstream package repository breakage during Docker image builds while retaining the `openssl=3.5.8-r0` pin for CVE-2026-14456 mitigation.

### Changed

* **CI Efficiency**: Added concurrency groups (`cancel-in-progress: true`) and markdown path filters (`paths-ignore`) to build and lint workflows to eliminate redundant runner consumption.
* **Documentation & Metadata**: Synchronized badges, manifest versions, and supported security matrices to `v1.1.1`. Translated residual Spanish comments in `.env.example` and aligned non-root user documentation in `AGENTS.md`.

---

## [1.1.0] - 2026-09-07

### Security

* **CVE-2026-14456 (OpenSSL DoS)**: Pinned `openssl=3.5.8-r0` in the runtime image (transient pin; tracked in the Dockerfile comment for removal once alpine 3.23.6/3.24.2 publish the fixed version). Trivy gate now reports 0 HIGH/CRITICAL findings for the image.
* **Login rate limiting**: Token-bucket limiter (zero-dependency, stdlib only) on `POST /login` — 5 attempts/min per client plus a 60/min global ceiling, `429 + Retry-After` without `Set-Cookie`. Failed logins now emit a structured `slog` security event (`login rejected`, `remote_ip`) without logging credentials.
* **API rate limiting**: `/api/*` limited to 120 req/min with burst 30, applied outside authentication so unauthenticated probes also burn budget. `/health`, `/static/` and SSR page GETs stay exempt.
* **Session cookie expiry**: `Max-Age=43200` (12h) on the session cookie, bounding the exposure window after a manual token rotation (stateless design kept; logout unchanged).
* **Server hardening**: `WriteTimeout: 30s`, `IdleTimeout: 60s`, `MaxHeaderBytes: 1 MiB` alongside the existing `ReadHeaderTimeout` (via extracted `newServer`). Conditional HSTS (`max-age=31536000`) emitted only when `X-Forwarded-Proto: https` is present, so it activates automatically behind a TLS-terminating proxy without breaking loopback/Tailscale HTTP access.
* **CI supply-chain gates**: `govulncheck` pinned to `v1.7.0` in `tools/versions.mk` and run as `make vuln` on PRs and main (no more floating `@latest`; integrity via Go checksum DB). Trivy SARIF now uploads on main and even when the gate fails (`if: always()`), so findings reach the Security tab while the fail-on-HIGH/CRITICAL gate stays enforced.
* **Docs**: `README.md`, `.env.example` and `SECURITY.md` document the LAN exposure risk of the default `CADDY_UI_BIND=0.0.0.0:8080` and the loopback/Tailscale mitigations. The default binding is intentionally unchanged.

### Changed

* **Full ES→EN normalization**: All source comments, log/error messages, user-visible API messages and test case names translated from Spanish to English. Removed the `misspell` Spanish-word exclusion from `.golangci.yml`; `make lint-go` reports 0 issues. No behavior, identifier, route, or env-var changes.

---

## [1.0.0] - 2026-08-21

### Added

* **Core Architecture & Integration**: Initial project scaffold. Added `INTEGRATION.md` defining the three-repo deployment contract, two-channel model (GitOps baseline vs UI runtime deltas), per-slug imports, drift sync, emergency change procedure, and compensating controls.
* **WAF & Security Configurations**:
* WAF mode toggle per site (DetectionOnly / On / Off).
* CRS exclusion CRUD per site (by ID and tag). Parameter-scoped exclusions generate `ARGS:<param>` rules with auto-assigned IDs (9000001+); URI-level exclusions stay as bare `SecRuleRemoveById/Tag`.
* IP allowlist/denylist per site using Caddy native matchers.
* **Web UI (SSR)**: 7 server-rendered pages (login, overview, sites, exclusions, IP rules, logs, rollback) via `html/template` and `go:embed`. Implemented PRG (Post/Redirect/Get) flow with flash messages. Branded as **Caddy WAF UI** with a WCAG AA accessibility pass (responsive scaling, ≥4.5:1 contrast, sequential headings, labeled controls, and keyboard-focusable toast dismiss).
* **Audit & Access Logging**:
* Structured JSON access logging (NIST AU-12): Every authenticated request (and CSRF 403 rejections) emits a `ui_request` entry with method, path, remote IP, and status.
* Coraza audit log reader: Bounded tail read (2 MiB, no streaming) of `CADDY_UI_AUDIT_LOG` (default `/data/logs/coraza-audit.log`) with action filtering, case-insensitive search, and pagination.
* **Snapshots & Rollback**: Snapshot system on write (retaining 10 snapshots per domain). Added `GET /api/sites/{domain}/backups` and `POST /api/sites/{domain}/rollback` REST endpoints, alongside a manual Rollback UI tab.
* **Environment & Infrastructure**:
* `CADDY_UI_LOG_LEVEL` (debug/info/warn/error) controls runtime-tunable JSON log level.
* `CADDY_UI_CADDYFILE` (default `/etc/caddy/Caddyfile`) read by reload and sent to `POST /load`.
* `CADDY_UI_INCLUDE_DIR` defines the Caddy-side view of the overlay directory.
* Docker Compose stack with `ui-managed/` volume isolation. Includes a `ui-config-init` one-shot service to safely create missing overlay imports before Caddy starts. Root `.gitignore` and `.dockerignore` exclude secrets/artifacts. Added public `GET /health` endpoint for container HEALTHCHECK.
* **Service Layer & Reloads**: Consolidated operations into a shared `internal/service` layer that executes the `validate → backup → generate → write → reload → audit` chain. Includes automatic overlay restore if the Caddy hot-reload fails, leaving no partial overlay.
* **File System Writes**: Overlays now use atomic file writes (`write-temp → rename`) and are written as `0644` (world-readable) so the Caddy container (uid 1337) can read them. Overlays contain no secrets.
* **Overlay Structure**: WAF mode overlay is now an inline `coraza_waf { ... }` block (no named snippet wrapper) directly importable inside site blocks.

### Security

* **Domain Validation**: `ValidateDomain` enforces strict RFC 1035 hostnames before any use in paths, templates, or backups. Invalid domains return a `400 Bad Request` (`ErrInvalidDomain`).
* **Hardened UI Container**: Read-only rootfs, `cap_drop: ALL`, `no-new-privileges`, tmpfs `/tmp`, and OCI labels. Pipeline Trivy scans now include `secret` and `misconfig`.
* **Authentication & CSRF**: Cookie-session login (HttpOnly, Secure, SameSite=Strict) and HMAC-CSRF double-submit protection on every form. API uses constant-time Bearer token comparison.

[1.5.0]: https://github.com/developmi/caddy-waf-ui/compare/v1.4.10...v1.5.0
[1.4.10]: https://github.com/developmi/caddy-waf-ui/compare/v1.4.9...v1.4.10
[1.4.9]: https://github.com/developmi/caddy-waf-ui/compare/v1.4.8...v1.4.9
[1.4.8]: https://github.com/developmi/caddy-waf-ui/compare/v1.4.7...v1.4.8
[1.4.7]: https://github.com/developmi/caddy-waf-ui/compare/v1.4.6...v1.4.7
[1.4.6]: https://github.com/developmi/caddy-waf-ui/compare/v1.4.5...v1.4.6
[1.4.5]: https://github.com/developmi/caddy-waf-ui/compare/v1.4.4...v1.4.5
[1.4.4]: https://github.com/developmi/caddy-waf-ui/compare/v1.4.3...v1.4.4
[1.4.3]: https://github.com/developmi/caddy-waf-ui/compare/v1.4.2...v1.4.3
[1.4.2]: https://github.com/developmi/caddy-waf-ui/compare/v1.4.1...v1.4.2
[1.4.1]: https://github.com/developmi/caddy-waf-ui/compare/v1.4.0...v1.4.1
[1.4.0]: https://github.com/developmi/caddy-waf-ui/compare/v1.3.0...v1.4.0