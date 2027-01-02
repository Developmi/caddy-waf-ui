# Roadmap - caddy-waf-ui

This document outlines the evolutionary direction, planned milestones, and architectural roadmap for `caddy-waf-ui`.

The project adheres to strict **Go standard-library purity** (zero third-party Go runtime dependencies), minimal attack surface, least-privilege containerization, and seamless 1:1 integration with [caddy-waf](https://github.com/Developmi/caddy-waf) and Ansible-managed infrastructure.

---

## 🧭 Milestone Overview

```mermaid
flowchart LR
    A["v1.0 - v1.4 (Completed)\nFoundations & Quality Gates"] --> B["v1.6.0 (Next Minor)\nLog Viewer & Data Mobility"]
    B --> C["v2.0.0 (Major)\nGranular WAF Tuning"]
    C --> D["v2.x (Analytics & Edge)\nMetrics & Streaming"]
    D --> E["v3.0.0 (Enterprise)\nIaC Automation & Vault"]
```

---

## 🧭 North Star

`caddy-waf-ui` is the **safe-change control plane for a self-hosted caddy-waf edge**: every change an operator makes follows one reversible loop (validate, snapshot, apply, verify, roll back), stays auditable, and can be exported as code. It is deliberately small and does not try to be a general WAF console.

What follows from that, in priority order:

1. **Safety before features**: re-authentication for destructive actions and mTLS to the Admin API come before any new tuning screen.
2. **Sidecar parity with caddy-waf**: each caddy-waf release defines the supported baseline; the UI tracks it and declares the compatibility range, never the other way around.
3. **Presets for the workloads that sit behind the edge**: per-site tuning profiles (for example a hardened WordPress profile with its CRS exclusions) so common stacks start from a reviewed baseline instead of hand-written exclusions.
4. **GitOps exit**: the v3.0.0 Ansible/Vault export keeps the UI optional; the configuration it manages must always be reproducible without it (cloud-exit and sovereignty axes).
5. **Passive findings in, WAF rules out (exploratory)**: results from passive audits of a site (for example missing headers or exposed paths) can suggest exclusions or rules for review, never apply them automatically.

---

## 📌 Status & Milestones

### ✅ Completed Milestones

| Version | Milestone Scope | Delivered Features |
|---|---|---|
| **v1.0.0** | Core Foundation | Initial web UI sidecar, WAF mode toggle (`On` / `DetectionOnly` / `Off`), CRS rule exclusion management, IP allow/block lists, basic Coraza JSONL log viewer, snapshot rollbacks (`internal/caddy`, `internal/waf`, `internal/iprules`, `internal/logs`). |
| **v1.1.x** | Standards & CI Alignment | Standardized 100% English code/docs/UI copy, decoupled least-privilege CI/CD with Cosign OCI keyless signing, SLSA Level 3 provenance attestations, and Trivy automated vulnerability gates. |
| **v1.2.0** | Perimeter Hardening & Coverage | Perimeter security headers, defense-in-depth `@sensitive_paths` block, unit/statement test coverage raised above 92% across all internal packages with HTTP streaming passthrough coverage. |
| **v1.3.0** | Upstream Parity & Concurrency Safety | Aligned with upstream `caddy-waf:v3.6.0` (Caddy 2.11.7, CRS v4.30.0, Alpine 3.24.2 with pinned packages), wildcard domain support (`*.domain.tld`), service mutation mutex (`chainMu`) preventing reload races, client IP extraction fix in rate limiters (`net.SplitHostPort`), and CSP baseline headers. |
| **v1.4.0** | Quality & Hardening Gates | Native Go fuzz testing suite (`make test-fuzz`), automated statement coverage enforcement gate (`make test-coverage-gate`, $\ge 85\%$), Go 1.27.2 toolchain alignment with request context safety, advanced static analysis (`bodyclose`, `nilerr`, `noctx`, `contextcheck`), Hadolint DL3066 numeric user hardening (`USER 1000:1000`), and `caddy-waf:v3.6.1` upstream alignment. |
| **v1.4.1** | Runtime & Base Image Upgrade | Alpine 3.24.3 runtime base with verified `ca-certificates=20261020-r0`, Go 1.27.3 toolchain, Trivy 0.76.1, and upstream `caddy-waf:v3.6.2` alignment. |
| **v1.4.2** | Alpine Package Alignment & Compose Hardening | Pinned `tzdata=2026f-r0` in Alpine 3.24.3 runtime, added default compose fallback for `ACME_EMAIL`, and aligned default WAF image to `caddy-waf:v3.6.3`. |
| **v1.4.3** | Go 1.27.4 & Alpine 3.24.4 Maintenance | Upgraded Go toolchain to 1.27.4 (4 CVEs mitigated), runtime to Alpine 3.24.4, Trivy to 0.76.2, and aligned default WAF image to `caddy-waf:v3.7.0`. |
| **v1.4.4** | Alpine Package Alignment & Actions Modernization | Updated `openssl` pin to `3.5.9-r1` in Alpine 3.24.4 runtime, modernized GitHub Actions (`login-action` v4.8.0, `cosign-installer` v4.1.3, `upload-sarif` v4.39.3), and stabilized `govulncheck` at `v1.9.0`. |
| **v1.4.5** | Preflight Hardening, Digest-First CI & VEX | Pinned base and Compose images (`caddy-waf:v3.7.2`, `alpine:3.24.4`, `golang:1.27.4-alpine`) to `@sha256:` digests, bumped `openssl=3.5.10-r0`, enforced deterministic `Makefile`/`tools/` and 3-workflow CI (`build.yml` digest-first publish + `cosign verify`), added `vex/caddy-waf-ui-vex.json` + `.trivyignore.yaml`, and aligned docs/hygiene. |
| **v1.4.6** | BusyBox & OpenSSL CVE Remediation | Pinned `busybox`/`busybox-binsh`/`ssl_client` to `1.37.0-r32` (`CVE-2026-140044`), updated `vex/caddy-waf-ui-vex.json` for builder-only `CVE-2026-107494` and `CVE-2026-140044`, and scoped `.trivyignore.yaml` for unpatched upstream base layers. |
| **v1.4.7** | Go 1.27.5 & Alpine 3.25.0 | Go 1.27.5 toolchain, Alpine 3.25.0 runtime with pinned `busybox`/`openssl`, and upstream `caddy-waf:v3.8.0` alignment. |
| **v1.4.8** | Upstream v3.9.1 & BusyBox Fix | Default WAF image `caddy-waf:v3.9.1` by digest, `busybox` `1.38.0-r13` (`CVE-2026-124747`), pruned resolved exceptions. |
| **v1.4.9** | Audit Fixes & Upstream Baseline | `Caddyfile.example` aligned with the v3.9.1 baseline, `cosign verify` docs fixed, build version in the binary, English log key `file`, `CODEOWNERS`, `cmd/server` coverage 100%. |
| **v1.5.0** | Functional Control Plane | Preflight with `/adapt` and engine check, visitor-aware IP rules, effective exclusions and their removal, real detections, Caddyfile and `ingress.yml` export, session timeout, end-to-end suite against a real `caddy-waf`. |

---

### 🚀 Upcoming Milestones

#### 📦 v1.6.0 — Log Viewer & Data Mobility

The Caddy and WAF log viewer stays in the UI: reading why a request was blocked and fixing it without opening another dashboard is what sets it apart.

- [ ] **Log viewer**: filter by domain, rule ID and time range; "exclude this rule" from a log entry; entry detail with every rule that fired; Caddy access log next to the audit log.
- [ ] **Rule tags in the UI**: exclude by tag from the exclusions page, not only through the API.
- [ ] **Bulk Rule & Exclusion Import/Export (JSON)** with validation before any write.

Graphs and long-term history belong in Grafana, fed by the logs, not in this binary. Log rotation belongs to the stack that owns the volume.

---

#### 🛡️ v2.0.0 — Granular WAF & Coraza Engine Tuning

Focused on fine-tuning the Coraza WAF engine posture on a per-site basis.

- [ ] **Paranoia Level (PL 1–4) Per Site**:
  - UI control and overlay generator for `SecAction "id:900000,phase:1,nolog,pass,t:none,setvar:tx.paranoia_level=X"`.
  - Visual indicators displaying risk profile and false-positive potential per paranoia tier.
- [ ] **Anomaly Threshold Configuration**:
  - Custom inbound/outbound anomaly score thresholds per domain (`tx.inbound_anomaly_score_threshold`).
- [ ] **CIDR & Subnet Range Matching (`internal/iprules`)**:
  - Support high-performance IP range matching (`/24`, `/16`, IPv6 `/64`) using sorted radix-tree or binary search over standard library `net/netip`.
- [ ] **High-Impact Action Re-Authentication**:
  - Password or token confirmation prompt before destructive actions (full domain purge, global WAF disable, mass IP unblock).

---

#### 📊 v2.x — Metrics, Analytics & Traffic Control

- [ ] **v2.1.0 — UI Rate Limiting Management**:
  - UI configuration overlay for `caddy-ratelimit` directives per domain and path.
- [ ] **v2.3.0 — Protocol Specific Bypasses**:
  - WebSocket bypass toggles per site (`@websocket` matcher exclusion).
- [ ] **Append-Only Audit Forwarding**:
  - Optional syslog/RFC 5424 stream forwarding or webhook dispatcher for immutable remote log preservation outside operator reach (NIST AU-11, AU-12).

---

#### 🏢 v3.0.0 — Enterprise IaC & Automation

- [ ] **Vault-aware export**: the per-site export shipped in v1.5.0; a whole-inventory export remains.
- [ ] **mTLS Admin API Client Authentication**:
  - Support mutual TLS (`X.509` client certificates) for the Caddy Admin API (`CADDY_ADMIN_URL`), eliminating reliance on network-only perimeter trust (cross-project contract NIST SC-7, AC-3).

---

## 🚫 Explicitly Out of Scope

To preserve the lean security model and supply chain integrity of `caddy-waf-ui`, the following are **deliberately out of scope**:

1. **Third-Party Go Runtime Dependencies**:
   - The Go codebase remains 100% standard library. No external database drivers, ORMs, or web frameworks will be added.
2. **Proprietary/Closed Binary Rule Formats**:
   - Compiling or interpreting foreign proxy-specific binary rule formats (e.g. sing-box `.srs`) within the sidecar is out of scope. Standard OWASP CRS rules and plain text CIDR lists are supported.
3. **Direct Mutation of the Base Caddyfile**:
   - The UI will never write to the root Caddyfile or manage TLS certificates; GitOps owns site identity and baseline configuration ([INTEGRATION.md](./INTEGRATION.md)).
