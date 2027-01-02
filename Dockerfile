# Stage 1: Build (builder)
# Exact toolchain and digest pin: go.mod declares go 1.27.5 (GOTOOLCHAIN=auto
# does not download versions on each build - reproducibility, no float).
FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS builder

# Enable Go modules and configure the working directory
ENV GO111MODULE=on
WORKDIR /app
ARG VERSION=dev

# Copy the module file
COPY go.mod ./
# If you add dependencies later and a go.sum is generated, uncomment the next line:
# COPY go.sum ./
RUN go mod download

# Copy the rest of the source code
COPY . .

# Build the static binary
# CGO_ENABLED=0 ensures the binary does not depend on dynamic C libraries
# -ldflags="-w -s" reduces the binary size by stripping debug information;
# -X main.version stamps the build version into the binary
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-w -s -X main.version=${VERSION}" -o caddy-waf-ui ./cmd/server/

# Stage 2: Final image (runtime)
# Alpine 3.25.1: immutable digest pin, aligned with caddy-waf ecosystem standards.
FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e

ARG VERSION=dev

# Static OCI metadata (supply chain: trace the artifact origin and license)
LABEL org.opencontainers.image.title="caddy-waf-ui"
LABEL org.opencontainers.image.description="Self-hosted sidecar management UI for caddy-waf: per-site WAF mode, CRS exclusions, IP rules, and rollback"
LABEL org.opencontainers.image.version="${VERSION}"
LABEL org.opencontainers.image.source="https://github.com/developmi/caddy-waf-ui"
LABEL org.opencontainers.image.licenses="MIT"
LABEL org.opencontainers.image.authors="Miguel Lozano <miguel@developmi.com>"

# Install root certificates and timezone data (useful for logs and external HTTPS calls),
# create the UI non-root user and the managed directories with user ownership:
# named volumes inherit the directory ownership on first mount, avoiding permission
# errors (EACCES) in ui-managed/ and backups/. Pinned package versions (DL3018).
#
# TRANSITIONAL PIN — busybox/busybox-binsh/ssl_client=1.38.0-r13 (fixes CVE-2026-124747), openssl=3.5.10-r0, tzdata=2026f-r0, ca-certificates=20261020-r0 aligned with Alpine 3.25.0 APKINDEX.
RUN apk --no-cache add busybox=1.38.0-r13 busybox-binsh=1.38.0-r13 ssl_client=1.38.0-r13 ca-certificates=20261020-r0 openssl=3.5.10-r0 tzdata=2026f-r0 \
    && addgroup -g 1000 -S uiuser \
    && adduser -u 1000 -S uiuser -G uiuser \
    && mkdir -p /ui-managed /backups \
    && chown -R 1000:1000 /ui-managed /backups

USER 1000:1000

WORKDIR /app

# Copy the compiled binary from the previous stage
COPY --from=builder --chown=1000:1000 /app/caddy-waf-ui .

# Expose the default UI port
EXPOSE 8080

# Healthcheck: GET /health is public (no auth) - busybox wget ships in alpine.
# wget returns exit != 0 when it cannot connect, which marks the container unhealthy.
# It probes the address of CADDY_UI_BIND (loopback when bound to every one).
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD ["sh", "-c", "bind=\"${CADDY_UI_BIND:-0.0.0.0:8080}\"; host=\"${bind%:*}\"; case \"$host\" in \"\"|0.0.0.0|\"[::]\") host=127.0.0.1;; esac; wget -qO- \"http://$host:${bind##*:}/health\""]

# Entry point
ENTRYPOINT ["./caddy-waf-ui"]
