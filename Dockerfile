# Stage 1: Build (builder)
# Exact toolchain and digest pin: go.mod declares go 1.27.4 (GOTOOLCHAIN=auto
# does not download versions on each build - reproducibility, no float).
FROM golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS builder

# Enable Go modules and configure the working directory
ENV GO111MODULE=on
WORKDIR /app

# Copy the module file
COPY go.mod ./
# If you add dependencies later and a go.sum is generated, uncomment the next line:
# COPY go.sum ./
RUN go mod download

# Copy the rest of the source code
COPY . .

# Build the static binary
# CGO_ENABLED=0 ensures the binary does not depend on dynamic C libraries
# -ldflags="-w -s" reduces the binary size by stripping debug information
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-w -s" -o caddy-waf-ui ./cmd/server/

# Stage 2: Final image (runtime)
# Alpine 3.24.4: immutable digest pin, aligned with caddy-waf ecosystem standards.
FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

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
# TRANSITIONAL PIN — busybox/busybox-binsh/ssl_client=1.37.0-r32, openssl=3.5.10-r0, tzdata=2026f-r0, ca-certificates=20261020-r0 aligned with Alpine 3.24.4 APKINDEX.
RUN apk --no-cache add busybox=1.37.0-r32 busybox-binsh=1.37.0-r32 ssl_client=1.37.0-r32 ca-certificates=20261020-r0 openssl=3.5.10-r0 tzdata=2026f-r0 \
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
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD ["wget", "-qO-", "http://127.0.0.1:8080/health"]

# Entry point
ENTRYPOINT ["./caddy-waf-ui"]
