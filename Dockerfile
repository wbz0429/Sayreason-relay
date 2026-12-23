# syntax=docker/dockerfile:1.7

# ==============================================================================
# Sayreason Relay — Production Multi-Stage Dockerfile
# ==============================================================================
# Build:
#   docker build --build-arg VERSION=$(git describe --tags --always) \
#     -t sayreason-relay:latest .
#
# Run:
#   docker run -d --name sayreason-relay \
#     -p 127.0.0.1:7401:7401 \
#     --env-file deploy/.env.example \
#     sayreason-relay:latest
# ==============================================================================

# --- Stage 1: Static Go binary compilation (matches go.mod: go 1.24) ----------
FROM --platform=$BUILDPLATFORM golang:1.24-alpine AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

ARG VERSION=dev
ARG TARGETOS=linux
ARG TARGETARCH=amd64

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath \
      -ldflags="-s -w -X main.version=${VERSION}" \
      -o /out/sayreason-relay ./cmd/dfcode-relay

# --- Stage 2: Minimal hardened non-root runtime -------------------------------
FROM alpine:3.21 AS runtime

ARG VERSION=dev
ARG OCI_REVISION=unknown

LABEL org.opencontainers.image.title="Sayreason Relay" \
      org.opencontainers.image.description="High-concurrency standalone Go WebSocket relay for Sayreason Mobile & Local Engines" \
      org.opencontainers.image.source="https://github.com/Xingyuan-Shusuan/Sayreason-relay" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${OCI_REVISION}"

RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -g 10001 -S sayreason \
    && adduser -u 10001 -S -G sayreason -H -s /sbin/nologin sayreason

COPY --from=builder --chown=root:root /out/sayreason-relay /usr/local/bin/sayreason-relay
# Compatibility symlink for legacy scripts referencing `dfcode-relay`.
RUN chmod 0755 /usr/local/bin/sayreason-relay \
    && ln -s /usr/local/bin/sayreason-relay /usr/local/bin/dfcode-relay

ENV SAYREASON_BRAND=sayreason \
    RELAY_AUTH_MODE=hybrid \
    RELAY_LISTEN_ADDR=:7401 \
    RELAY_LOG_LEVEL=info \
    TZ=Asia/Shanghai

USER 10001:10001

EXPOSE 7401

STOPSIGNAL SIGTERM

# Probes /readyz (returns 200 when accepting traffic, 503 during SIGTERM graceful drain).
HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD sh -c 'PORT="${RELAY_LISTEN_ADDR##*:}"; PORT="${PORT:-7401}"; wget -q -O /dev/null "http://127.0.0.1:${PORT}/readyz" || exit 1'

ENTRYPOINT ["/usr/local/bin/sayreason-relay"]
