# Sayreason Containerized Deployment Guide (Peer Hub + Relay)

This guide covers one-command containerized deployment (and systemd bare-metal alternatives) for the **Sayreason** core communication stack:

| Service | Default Port | Health / Readiness Endpoints | Persistent Data | Runtime User |
| --- | --- | --- | --- | --- |
| `sayreason-peer-hub` | `4298` (`PEER_HUB_PORT`) | `GET /health`, `GET /v1/health` | `/data` (`peer-hub.sqlite`, `-wal`, `-shm`, `backups/`) | `sayreason` (`10001:10001`) |
| `sayreason-relay` | `7401` (`RELAY_PORT`, HA: `7402`) | `GET /healthz` (liveness), `GET /readyz` (readiness / 503 while draining) | Stateless (optional Redis for multi-node) | `sayreason` (`10001:10001`) |
| `sayreason-redis` *(optional)* | `6379` (internal only) | `redis-cli ping` | `/data` (`redis_data`) | `redis` (`redis:7-alpine`) |

> **Legacy Compatibility Guarantee**: Existing DFCode bare-metal templates (`dfcode-peer-hub.service`, `dfcode-relay@.service`, `deploy.sh`, `rolling-deploy.sh`, `nginx.conf`) remain untouched so existing DFCode deployments keep running side by side without disruption.

---

## 1. Quick Start (One Command)

```bash
# 1. Create local env file from template (NEVER commit .env to git)
cp deploy/.env.example .env

# 2. Generate mandatory production secrets
echo "RELAY_ED25519_SEED_HEX=$(openssl rand -hex 32)"
echo "RELAY_INTERNAL_SECRET=$(openssl rand -hex 32)"
echo "PEER_HUB_OIDC_CLIENT_SECRET=$(openssl rand -hex 32)"
# Paste generated values into .env and set your real domains.

# 3. Validate rendered compose config before launching
docker compose -f deploy/docker-compose.sayreason.yml --env-file .env config --quiet

# 4. Launch Peer Hub + Relay together
docker compose -f deploy/docker-compose.sayreason.yml --env-file .env up -d

# 5. Verify local health probes
curl -fsS http://127.0.0.1:4298/health && echo
curl -fsS http://127.0.0.1:7401/healthz && echo
curl -fsS http://127.0.0.1:7401/readyz && echo
```

To build directly from sibling source checkouts (`../Sayreason-peer-hub` and `.`):

```bash
docker compose -f deploy/docker-compose.sayreason.yml --env-file .env up -d --build
```

---

## 2. Deployment Forms

### Form B — Hosted Sayreason Multi-Tenant Cluster

Designed for hosted multi-organization deployments where multiple enterprises share one cluster with strict `org_id` isolation in both Peer Hub and Relay.

- **Domains**:
  - Admin / IdP: `https://user.sayreason.com`
  - Peer Hub Console & A2A WS: `https://peer.sayreason.com`
  - Assistant WebSocket Relay: `wss://relay.sayreason.com/v1/ws`
- **Key `.env` settings**:
  - `SAYREASON_BRAND=sayreason` (deploy-time brand lock; zero `dfcode` strings in Console HTML, CSP, deep links, or errors)
  - `SAYREASON_IDP_ORIGIN=https://user.sayreason.com`
  - `SAYREASON_JWKS_URL=https://user.sayreason.com/.well-known/jwks.json`
  - `PEER_HUB_OIDC_ENABLED=1`, `PEER_HUB_PUBLIC_ORIGIN=https://peer.sayreason.com`, `PEER_HUB_ALLOWED_ORIGINS=https://peer.sayreason.com`, `PEER_HUB_LEGACY_URL_TOKEN=0`
  - `RELAY_AUTH_MODE=hybrid` during transition from legacy proof tokens, then switch to `RELAY_AUTH_MODE=jwks_only` once all engines/mobile clients issue Admin EdDSA JWTs
  - `REDIS_URL=redis://sayreason-redis:6379/0`
- **Launch dual-instance HA + Redis**:
  ```bash
  docker compose -f deploy/docker-compose.sayreason.yml --env-file .env --profile ha up -d
  ```
- **Admin OIDC & Back-Channel Logout registration** (in `sayreason-admin`):
  - Peer Hub OIDC Redirect URI: `https://peer.sayreason.com/v1/auth/oidc/callback`
  - Peer Hub Back-Channel Logout Webhook: `https://peer.sayreason.com/v1/auth/backchannel-logout`
  - Relay Back-Channel Logout Webhook: `https://relay.sayreason.com/v1/auth/backchannel-logout`
- **Optional S3 / OSS / COS Media Offload**: Populate `RELAY_MEDIA_ENDPOINT`, `RELAY_MEDIA_BUCKET`, `RELAY_MEDIA_REGION`, `RELAY_MEDIA_ACCESS_KEY`, `RELAY_MEDIA_SECRET_KEY`, and set `RELAY_MEDIA_FORCE_PATH_STYLE=false` for Alibaba OSS / Tencent COS / AWS S3 virtual-host style.

### Form C — Customer On-Prem Private Deployment

Designed for single-tenant private enterprise networks (including air-gapped environments).

- **Private Domains**: Replace `sayreason.com` URLs in `.env` with customer domains (`idp.corp.example.com`, `peer.corp.example.com`, `relay.corp.example.com`) using the commented Form C override block in `deploy/.env.example`.
- **Recommended Auth Mode**: `RELAY_AUTH_MODE=jwks_only` (100% offline Ed25519 JWKS verification; zero per-connection round-trips to internal IdP).
- **Minimal Single-Node Footprint**: Leave `REDIS_URL` empty (uses zero-dependency `MemoryBroker`) and run without `--profile ha`.
- **Air-Gapped Image Delivery**:
  ```bash
  # On build host with registry access:
  docker save -o sayreason-stack-images.tar \
    ghcr.io/xingyuan-shusuan/sayreason-peer-hub:latest \
    ghcr.io/xingyuan-shusuan/sayreason-relay:latest

  # On air-gapped target host:
  docker load -i sayreason-stack-images.tar
  ```
  > Note: For fully air-gapped Form C hosts, deliver prebuilt images via `docker save`/`docker load` above (or configure an internal apt/apk mirror). `Sayreason-peer-hub` has zero runtime npm dependencies, so if building from source with a locally cached `oven/bun:1.3-slim` base image, pass `--build-arg INSTALL_OS_PKGS=false` to skip `apt-get`.
- **Private Enterprise Root CA**: Mount the corporate CA bundle into `/etc/ssl/certs/corp-ca.crt:ro` on `sayreason-peer-hub`, `sayreason-relay`, and `sayreason-relay-2` (HA) — see the commented `volumes` lines in `deploy/docker-compose.sayreason.yml` — **and set `NODE_EXTRA_CA_CERTS=/etc/ssl/certs/corp-ca.crt` in `.env`** so Bun/BoringSSL inside `sayreason-peer-hub` trusts the private CA (Go's `crypto/x509` in `sayreason-relay` loads `/etc/ssl/certs/*.crt` automatically). Alternatively, rebuild a thin corporate CA layer with `update-ca-certificates`.
- **Bare-Metal / systemd Alternative**: If Docker is disallowed on customer VMs, use the dedicated Sayreason systemd units:
  - Peer Hub: `Sayreason-peer-hub/deploy/sayreason-peer-hub.service` (env file `/etc/sayreason-peer-hub/peer-hub.env`, data `/var/lib/sayreason-peer-hub`)
  - Relay: `Sayreason-relay/deploy/sayreason-relay@.service` (env file `/etc/sayreason-relay/relay.env`, instances `sayreason-relay@7401` and `sayreason-relay@7402`)

---

## 3. Reserved Ecosystem Slots

`deploy/docker-compose.sayreason.yml` and `deploy/.env.example` reserve profiles and portal URLs for upcoming Sayreason suite modules sharing the same `sayreason_net` bridge network and Admin EdDSA JWKS trust root:

| Reserved Slot | Profile | Env Portal Variable | Auth Integration |
| --- | --- | --- | --- |
| `sayreason-admin` (Central IdP) | `--profile admin` | `SAYREASON_PORTAL_ADMIN_URL` | Issues EdDSA JWTs + OIDC PKCE + Back-Channel Logout |
| `sayreason-knowledge-hub` | `--profile knowledge-hub` | `SAYREASON_PORTAL_KNOWLEDGE_HUB_URL` | Offline JWKS verification via `SAYREASON_JWKS_URL` |
| `sayreason-superagent` | `--profile superagent` | `SAYREASON_PORTAL_SUPERAGENT_URL` | Connects to Peer Hub A2A API & Knowledge Hub |

---

## 4. Reverse Proxy & TLS Notes (Nginx)

Containers bind to `127.0.0.1` by default (`PEER_HUB_BIND_IP=127.0.0.1`, `RELAY_BIND_IP=127.0.0.1`). Terminate TLS 1.2/1.3 at host Nginx/Caddy:

1. **Relay (`relay.sayreason.com`)**:
   - Use `hash $arg_s consistent;` on the WebSocket upstream (`127.0.0.1:7401` and `127.0.0.1:7402`) so mobile clients and desktop engines with the same `shardKey` land on the same Relay instance for zero-hop in-memory forwarding.
   - Disable buffering (`proxy_buffering off;`) and set long read/send timeouts (`3600s`) on `location = /v1/ws`.
   - Restrict `location ^~ /internal/` to loopback / private RFC1918 CIDRs (`deny all;` from public Internet).
   - Apply `deploy/99-dfcode-relay.conf` to `/etc/sysctl.d/` for 50k–200k+ concurrent WebSocket sockets.
2. **Peer Hub (`peer.sayreason.com`)**:
   - Forward `Upgrade` / `Connection` headers on `/v1/ws` with `proxy_read_timeout 3600s;` and `proxy_buffering off;`.
   - Always set explicit `PEER_HUB_PUBLIC_ORIGIN` and `PEER_HUB_ALLOWED_ORIGINS` (keep `PEER_HUB_TRUST_PROXY_HEADERS=0` unless your proxy strips untrusted `X-Forwarded-*` headers).
   - Preserve Peer Hub's strict `Content-Security-Policy` and `X-Frame-Options: DENY` headers from upstream (do not override with weaker proxy defaults).

---

## 5. Zero-Downtime Upgrade SOP

### 5.1 Relay Rolling Upgrade (Dual-Instance HA)

Both `sayreason-relay-1` (`:7401`) and `sayreason-relay-2` (`:7402`) share `RELAY_ED25519_SEED_HEX`. When stopped with `SIGTERM`, a Relay instance flips `/readyz` to `503`, waits `RELAY_DRAIN_PRE_DELAY_MS` (5s), sends `relay/drain` + staggered WebSocket Close `1012`, and clients reconnect to the healthy sibling with their cached Ed25519 ticket (**zero Admin calls**).

```bash
# 1. Pull (or build) the new image
docker compose -f deploy/docker-compose.sayreason.yml --env-file .env --profile ha pull sayreason-relay sayreason-relay-2

# 2. Roll instance 1 (waits for graceful SIGTERM drain)
docker compose -f deploy/docker-compose.sayreason.yml --env-file .env --profile ha up -d --no-deps sayreason-relay
until curl -fsS http://127.0.0.1:7401/readyz >/dev/null; do sleep 1; done
sleep 5

# 3. Roll instance 2
docker compose -f deploy/docker-compose.sayreason.yml --env-file .env --profile ha up -d --no-deps sayreason-relay-2
until curl -fsS http://127.0.0.1:7402/readyz >/dev/null; do sleep 1; done
```

### 5.2 Peer Hub Safe Upgrade (Backup -> Dry-Run Verify -> Swap)

Peer Hub includes built-in `deploy/backup.ts` (WAL-consistent `VACUUM INTO`) and `deploy/verify.ts` (opens a private copy, checks migrations and row counts without touching live data):

```bash
STAMP="$(date +%Y%m%d-%H%M%S)"
SNAP="/data/backups/pre-upgrade-${STAMP}.sqlite"

# 1. Take online WAL-consistent snapshot inside the running container
docker exec sayreason-peer-hub bun run deploy/backup.ts /data/peer-hub.sqlite "${SNAP}"

# 2. Dry-run verify the new image against the snapshot (read-only on snapshot)
docker run --rm --user 10001:10001 \
  -v sayreason_peer_hub_data:/data:ro \
  "${PEER_HUB_IMAGE}" \
  bun run deploy/verify.ts "${SNAP}"

# 3. Switch to the new image
docker compose -f deploy/docker-compose.sayreason.yml --env-file .env up -d --no-deps sayreason-peer-hub
curl -fsS http://127.0.0.1:4298/health && echo
```

---

## 6. SQLite Backup & Restore SOP

> **CRITICAL**: Never back up a live SQLite WAL database with plain `cp` or `tar` on `/data/peer-hub.sqlite` alone — you risk corrupting or losing uncommitted `-wal` frames. Always use `deploy/backup.ts` (`VACUUM INTO`).

### Online Backup (Safe While Running)

```bash
STAMP="$(date +%Y%m%d-%H%M%S)"
docker exec sayreason-peer-hub \
  bun run deploy/backup.ts /data/peer-hub.sqlite "/data/backups/peer-hub-${STAMP}.sqlite"

# Optional: copy snapshot off-host / to object storage
docker cp "sayreason-peer-hub:/data/backups/peer-hub-${STAMP}.sqlite" ./
```

Recommended daily cron job (retaining 14 days of snapshots):

```cron
15 3 * * * docker exec sayreason-peer-hub sh -c 'bun run deploy/backup.ts /data/peer-hub.sqlite "/data/backups/peer-hub-$(date +\%Y\%m\%d-\%H\%M\%S).sqlite" && find /data/backups -name "peer-hub-*.sqlite" -mtime +14 -delete'
```

### Restore From Snapshot

```bash
# 1. Stop Peer Hub so no writers hold WAL/SHM locks
docker compose -f deploy/docker-compose.sayreason.yml --env-file .env stop sayreason-peer-hub

# 2. Replace database file and remove stale -wal / -shm sidecars
docker run --rm --user 10001:10001 \
  -v sayreason_peer_hub_data:/data \
  "${PEER_HUB_IMAGE}" \
  sh -c 'rm -f /data/peer-hub.sqlite-wal /data/peer-hub.sqlite-shm && cp -p /data/backups/<SNAPSHOT_FILE> /data/peer-hub.sqlite'

# 3. Start Peer Hub and verify health
docker compose -f deploy/docker-compose.sayreason.yml --env-file .env start sayreason-peer-hub
curl -fsS http://127.0.0.1:4298/health && echo
```

---

## 7. Co-Deploying Alongside Legacy DFCode Services

When rolling out containerized Sayreason services alongside legacy DFCode services on a shared host (`<STAGING_HOST_IP>`):

1. **Avoid port collisions with legacy DFCode systemd services**:
   - Check occupied ports first (`ss -tlnp | grep -E '4298|7401|7402'`).
   - If legacy `dfcode-peer-hub.service` already listens on `:4298` or `dfcode-relay@7401` on `:7401`, set distinct host ports in `.env` (e.g., `PEER_HUB_HOST_PORT=14298`, `RELAY_HOST_PORT=17401`, `RELAY_2_HOST_PORT=17402`) while keeping container internal ports unchanged (`4298` / `7401`).
2. **Never overwrite legacy systemd units or `/etc/dfcode-*` env files** — keep Sayreason container `.env` under `/opt/sayreason-stack/.env` with `chmod 0600`.
3. **Verify zero brand leakage before switching DNS/Nginx**:
   - `curl -fsS http://127.0.0.1:${PEER_HUB_HOST_PORT}/health` -> `"brand":"sayreason"`
   - `curl -fsS http://127.0.0.1:${PEER_HUB_HOST_PORT}/ | grep -i dfcode` -> must return zero matches
   - `curl -fsS http://127.0.0.1:${RELAY_HOST_PORT}/healthz` -> `"service":"sayreason-relay","brand":"sayreason"`
