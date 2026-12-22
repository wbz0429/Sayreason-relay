# dfcode-relay (Sayreason-relay)

Standalone, high-concurrency Go WebSocket relay linking **Sayreason-mobile** to a user's local NAT-behind **dfcode** digital employee engine(s) at `wss://relay.dfcode.cn`, with **Level 0 Zero-Touch Admin** (zero changes required in `dfcode-admin`).

## Architecture

```
                         ┌──────────────────────────────┐
                         │  dfcode-admin (user.dfcode.cn)│
                         │   GET /api/v1/employee/me     │
                         └──────────────▲───────────────┘
                                        │ Admin-Guard (only on /v1/ticket)
                                        │ • single-flight dedup
                                        │ • 20 QPS token bucket, 4 max conc
                                        │ • 5s timeout + 15s circuit breaker
                                        │ • 30m grace renewal under outage
┌──────────────────┐                    │                     ┌────────────────────┐
│  Sayreason-mobile│◄── POST /v1/ticket ┴────────────────────►│ Local dfcode Engine│
│  (iOS/Android/Web)│◄── GET  /v1/hosts  (100% offline Ed25519)│ (CLI/Studio/Feishu)│
└────────┬─────────┘                                          └─────────┬──────────┘
         │                                                              │
         │ WSS /v1/ws?role=mobile&s=<shardKey>                          │ WSS /v1/ws?role=host&s=<shardKey>&hostId=...
         ▼                                                              ▼
┌───────────────────────────────────────────────────────────────────────────────────┐
│                    Nginx (hash $arg_s consistent; TLS + Upgrade)                  │
├─────────────────────────────────────────┬─────────────────────────────────────────┤
│        dfcode-relay@7401 (Go)           │        dfcode-relay@7402 (Go)           │
│  • Offline Ed25519 JWT verification     │  • Offline Ed25519 JWT verification     │
│  • Bounded peer queue (256f / 2MiB)     │  • Bounded peer queue (256f / 2MiB)     │
│  • Edge relay/ping & relay/reauth       │  • Edge relay/ping & relay/reauth       │
│  • Graceful relay/drain + Close 1012    │  • Graceful relay/drain + Close 1012    │
└───────────────────┬─────────────────────┴─────────────────────┬───────────────────┘
                    │        Optional RedisBroker (REDIS_URL)   │
                    └───────────────────────┬───────────────────┘
                                            ▼
                                  Optional S3/OSS/COS/MinIO
                               (Pure-Go SigV4 presign PUT/GET)
```

## Wire Contract (v1)

| Endpoint | Auth | Purpose |
| --- | --- | --- |
| `POST /v1/ticket` | `proof` (+ optional `Bearer <existing_ticket>`) | Verifies employee proof against Admin via Admin-Guard; mints 4h Ed25519 `relay_ticket`, `shardKey`, `renewAfter` (45%–65% TTL), `wsUrl`, and `limits`. Issues 30m grace renewal under Admin circuit-breaker trip. |
| `GET /v1/hosts` | `Bearer <relay_ticket>` (offline Ed25519) | Lists caller's online hosts sorted by `ownsAssistant desc, feishuCoexist desc, updatedAt desc, connectedAt desc`. Strictly scoped to `sub`. |
| `GET /api/v1/employee/assistant-relay/status` | `Bearer <relay_ticket>` | Backward-compatible alias for `GET /v1/hosts`. |
| `GET /v1/ws?role=host\|mobile&s=<shardKey>[&hostId=...]` | `Bearer <relay_ticket>` (offline Ed25519) | WebSocket data plane (`permessage-deflate` disabled, bounded outbound queues, strict per-`peerId` routing, edge `relay/ping` + `relay/reauth`, `relay/drain` + `1012` graceful restart). |
| `POST /internal/revoke` | `X-Relay-Internal-Signature` (HMAC-SHA256) | Immediately closes matching sockets (`4401`) locally and across instances via Broker, caching revocation in a TTL map. |
| `POST /v1/media/presign-put` | `Bearer <relay_ticket>` | Pure-Go AWS SigV4 presigned PUT URL (strict `users/<userId>/...` prefix, <= 20 MiB, 5m TTL). Returns `501 MEDIA_OFFLOAD_UNCONFIGURED` when unset. |
| `POST /v1/media/presign-get` | `Bearer <relay_ticket>` | Pure-Go AWS SigV4 presigned GET URL with strict `users/<userId>/...` isolation (`403 MEDIA_KEY_FORBIDDEN` on cross-user keys). |
| `GET /healthz` | None | Liveness probe (`200`). |
| `GET /readyz` | None | Readiness probe (`200` when accepting traffic, `503` while draining). |

## Configuration (Environment Variables)

| Variable | Default | Description |
| --- | --- | --- |
| `RELAY_LISTEN_ADDR` | `:7401` | HTTP/WS bind address |
| `RELAY_NODE_ID` | `<hostname>-<rand>` | Unique node identifier (used by RedisBroker) |
| `RELAY_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `RELAY_PUBLIC_WS_URL` | inferred | Public WS URL returned by `/v1/ticket` (e.g. `wss://relay.dfcode.cn/v1/ws`) |
| `RELAY_PUBLIC_BASE_URL` | inferred | Alternative base URL (e.g. `https://relay.dfcode.cn`) |
| `RELAY_CORS_ORIGINS` | `*` | Allowed CORS origins (comma-separated or `*`) |
| `ADMIN_BASE_URL` | `https://user.dfcode.cn` | Enterprise Admin base URL |
| `ADMIN_MAX_QPS` | `20` | Admin-Guard global token bucket QPS cap |
| `ADMIN_MAX_BURST` | `min(QPS, conc)` | Admin-Guard token bucket burst |
| `ADMIN_MAX_CONCURRENCY` | `4` | Admin-Guard max in-flight requests to Admin |
| `ADMIN_TIMEOUT_MS` | `5000` | Per-request timeout to Admin `/api/v1/employee/me` |
| `ADMIN_CB_THRESHOLD` | `3` | Consecutive 5xx/429/timeout failures to trip circuit breaker |
| `ADMIN_CB_OPEN_SECONDS` | `15` | Circuit breaker open duration |
| `RELAY_ED25519_SEED_HEX` | ephemeral | 64-hex-char (32-byte) Ed25519 signing seed (**set in prod**) |
| `RELAY_ED25519_SEED_FILE` | unset | Path to file containing 64-hex-char Ed25519 seed |
| `RELAY_ED25519_PREV_PUBKEYS_HEX` | unset | Comma-separated previous Ed25519 public keys (hex) for zero-downtime key rotation |
| `RELAY_SHARD_SECRET` | derived from key | HMAC secret for `shardKey` |
| `RELAY_TICKET_TTL_SECONDS` | `14400` (4h) | Relay ticket lifetime |
| `RELAY_TICKET_GRACE_SECONDS` | `7200` (2h) | Expired-ticket grace window allowed during Admin circuit trip |
| `RELAY_GRACE_RENEWAL_SECONDS` | `1800` (30m) | TTL of grace-renewed tickets issued while Admin is unavailable |
| `RELAY_INTERNAL_SECRET` | unset | HMAC-SHA256 shared secret for `POST /internal/revoke` |
| `RELAY_MAX_FRAME_BYTES` | `524288` (512 KiB) | Max WebSocket frame size (configurable up to `12582912` during transition) |
| `RELAY_MAX_MEDIA_BYTES` | `20971520` (20 MiB) | Max presigned media upload size |
| `RELAY_MAX_QUEUE_FRAMES` | `256` | Per-peer outbound queue max frames before slow-consumer eviction |
| `RELAY_MAX_QUEUE_BYTES` | `2097152` (2 MiB) | Per-peer outbound queue max bytes before slow-consumer eviction |
| `RELAY_MAX_HOSTS_PER_USER` | `4` | Max concurrent host connections per employee |
| `RELAY_MAX_MOBILES_PER_HOST` | `4` | Max concurrent mobile peers per host |
| `RELAY_MAX_HOSTS_GLOBAL` | `50000` | Global concurrent host cap per instance |
| `RELAY_DRAIN_PRE_DELAY_MS` | `5000` | Wait between `/readyz -> 503` and starting WS drain |
| `RELAY_DRAIN_BATCH_SIZE` | `200` | Sockets drained per staggered batch |
| `RELAY_DRAIN_BATCH_INTERVAL_MS` | `50` | Delay between drain batches |
| `RELAY_DRAIN_TIMEOUT_MS` | `15000` | Max total drain wait before forced close |
| `REDIS_URL` | unset (`MemoryBroker`) | Optional `redis://` or `rediss://` URL to enable `RedisBroker` |
| `RELAY_MEDIA_ENDPOINT` | unset | S3/OSS/COS/MinIO endpoint (e.g. `https://oss-cn-hangzhou.aliyuncs.com`) |
| `RELAY_MEDIA_PUBLIC_ENDPOINT` | `RELAY_MEDIA_ENDPOINT` | Optional public endpoint override for returned presigned URLs |
| `RELAY_MEDIA_BUCKET` | unset | Bucket name |
| `RELAY_MEDIA_REGION` | `us-east-1` | SigV4 signing region |
| `RELAY_MEDIA_ACCESS_KEY` | unset | S3/OSS/COS/MinIO access key |
| `RELAY_MEDIA_SECRET_KEY` | unset | S3/OSS/COS/MinIO secret key |
| `RELAY_MEDIA_FORCE_PATH_STYLE` | `true` | `true` for MinIO/path-style, `false` for virtual-host-style (OSS/COS/AWS) |
| `RELAY_MEDIA_PRESIGN_TTL_SECONDS` | `300` (5m) | Presigned URL TTL |

## Local Development

```bash
# Run locally with an ephemeral Ed25519 key
RELAY_LISTEN_ADDR=:7401 \
ADMIN_BASE_URL=https://user.dfcode.cn \
RELAY_INTERNAL_SECRET=dev-internal-secret \
go run ./cmd/dfcode-relay

# Build production Linux static binary
make build-linux

# Run full race-enabled unit + integration test suite
make race

# Run concurrent WebSocket load benchmark
go test -v -run TestConcurrentWSLoad ./internal/server
```

## Production Deployment (Dual-Instance Zero-Downtime)

1. Apply kernel tuning:
   ```bash
   sudo install -m 0644 deploy/99-dfcode-relay.conf /etc/sysctl.d/99-dfcode-relay.conf
   sudo sysctl --system
   ```
2. Create dedicated system user & shared environment file `/etc/dfcode-relay/relay.env` (containing a generated 32-byte `RELAY_ED25519_SEED_HEX` via `openssl rand -hex 32`, `RELAY_INTERNAL_SECRET`, and `RELAY_PUBLIC_WS_URL=wss://relay.dfcode.cn/v1/ws`).
3. Install systemd template unit & enable both instances:
   ```bash
   sudo install -m 0644 deploy/dfcode-relay@.service /etc/systemd/system/dfcode-relay@.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now dfcode-relay@7401 dfcode-relay@7402
   ```
4. Install `deploy/nginx.conf`, test with `nginx -t`, and reload Nginx.
5. For future upgrades with zero dropped sessions (clients reuse their cached Ed25519 ticket on `relay/drain` / `1012` without hitting Admin):
   ```bash
   sudo ./deploy/rolling-deploy.sh ./bin/dfcode-relay-linux-amd64
   ```
