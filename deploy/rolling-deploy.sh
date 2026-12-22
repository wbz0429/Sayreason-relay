#!/usr/bin/env bash
# Zero-downtime dual-instance rolling upgrade for dfcode-relay (:7401 and :7402).
#
# Usage:
#   sudo ./deploy/rolling-deploy.sh /path/to/dfcode-relay-linux-amd64
#
# How zero-downtime drain works:
#   1. Both instances share the same Ed25519 seed (RELAY_ED25519_SEED_HEX/FILE).
#   2. Restarting instance 7401 sends SIGTERM -> /readyz flips to 503 -> waits
#      RELAY_DRAIN_PRE_DELAY_MS -> sends `relay/drain` + staggered WS Close 1012.
#   3. Clients reconnect with their still-valid Ed25519 ticket (ZERO Admin calls!)
#      and Nginx routes them to healthy instance 7402.
#   4. Once 7401 passes /readyz, we stabilize and roll 7402 identically.

set -euo pipefail

NEW_BIN="${1:-}"
INSTALL_PATH="${INSTALL_PATH:-/usr/local/bin/dfcode-relay}"
INSTANCES="${INSTANCES:-7401 7402}"
READY_TIMEOUT_SEC="${READY_TIMEOUT_SEC:-45}"
STABILIZE_SEC="${STABILIZE_SEC:-5}"

if [[ -z "${NEW_BIN}" || ! -f "${NEW_BIN}" ]]; then
  echo "Usage: $0 <path-to-dfcode-relay-binary>" >&2
  exit 1
fi

echo "==> Verifying binary: ${NEW_BIN}"
chmod +x "${NEW_BIN}"
"${NEW_BIN}" --version

BACKUP_BIN="${INSTALL_PATH}.prev"
if [[ -f "${INSTALL_PATH}" ]]; then
  cp -a "${INSTALL_PATH}" "${BACKUP_BIN}"
fi

echo "==> Atomically installing ${NEW_BIN} -> ${INSTALL_PATH}"
TMP_BIN="${INSTALL_PATH}.new.$$"
install -m 0755 "${NEW_BIN}" "${TMP_BIN}"
mv -f "${TMP_BIN}" "${INSTALL_PATH}"

wait_ready() {
  local port="$1"
  local deadline=$((SECONDS + READY_TIMEOUT_SEC))
  while (( SECONDS < deadline )); do
    if curl -fsS --max-time 2 "http://127.0.0.1:${port}/readyz" >/dev/null 2>&1; then
      echo "    instance :${port} is READY"
      return 0
    fi
    sleep 1
  done
  echo "ERROR: instance :${port} failed to become ready within ${READY_TIMEOUT_SEC}s" >&2
  return 1
}

for port in ${INSTANCES}; do
  unit="dfcode-relay@${port}.service"
  echo "==> Rolling ${unit} (graceful drain + restart)"
  if ! systemctl restart "${unit}"; then
    echo "ERROR: systemctl restart ${unit} failed" >&2
    if [[ -f "${BACKUP_BIN}" ]]; then
      echo "Hint: restore previous binary with: mv -f ${BACKUP_BIN} ${INSTALL_PATH} && systemctl restart ${unit}" >&2
    fi
    exit 1
  fi
  wait_ready "${port}"
  echo "==> Stabilizing for ${STABILIZE_SEC}s before next instance"
  sleep "${STABILIZE_SEC}"
done

echo "==> Rolling upgrade complete!"
for port in ${INSTANCES}; do
  curl -fsS "http://127.0.0.1:${port}/readyz"
  echo ""
done
