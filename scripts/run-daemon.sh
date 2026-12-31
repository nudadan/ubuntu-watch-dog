#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$ROOT_DIR/watchdogd/target/release/watchdogd"

if [[ ! -x "$BIN" ]]; then
  echo "[WatchDog] Building watchdogd (release)..."
  (cd "$ROOT_DIR/watchdogd" && cargo build --release --offline)
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "[WatchDog] Memerlukan hak akses root (CAP_NET_ADMIN) untuk NFQUEUE & nftables..."
  exec sudo "$BIN" "$@"
else
  exec "$BIN" "$@"
fi
