#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$ROOT_DIR/watchdogd/target/release/watchdogd"

if [[ ! -x "$BIN" ]]; then
  echo "[WatchDog] Building watchdogd (release)..."
  (cd "$ROOT_DIR/watchdogd" && cargo build --release --offline)
fi

DEMO_DIR="/tmp/watchdog-demo-$USER"
SOCK="$DEMO_DIR/watchdog.sock"
mkdir -p "$DEMO_DIR"

echo "[WatchDog] Menjalankan watchdogd dalam MODE SIMULASI (tanpa root)..."
"$BIN" --simulate --socket "$SOCK" --data-dir "$DEMO_DIR" &
DAEMON_PID=$!

cleanup() {
  echo "[WatchDog] Menghentikan demo daemon (PID $DAEMON_PID)..."
  kill -TERM "$DAEMON_PID" 2>/dev/null || true
  wait "$DAEMON_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

for _ in $(seq 1 30); do
  [[ -S "$SOCK" ]] && break
  sleep 0.1
done

echo "[WatchDog] Membuka GTK4/Libadwaita UI..."
PYTHONPATH="$ROOT_DIR/watchdog-ui:${PYTHONPATH:-}" python3 -m watchdog_ui --socket "$SOCK"
