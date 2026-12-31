#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$ROOT_DIR/watchdogd/target/release/watchdogd"
SOCK="/run/watchdog/watchdog.sock"

RESTART=0
UI_ARGS=()
for arg in "$@"; do
  if [[ "$arg" == "--restart" ]]; then
    RESTART=1
  else
    UI_ARGS+=("$arg")
  fi
done

if [[ ! -x "$BIN" ]]; then
  echo "[WatchDog] Building watchdogd (release)..."
  (cd "$ROOT_DIR/watchdogd" && cargo build --release --offline)
fi

SYSTEMD_MANAGED=0
if command -v systemctl >/dev/null 2>&1 && systemctl is-enabled watchdogd.service >/dev/null 2>&1; then
  SYSTEMD_MANAGED=1
fi

if [[ "$RESTART" -eq 1 ]]; then
  # Stop any stray manual watchdogd first to avoid NFQUEUE EPERM conflicts
  OLD_PIDS="$(pgrep -f 'watchdogd --socket' || true)"
  if [[ "$SYSTEMD_MANAGED" -eq 1 ]]; then
    echo "[WatchDog] Merestart layanan systemd watchdogd.service..."
    sudo systemctl stop watchdogd.service 2>/dev/null || true
    for pid in $(pgrep -f 'watchdogd --socket' || true); do
      sudo kill -TERM "$pid" 2>/dev/null || true
    done
    sleep 0.5
    sudo systemctl start watchdogd.service
  elif [[ -n "$OLD_PIDS" ]]; then
    echo "[WatchDog] Menghentikan daemon lama (PID: $OLD_PIDS)..."
    sudo kill -TERM $OLD_PIDS 2>/dev/null || true
    for _ in $(seq 1 30); do
      [[ ! -S "$SOCK" ]] && break
      sleep 0.1
    done
  fi
fi

# Start live root daemon if socket is not already active
if [[ ! -S "$SOCK" ]]; then
  if [[ "$SYSTEMD_MANAGED" -eq 1 ]]; then
    echo "[WatchDog] Menyalakan layanan systemd watchdogd.service..."
    if command -v pkexec >/dev/null 2>&1 && [[ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]]; then
      pkexec systemctl start watchdogd.service
    else
      sudo systemctl start watchdogd.service
    fi
  else
    echo "[WatchDog] Memulai daemon Live NFQUEUE (memerlukan hak akses root)..."
    if command -v pkexec >/dev/null 2>&1 && [[ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]]; then
      pkexec "$BIN" --socket "$SOCK" --data-dir /var/lib/watchdog &
    else
      sudo "$BIN" --socket "$SOCK" --data-dir /var/lib/watchdog &
    fi
  fi

  for _ in $(seq 1 100); do
    [[ -S "$SOCK" ]] && break
    sleep 0.2
  done
fi

echo "[WatchDog] Membuka WatchDog UI (Mode Live)..."
export PYTHONPATH="$ROOT_DIR/watchdog-ui:${PYTHONPATH:-}"
exec python3 -m watchdog_ui --socket "$SOCK" "${UI_ARGS[@]}"
