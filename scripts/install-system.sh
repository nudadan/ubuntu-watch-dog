#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$ROOT_DIR/watchdogd/target/release/watchdogd"
ICON_SRC="$ROOT_DIR/watchdog-ui/watchdog_ui/assets/hicolor/scalable/apps/id.watchdog.Firewall.svg"
ENABLE_BOOT=0

for arg in "$@"; do
  case "$arg" in
    --enable-boot) ENABLE_BOOT=1 ;;
  esac
done

if [[ ! -x "$BIN" ]]; then
  echo "[WatchDog] Building watchdogd (release)..."
  (cd "$ROOT_DIR/watchdogd" && cargo build --release --offline)
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "[WatchDog] Menjalankan installer sebagai root..."
  exec sudo "$0" "$@"
fi

echo "[WatchDog] Installing watchdogd -> /usr/local/bin/watchdogd"
install -m 0755 "$BIN" /usr/local/bin/watchdogd

echo "[WatchDog] Installing watchdog-ui -> /usr/local/share/watchdog-ui"
rm -rf /usr/local/share/watchdog-ui
mkdir -p /usr/local/share/watchdog-ui
cp -r "$ROOT_DIR/watchdog-ui/watchdog_ui" /usr/local/share/watchdog-ui/

cat >/usr/local/bin/watchdog-ui <<'EOF'
#!/usr/bin/env bash
export PYTHONPATH="/usr/local/share/watchdog-ui:${PYTHONPATH:-}"
exec python3 -m watchdog_ui "$@"
EOF
chmod 0755 /usr/local/bin/watchdog-ui

echo "[WatchDog] Installing WatchDog SVG icon..."
install -d /usr/share/icons/hicolor/scalable/apps
install -m 0644 "$ICON_SRC" /usr/share/icons/hicolor/scalable/apps/id.watchdog.Firewall.svg
install -m 0644 "$ICON_SRC" /usr/share/icons/hicolor/scalable/apps/watchdog.svg
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -f -t /usr/share/icons/hicolor || true
fi

echo "[WatchDog] Installing systemd service & desktop launcher..."
install -m 0644 "$ROOT_DIR/packaging/watchdogd.service" /etc/systemd/system/watchdogd.service
install -m 0644 "$ROOT_DIR/packaging/watchdog.desktop" /usr/share/applications/id.watchdog.Firewall.desktop
rm -f /usr/share/applications/watchdog.desktop
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database /usr/share/applications || true
fi

systemctl daemon-reload

if [[ "$ENABLE_BOOT" -eq 1 ]]; then
  echo "[WatchDog] Menghentikan instance watchdogd manual (jika ada) sebelum menyalakan systemd..."
  systemctl stop watchdogd.service 2>/dev/null || true
  for pid in $(pgrep -f 'watchdogd --socket' || true); do
    kill -TERM "$pid" 2>/dev/null || true
  done
  sleep 0.5
  echo "[WatchDog] Mengaktifkan watchdogd.service otomatis saat boot..."
  systemctl enable --now watchdogd.service
fi

echo ""
echo "[WatchDog] Instalasi selesai!"
echo "  • Aktifkan daemon otomatis saat boot : sudo systemctl enable --now watchdogd"
echo "  • Jalankan antarmuka GUI            : watchdog-ui (atau cari 'WatchDog Firewall' di App Launcher)"
